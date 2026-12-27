//! Bounded strict and optional PROXY protocol framing. Addresses are sender
//! assertions, not authenticated identities. Optional detection preserves direct
//! application bytes; recognized headers never fall back after a parse error.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use crate::RuntimeNetError;

pub const MAX_PROXY_HEADER_BYTES: usize = 4096;
// The v1 specification uses a 108-byte buffer including a trailing C NUL;
// only 107 bytes, including CRLF, can occur on the wire.
const V1_BUFFER_BYTES: usize = 108;
const V1_MAX_WIRE_BYTES: usize = V1_BUFFER_BYTES - 1;
const V1_SIGNATURE: &[u8; 6] = b"PROXY ";
const V2_FIXED_BYTES: usize = 16;
const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
enum Transport {
    Stream = 1,
    Datagram = 2,
}

/// Consumes exactly one v1/v2 header, leaving all application bytes unread.
/// The five-second deadline covers the entire header, not each partial read.
/// Cancelling or failing this operation requires the caller to close the stream.
pub async fn read_tcp(
    stream: &mut TcpStream,
    transport_peer: SocketAddr,
    cancel: &CancellationToken,
) -> Result<SocketAddr, RuntimeNetError> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(RuntimeNetError::Cancelled),
        result = tokio::time::timeout(HEADER_TIMEOUT, read_tcp_inner(stream, transport_peer)) => {
            if cancel.is_cancelled() {
                Err(RuntimeNetError::Cancelled)
            } else {
                result.map_err(|_| RuntimeNetError::Timeout)?
            }
        },
    }
}

/// Detects a v1/v2 header or returns the transport peer and consumed direct bytes.
/// A complete signature commits to strict parsing; malformed headers never fall
/// back to direct traffic. Detection and parsing share one five-second deadline.
/// Callers must replay the returned prefix before reading more application bytes.
pub async fn read_tcp_optional(
    stream: &mut TcpStream,
    transport_peer: SocketAddr,
    cancel: &CancellationToken,
) -> Result<(SocketAddr, Vec<u8>), RuntimeNetError> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(RuntimeNetError::Cancelled),
        result = tokio::time::timeout(HEADER_TIMEOUT, read_tcp_optional_inner(stream, transport_peer)) => {
            if cancel.is_cancelled() {
                Err(RuntimeNetError::Cancelled)
            } else {
                result.map_err(|_| RuntimeNetError::Timeout)?
            }
        },
    }
}

async fn read_tcp_optional_inner(
    stream: &mut TcpStream,
    transport_peer: SocketAddr,
) -> Result<(SocketAddr, Vec<u8>), RuntimeNetError> {
    let mut prefix = Vec::with_capacity(V2_SIGNATURE.len());
    loop {
        let mut byte = [0u8; 1];
        if stream
            .read(&mut byte)
            .await
            .map_err(|_| RuntimeNetError::ProxyIo)?
            == 0
        {
            return Ok((transport_peer, prefix));
        }
        prefix.push(byte[0]);
        if prefix.as_slice() == V1_SIGNATURE {
            let source = read_v1_remaining(stream, transport_peer, &prefix).await?;
            return Ok((source, Vec::new()));
        }
        if prefix.as_slice() == V2_SIGNATURE {
            let source = read_v2_remaining(stream, transport_peer, &prefix).await?;
            return Ok((source, Vec::new()));
        }
        if !V1_SIGNATURE.starts_with(&prefix) && !V2_SIGNATURE.starts_with(&prefix) {
            return Ok((transport_peer, prefix));
        }
    }
}

async fn read_exact(stream: &mut TcpStream, bytes: &mut [u8]) -> Result<(), RuntimeNetError> {
    stream
        .read_exact(bytes)
        .await
        .map(|_| ())
        .map_err(|_| RuntimeNetError::ProxyIo)
}

async fn read_tcp_inner(
    stream: &mut TcpStream,
    transport_peer: SocketAddr,
) -> Result<SocketAddr, RuntimeNetError> {
    let mut first = [0u8; 1];
    read_exact(stream, &mut first).await?;
    match first[0] {
        b'P' => read_v1_remaining(stream, transport_peer, &first).await,
        b'\r' => read_v2_remaining(stream, transport_peer, &first).await,
        _ => Err(RuntimeNetError::ProxyInvalid),
    }
}

async fn read_v1_remaining(
    stream: &mut TcpStream,
    transport_peer: SocketAddr,
    prefix: &[u8],
) -> Result<SocketAddr, RuntimeNetError> {
    let mut line = [0u8; V1_BUFFER_BYTES];
    line[..prefix.len()].copy_from_slice(prefix);
    for end in prefix.len()..V1_MAX_WIRE_BYTES {
        read_exact(stream, &mut line[end..=end]).await?;
        if line[end] == b'\n' {
            return parse_v1(&line[..=end], transport_peer);
        }
    }
    Err(RuntimeNetError::ProxyTooLarge)
}

async fn read_v2_remaining(
    stream: &mut TcpStream,
    transport_peer: SocketAddr,
    prefix: &[u8],
) -> Result<SocketAddr, RuntimeNetError> {
    let mut fixed = [0u8; V2_FIXED_BYTES];
    fixed[..prefix.len()].copy_from_slice(prefix);
    read_exact(stream, &mut fixed[prefix.len()..]).await?;
    let total = v2_length(&fixed)?;
    let mut header = [0u8; MAX_PROXY_HEADER_BYTES];
    header[..V2_FIXED_BYTES].copy_from_slice(&fixed);
    read_exact(stream, &mut header[V2_FIXED_BYTES..total]).await?;
    parse_v2(&header[..total], transport_peer, Transport::Stream)
}

/// Every datagram must contain its own v2 DGRAM header. Returns the asserted
/// source and a borrowed payload, without allocating or rewriting the packet.
/// Responses must still be routed to the actual UDP transport peer by callers.
pub fn parse_udp(
    packet: &[u8],
    transport_peer: SocketAddr,
) -> Result<(SocketAddr, &[u8]), RuntimeNetError> {
    let total = v2_length(packet)?;
    let header = packet.get(..total).ok_or(RuntimeNetError::ProxyInvalid)?;
    let source = parse_v2(header, transport_peer, Transport::Datagram)?;
    Ok((source, &packet[total..]))
}

/// Accepts an unframed datagram unchanged or strictly parses a complete v2
/// signature. A v1 signature is rejected because v1 cannot frame datagrams.
pub fn parse_udp_optional(
    packet: &[u8],
    transport_peer: SocketAddr,
) -> Result<(SocketAddr, &[u8]), RuntimeNetError> {
    if packet.starts_with(V2_SIGNATURE) {
        parse_udp(packet, transport_peer)
    } else if packet.starts_with(V1_SIGNATURE) {
        Err(RuntimeNetError::ProxyInvalid)
    } else {
        Ok((transport_peer, packet))
    }
}

fn parse_v1(line: &[u8], transport_peer: SocketAddr) -> Result<SocketAddr, RuntimeNetError> {
    if line.len() > V1_MAX_WIRE_BYTES {
        return Err(RuntimeNetError::ProxyTooLarge);
    }
    let body = line
        .strip_suffix(b"\r\n")
        .ok_or(RuntimeNetError::ProxyInvalid)?;
    if body == b"PROXY UNKNOWN" || body.starts_with(b"PROXY UNKNOWN ") {
        return Ok(transport_peer);
    }
    if !body.iter().all(|byte| (b' '..=b'~').contains(byte)) {
        return Err(RuntimeNetError::ProxyInvalid);
    }
    let text = std::str::from_utf8(body).map_err(|_| RuntimeNetError::ProxyInvalid)?;
    let mut fields = text.split(' ');
    if fields.next() != Some("PROXY") {
        return Err(RuntimeNetError::ProxyInvalid);
    }
    let protocol = fields.next().ok_or(RuntimeNetError::ProxyInvalid)?;
    let source = fields.next().ok_or(RuntimeNetError::ProxyInvalid)?;
    let destination = fields.next().ok_or(RuntimeNetError::ProxyInvalid)?;
    let source_port = decimal_port(fields.next().ok_or(RuntimeNetError::ProxyInvalid)?)?;
    let _destination_port = decimal_port(fields.next().ok_or(RuntimeNetError::ProxyInvalid)?)?;
    if fields.next().is_some() {
        return Err(RuntimeNetError::ProxyInvalid);
    }
    let address = match protocol {
        "TCP4" => {
            let source = source
                .parse::<Ipv4Addr>()
                .map_err(|_| RuntimeNetError::ProxyInvalid)?;
            destination
                .parse::<Ipv4Addr>()
                .map_err(|_| RuntimeNetError::ProxyInvalid)?;
            IpAddr::V4(source)
        }
        "TCP6" => {
            let source = source
                .parse::<Ipv6Addr>()
                .map_err(|_| RuntimeNetError::ProxyInvalid)?;
            destination
                .parse::<Ipv6Addr>()
                .map_err(|_| RuntimeNetError::ProxyInvalid)?;
            IpAddr::V6(source)
        }
        _ => return Err(RuntimeNetError::ProxyInvalid),
    };
    Ok(SocketAddr::new(address, source_port))
}

fn decimal_port(value: &str) -> Result<u16, RuntimeNetError> {
    if value.is_empty()
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(RuntimeNetError::ProxyInvalid);
    }
    value.parse().map_err(|_| RuntimeNetError::ProxyInvalid)
}

fn v2_length(packet: &[u8]) -> Result<usize, RuntimeNetError> {
    let fixed = packet
        .get(..V2_FIXED_BYTES)
        .ok_or(RuntimeNetError::ProxyInvalid)?;
    if &fixed[..12] != V2_SIGNATURE || !matches!(fixed[12], 0x20 | 0x21) {
        return Err(RuntimeNetError::ProxyInvalid);
    }
    let total = V2_FIXED_BYTES + usize::from(u16::from_be_bytes([fixed[14], fixed[15]]));
    if total > MAX_PROXY_HEADER_BYTES {
        return Err(RuntimeNetError::ProxyTooLarge);
    }
    Ok(total)
}

fn parse_v2(
    header: &[u8],
    transport_peer: SocketAddr,
    transport: Transport,
) -> Result<SocketAddr, RuntimeNetError> {
    if v2_length(header)? != header.len() {
        return Err(RuntimeNetError::ProxyInvalid);
    }
    if header[12] == 0x20 {
        // LOCAL explicitly ignores the family and all declared body bytes.
        return Ok(transport_peer);
    }
    let expected_protocol = transport as u8;
    let body = &header[V2_FIXED_BYTES..];
    let (source, address_length) = match header[13] {
        family if family == (0x10 | expected_protocol) => {
            let addresses = body.get(..12).ok_or(RuntimeNetError::ProxyInvalid)?;
            let ip = Ipv4Addr::new(addresses[0], addresses[1], addresses[2], addresses[3]);
            let port = u16::from_be_bytes([addresses[8], addresses[9]]);
            (SocketAddr::new(IpAddr::V4(ip), port), 12)
        }
        family if family == (0x20 | expected_protocol) => {
            let addresses = body.get(..36).ok_or(RuntimeNetError::ProxyInvalid)?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&addresses[..16]);
            let port = u16::from_be_bytes([addresses[32], addresses[33]]);
            (
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port),
                36,
            )
        }
        _ => return Err(RuntimeNetError::ProxyUnsupported),
    };
    validate_tlvs(&body[address_length..])?;
    Ok(source)
}

fn validate_tlvs(mut remaining: &[u8]) -> Result<(), RuntimeNetError> {
    while !remaining.is_empty() {
        let fixed = remaining.get(..3).ok_or(RuntimeNetError::ProxyInvalid)?;
        let value_length = usize::from(u16::from_be_bytes([fixed[1], fixed[2]]));
        let next = remaining
            .get(3 + value_length..)
            .ok_or(RuntimeNetError::ProxyInvalid)?;
        // This implementation does not claim checksum support. Reject rather
        // than silently accepting a checksum that has never been verified.
        if fixed[0] == 0x03 {
            return Err(RuntimeNetError::ProxyUnsupported);
        }
        remaining = next;
    }
    Ok(())
}

#[cfg(test)]
#[path = "proxy_protocol_tests.rs"]
mod tests;
