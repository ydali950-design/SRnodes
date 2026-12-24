//! Bounded plaintext header interpretation; contains no transport or cipher.
//! Keep the original buffer on NeedMore, append more bytes, then retry.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use thiserror::Error;

pub const MAX_DECODE_BUFFER: usize = 128 * 1024;
pub const MAX_TARGET_HEADER: usize = 259;
pub const MAX_UDP_FRAME: usize = u16::MAX as usize;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    #[error("node_header_limit_exceeded")]
    Limit,
    #[error("node_header_invalid")]
    Invalid,
    #[error("node_header_checksum_invalid")]
    Checksum,
    #[error("node_header_address_unsupported")]
    AddressType,
}

/// No Debug: completed values may contain private target names or payloads.
#[derive(Clone, PartialEq, Eq)]
pub enum ParseResult<T> {
    NeedMore,
    Complete { value: T, consumed: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectType {
    Tcp,
    UdpOverTcp,
}

#[derive(Clone, PartialEq, Eq)]
pub enum TargetAddress {
    Ip(IpAddr),
    Domain(String),
}

#[derive(Clone, PartialEq, Eq)]
pub struct TargetHeader {
    pub address: TargetAddress,
    pub port: u16,
    pub connect_type: ConnectType,
}

#[derive(Clone, PartialEq, Eq)]
pub struct InitialRequest {
    pub header: TargetHeader,
    pub payload: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct UdpDatagram {
    pub header: TargetHeader,
    pub payload: Vec<u8>,
}

pub fn parse_target_header(data: &[u8]) -> Result<ParseResult<TargetHeader>, HeaderError> {
    bound(data)?;
    let Some(&tag) = data.first() else {
        return Ok(ParseResult::NeedMore);
    };
    let connect_type = if tag & 8 == 0 {
        ConnectType::Tcp
    } else {
        ConnectType::UdpOverTcp
    };
    let (address, size) = match tag & !8 {
        1 => {
            if data.len() < 7 {
                return Ok(ParseResult::NeedMore);
            }
            (
                TargetAddress::Ip(Ipv4Addr::new(data[1], data[2], data[3], data[4]).into()),
                7,
            )
        }
        3 => {
            let Some(&length) = data.get(1) else {
                return Ok(ParseResult::NeedMore);
            };
            if length == 0 {
                return Err(HeaderError::Invalid);
            }
            let size = 4 + usize::from(length);
            if data.len() < size {
                return Ok(ParseResult::NeedMore);
            }
            let bytes = &data[2..2 + usize::from(length)];
            let host = std::str::from_utf8(bytes).map_err(|_| HeaderError::Invalid)?;
            if host
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
            {
                return Err(HeaderError::Invalid);
            }
            (TargetAddress::Domain(host.to_owned()), size)
        }
        4 => {
            if data.len() < 19 {
                return Ok(ParseResult::NeedMore);
            }
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&data[1..17]);
            (TargetAddress::Ip(Ipv6Addr::from(bytes).into()), 19)
        }
        _ => return Err(HeaderError::AddressType),
    };
    let port = u16::from_be_bytes([data[size - 2], data[size - 1]]);
    // Legacy UDP-over-TCP permits a zero-port initial mode header. It is not
    // a destination; each later datagram still requires a nonzero target port.
    if port == 0 && connect_type == ConnectType::Tcp {
        return Err(HeaderError::Invalid);
    }
    Ok(ParseResult::Complete {
        value: TargetHeader {
            address,
            port,
            connect_type,
        },
        consumed: size,
    })
}

/// Remove exactly one legacy initial padding wrapper. The returned vector
/// includes all plaintext following it, including bytes after a CRC frame.
pub fn pre_parse_header(data: &[u8]) -> Result<ParseResult<Vec<u8>>, HeaderError> {
    bound(data)?;
    let Some(&tag) = data.first() else {
        return Ok(ParseResult::NeedMore);
    };
    let start = match tag {
        0x80 => {
            let Some(&length) = data.get(1) else {
                return Ok(ParseResult::NeedMore);
            };
            2 + usize::from(length)
        }
        0x81 => 1,
        0x82 => {
            if data.len() < 3 {
                return Ok(ParseResult::NeedMore);
            }
            3 + usize::from(u16::from_be_bytes([data[1], data[2]]))
        }
        0x88 | 0x77 => {
            if data.len() < 4 {
                return Ok(ParseResult::NeedMore);
            }
            let size = usize::from(u16::from_be_bytes([data[1], data[2]]));
            let start = 3 + usize::from(data[3]);
            // The start byte itself must be padding, and a payload plus CRC is
            // required. Old code waited for >14 total bytes before CRC checking.
            if start < 4 || size < start + 5 {
                return Err(HeaderError::Invalid);
            }
            if data.len() < size || data.len() <= 14 {
                return Ok(ParseResult::NeedMore);
            }
            if crc32fast::hash(&data[..size]) != u32::MAX {
                return Err(HeaderError::Checksum);
            }
            let mut result = Vec::with_capacity(data.len() - start - 4);
            result.extend_from_slice(&data[start..size - 4]);
            result.extend_from_slice(&data[size..]);
            return Ok(ParseResult::Complete {
                value: result,
                consumed: data.len(),
            });
        }
        _ => 0,
    };
    if data.len() <= start {
        return Ok(ParseResult::NeedMore);
    }
    Ok(ParseResult::Complete {
        value: data[start..].to_vec(),
        consumed: data.len(),
    })
}

/// Parse padding and the target atomically: incomplete input consumes nothing.
pub fn parse_initial_request(data: &[u8]) -> Result<ParseResult<InitialRequest>, HeaderError> {
    let plaintext = match pre_parse_header(data)? {
        ParseResult::NeedMore => return Ok(ParseResult::NeedMore),
        ParseResult::Complete { value, .. } => value,
    };
    match parse_target_header(&plaintext)? {
        ParseResult::NeedMore => Ok(ParseResult::NeedMore),
        ParseResult::Complete {
            value: header,
            consumed,
        } => Ok(ParseResult::Complete {
            value: InitialRequest {
                header,
                payload: plaintext[consumed..].to_vec(),
            },
            consumed: data.len(),
        }),
    }
}

/// One frame: BE u16 total length (including prefix), frag byte, target, payload.
/// A nonzero frag consumes and drops the complete frame, matching the old loop.
/// Call repeatedly with the unconsumed suffix. Incomplete input consumes nothing.
pub fn parse_udp_over_tcp_frame(
    data: &[u8],
) -> Result<ParseResult<Option<UdpDatagram>>, HeaderError> {
    bound(data)?;
    if data.len() < 2 {
        return Ok(ParseResult::NeedMore);
    }
    let size = usize::from(u16::from_be_bytes([data[0], data[1]]));
    if size < 3 {
        return Err(HeaderError::Invalid);
    }
    if data.len() < size {
        return Ok(ParseResult::NeedMore);
    }
    if data[2] != 0 {
        return Ok(ParseResult::Complete {
            value: None,
            consumed: size,
        });
    }
    let (header, consumed) = match parse_target_header(&data[3..size])? {
        ParseResult::NeedMore => return Err(HeaderError::Invalid),
        ParseResult::Complete { value, consumed } => (value, consumed),
    };
    if header.port == 0 {
        return Err(HeaderError::Invalid);
    }
    Ok(ParseResult::Complete {
        value: Some(UdpDatagram {
            header,
            payload: data[3 + consumed..size].to_vec(),
        }),
        consumed: size,
    })
}

/// Plain UDP response: source address type/address, BE port, then payload.
pub fn encode_udp_response(source: SocketAddr, payload: &[u8]) -> Result<Vec<u8>, HeaderError> {
    let address_size = if source.is_ipv4() { 7 } else { 19 };
    if payload.len() > MAX_UDP_FRAME - address_size {
        return Err(HeaderError::Limit);
    }
    let mut result = Vec::with_capacity(address_size + payload.len());
    match source.ip() {
        IpAddr::V4(ip) => {
            result.push(1);
            result.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            result.push(4);
            result.extend_from_slice(&ip.octets());
        }
    }
    result.extend_from_slice(&source.port().to_be_bytes());
    result.extend_from_slice(payload);
    Ok(result)
}

pub fn encode_udp_over_tcp_response(
    source: SocketAddr,
    payload: &[u8],
) -> Result<Vec<u8>, HeaderError> {
    let body = encode_udp_response(source, payload)?;
    let size = body
        .len()
        .checked_add(3)
        .filter(|size| *size <= MAX_UDP_FRAME)
        .ok_or(HeaderError::Limit)?;
    let mut result = Vec::with_capacity(size);
    result.extend_from_slice(&(size as u16).to_be_bytes());
    result.push(0);
    result.extend_from_slice(&body);
    Ok(result)
}

fn bound(data: &[u8]) -> Result<(), HeaderError> {
    if data.len() > MAX_DECODE_BUFFER {
        return Err(HeaderError::Limit);
    }
    Ok(())
}
