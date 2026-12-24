use super::*;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

const TCP4: &[u8] = b"PROXY TCP4 192.0.2.10 198.51.100.20 12345 443\r\n";
const TCP6: &[u8] = b"PROXY TCP6 2001:db8::10 2001:db8::20 12345 443\r\n";

fn peer() -> SocketAddr {
    "127.0.0.1:60000".parse().unwrap()
}

fn v2(command: u8, family: u8, body: &[u8]) -> Vec<u8> {
    let mut header = V2_SIGNATURE.to_vec();
    header.extend_from_slice(&[command, family]);
    header.extend_from_slice(&(body.len() as u16).to_be_bytes());
    header.extend_from_slice(body);
    header
}

fn address4() -> Vec<u8> {
    let mut body = vec![192, 0, 2, 10, 198, 51, 100, 20];
    body.extend_from_slice(&12345u16.to_be_bytes());
    body.extend_from_slice(&443u16.to_be_bytes());
    body
}

fn address6() -> Vec<u8> {
    let mut body = "2001:db8::10"
        .parse::<Ipv6Addr>()
        .unwrap()
        .octets()
        .to_vec();
    body.extend_from_slice(&"2001:db8::20".parse::<Ipv6Addr>().unwrap().octets());
    body.extend_from_slice(&12345u16.to_be_bytes());
    body.extend_from_slice(&443u16.to_be_bytes());
    body
}

async fn connected() -> (TcpStream, TcpStream, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
    let (server, transport_peer) = accepted.unwrap();
    (client.unwrap(), server, transport_peer)
}

#[test]
fn v1_parses_both_families_and_port_boundaries() {
    assert_eq!(
        parse_v1(TCP4, peer()).unwrap(),
        "192.0.2.10:12345".parse().unwrap()
    );
    assert_eq!(
        parse_v1(TCP6, peer()).unwrap(),
        "[2001:db8::10]:12345".parse().unwrap()
    );
    assert_eq!(
        parse_v1(b"PROXY TCP4 0.0.0.0 255.255.255.255 0 65535\r\n", peer()).unwrap(),
        "0.0.0.0:0".parse().unwrap()
    );
}

#[test]
fn v1_rejects_malformed_frames_without_normalizing_input() {
    for line in [
        &b"proxy TCP4 192.0.2.1 198.51.100.1 1 2\r\n"[..],
        b"PROXY  TCP4 192.0.2.1 198.51.100.1 1 2\r\n",
        b"PROXY TCP4 192.0.2.1 198.51.100.1 1 2 \r\n",
        b"PROXY TCP4 192.0.2.1 198.51.100.1 1 2\n",
        b"PROXY TCP4 192.0.2.1 198.51.100.1 1 2\r",
        b"PROXY TCP4 192.0.2.1 198.51.100.1 1 2\r\nmore",
        b"PROXY TCP4 192.0.2.1 198.51.100.1 1\r\n",
        b"PROXY TCP4 192.0.2.1 198.51.100.1 01 2\r\n",
        b"PROXY TCP4 192.0.2.1 198.51.100.1 +1 2\r\n",
        b"PROXY TCP4 192.0.2.1 198.51.100.1 1 65536\r\n",
        b"PROXY TCP4 192.00.2.1 198.51.100.1 1 2\r\n",
        b"PROXY TCP4 192.0.2.1 198.51.100.256 1 2\r\n",
        b"PROXY TCP4 2001:db8::1 198.51.100.1 1 2\r\n",
        b"PROXY TCP6 2001:db8::1 198.51.100.1 1 2\r\n",
        b"PROXY UDP4 192.0.2.1 198.51.100.1 1 2\r\n",
        b"PROXY UNKNOWNX\r\n",
        b"PROXY TCP4 192.0.2.1\t198.51.100.1 1 2\r\n",
    ] {
        assert_eq!(parse_v1(line, peer()), Err(RuntimeNetError::ProxyInvalid));
    }
}

#[test]
fn v1_unknown_ignores_fields_and_respects_wire_limit() {
    for line in [
        &b"PROXY UNKNOWN\r\n"[..],
        b"PROXY UNKNOWN any source fields\r\n",
        b"PROXY UNKNOWN \0\xff\r\n",
    ] {
        assert_eq!(parse_v1(line, peer()).unwrap(), peer());
    }
    let mut maximal = b"PROXY UNKNOWN ".to_vec();
    maximal.resize(V1_MAX_WIRE_BYTES - 2, b'x');
    maximal.extend_from_slice(b"\r\n");
    assert_eq!(parse_v1(&maximal, peer()).unwrap(), peer());
    maximal.insert(14, b'x');
    assert_eq!(
        parse_v1(&maximal, peer()),
        Err(RuntimeNetError::ProxyTooLarge)
    );
}

#[test]
fn v2_stream_and_datagram_families_are_not_interchangeable() {
    for (body, family, expected) in [
        (address4(), 0x10, "192.0.2.10:12345"),
        (address6(), 0x20, "[2001:db8::10]:12345"),
    ] {
        let stream = v2(0x21, family | 1, &body);
        let datagram = v2(0x21, family | 2, &body);
        assert_eq!(
            parse_v2(&stream, peer(), Transport::Stream).unwrap(),
            expected.parse().unwrap()
        );
        assert_eq!(
            parse_udp(&datagram, peer()).unwrap(),
            (expected.parse().unwrap(), &[][..])
        );
        assert_eq!(
            parse_v2(&datagram, peer(), Transport::Stream),
            Err(RuntimeNetError::ProxyUnsupported)
        );
        assert_eq!(
            parse_udp(&stream, peer()),
            Err(RuntimeNetError::ProxyUnsupported)
        );
    }
}

#[test]
fn v2_local_ignores_family_and_declared_body() {
    for family in [0, 0x11, 0x22, 0xff] {
        let header = v2(0x20, family, &[0xff, 0, 0x03, 0, 4, 1]);
        assert_eq!(
            parse_v2(&header, peer(), Transport::Stream).unwrap(),
            peer()
        );
        let mut datagram = header;
        datagram.extend_from_slice(b"payload");
        assert_eq!(
            parse_udp(&datagram, peer()).unwrap(),
            (peer(), &b"payload"[..])
        );
    }
}

#[test]
fn v2_rejects_partial_header_invalid_command_family_and_length() {
    let valid = v2(0x21, 0x12, &address4());
    for length in 0..valid.len() {
        assert_eq!(
            parse_udp(&valid[..length], peer()),
            Err(RuntimeNetError::ProxyInvalid)
        );
    }
    for index in 0..12 {
        let mut bad = valid.clone();
        bad[index] ^= 1;
        assert_eq!(parse_udp(&bad, peer()), Err(RuntimeNetError::ProxyInvalid));
    }
    for command in [0, 0x10, 0x11, 0x22, 0x2f, 0x31] {
        assert_eq!(
            parse_udp(&v2(command, 0x12, &address4()), peer()),
            Err(RuntimeNetError::ProxyInvalid)
        );
    }
    for family in [0, 0x10, 0x13, 0x30, 0x32, 0xff] {
        assert_eq!(
            parse_udp(&v2(0x21, family, &address4()), peer()),
            Err(RuntimeNetError::ProxyUnsupported)
        );
    }
    assert_eq!(
        parse_udp(&v2(0x21, 0x12, &[0; 11]), peer()),
        Err(RuntimeNetError::ProxyInvalid)
    );
    assert_eq!(
        parse_udp(&v2(0x21, 0x22, &[0; 35]), peer()),
        Err(RuntimeNetError::ProxyInvalid)
    );
    let mut oversized = valid;
    oversized[14..16].copy_from_slice(&u16::MAX.to_be_bytes());
    assert_eq!(
        parse_udp(&oversized, peer()),
        Err(RuntimeNetError::ProxyTooLarge)
    );
}

#[test]
fn v2_tlvs_are_bounded_and_crc32c_is_explicitly_unsupported() {
    for tlv in [&b"\x04"[..], b"\x04\x00", b"\x04\x00\x02x", b"\xff\xff\xff"] {
        let mut body = address4();
        body.extend_from_slice(tlv);
        assert_eq!(
            parse_udp(&v2(0x21, 0x12, &body), peer()),
            Err(RuntimeNetError::ProxyInvalid)
        );
    }
    let mut body = address4();
    body.extend_from_slice(b"\x04\x00\x00\xea\x00\x03abc");
    assert!(parse_udp(&v2(0x21, 0x12, &body), peer()).is_ok());
    body.extend_from_slice(b"\x03\x00\x04\0\0\0\0");
    assert_eq!(
        parse_udp(&v2(0x21, 0x12, &body), peer()),
        Err(RuntimeNetError::ProxyUnsupported)
    );
}

#[test]
fn v2_accepts_exact_header_budget_but_rejects_one_extra_byte() {
    let mut body = address4();
    let value_length = MAX_PROXY_HEADER_BYTES - V2_FIXED_BYTES - body.len() - 3;
    body.push(0x04);
    body.extend_from_slice(&(value_length as u16).to_be_bytes());
    body.resize(MAX_PROXY_HEADER_BYTES - V2_FIXED_BYTES, 0);
    let header = v2(0x21, 0x12, &body);
    assert_eq!(header.len(), MAX_PROXY_HEADER_BYTES);
    assert!(parse_udp(&header, peer()).is_ok());
    body.push(0);
    assert_eq!(
        parse_udp(&v2(0x21, 0x12, &body), peer()),
        Err(RuntimeNetError::ProxyTooLarge)
    );
}

#[test]
fn udp_requires_a_header_on_each_packet_and_returns_borrowed_payload() {
    let mut first = v2(0x21, 0x12, &address4());
    first.extend_from_slice(b"first");
    let mut second_body = address4();
    second_body[3] = 11;
    let mut second = v2(0x21, 0x12, &second_body);
    second.extend_from_slice(b"second");
    let (source, payload) = parse_udp(&first, peer()).unwrap();
    assert_eq!(source, "192.0.2.10:12345".parse().unwrap());
    assert_eq!(payload, b"first");
    assert_eq!(payload.as_ptr(), first[28..].as_ptr());
    assert_eq!(
        parse_udp(&second, peer()).unwrap(),
        ("192.0.2.11:12345".parse().unwrap(), &b"second"[..])
    );
    assert_eq!(
        parse_udp(b"no header", peer()),
        Err(RuntimeNetError::ProxyInvalid)
    );
    assert_eq!(parse_udp(TCP4, peer()), Err(RuntimeNetError::ProxyInvalid));
}

#[tokio::test]
async fn tcp_preserves_coalesced_application_bytes_for_v1_v2_and_local() {
    for (header, expected) in [
        (TCP4.to_vec(), Some("192.0.2.10:12345")),
        (TCP6.to_vec(), Some("[2001:db8::10]:12345")),
        (v2(0x21, 0x11, &address4()), Some("192.0.2.10:12345")),
        (v2(0x21, 0x21, &address6()), Some("[2001:db8::10]:12345")),
        (v2(0x20, 0xff, &[1, 2, 3, 4]), None),
        (b"PROXY UNKNOWN\r\n".to_vec(), None),
    ] {
        let (mut client, mut server, transport_peer) = connected().await;
        let mut wire = header;
        wire.extend_from_slice(b"application");
        client.write_all(&wire).await.unwrap();
        let source = read_tcp(&mut server, transport_peer, &CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(
            source,
            expected
                .map(|text| text.parse().unwrap())
                .unwrap_or(transport_peer)
        );
        let mut payload = [0; 11];
        server.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"application");
    }
}

#[tokio::test]
async fn tcp_accepts_header_fragments_and_never_consumes_payload() {
    for header in [TCP4.to_vec(), v2(0x21, 0x21, &address6())] {
        let (mut client, mut server, transport_peer) = connected().await;
        let cancel = CancellationToken::new();
        let sender = async {
            for part in header.chunks(2) {
                client.write_all(part).await.unwrap();
                tokio::task::yield_now().await;
            }
            client.write_all(b"data").await.unwrap();
        };
        let receiver = async {
            read_tcp(&mut server, transport_peer, &cancel)
                .await
                .unwrap();
            let mut payload = [0; 4];
            server.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"data");
        };
        tokio::join!(sender, receiver);
    }
}

#[tokio::test]
async fn tcp_rejects_eof_missing_header_and_length_before_waiting_for_body() {
    for (wire, expected) in [
        (b"not proxy".to_vec(), RuntimeNetError::ProxyInvalid),
        (b"PROXY TCP4".to_vec(), RuntimeNetError::ProxyIo),
        (
            b"PROXY UNKNOWN"
                .iter()
                .copied()
                .chain(std::iter::repeat_n(b'x', 107))
                .collect(),
            RuntimeNetError::ProxyTooLarge,
        ),
        (
            {
                let mut bytes = v2(0x21, 0x11, &[]);
                bytes[14..16].copy_from_slice(&u16::MAX.to_be_bytes());
                bytes
            },
            RuntimeNetError::ProxyTooLarge,
        ),
    ] {
        let (mut client, mut server, transport_peer) = connected().await;
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(
            read_tcp(&mut server, transport_peer, &CancellationToken::new()).await,
            Err(expected)
        );
    }
}

#[tokio::test]
async fn tcp_cancellation_has_priority_and_does_not_consume_ready_data() {
    let (mut client, mut server, transport_peer) = connected().await;
    client.write_all(TCP4).await.unwrap();
    let cancel = CancellationToken::new();
    cancel.cancel();
    assert_eq!(
        read_tcp(&mut server, transport_peer, &cancel).await,
        Err(RuntimeNetError::Cancelled)
    );
    let mut untouched = vec![0; TCP4.len()];
    server.read_exact(&mut untouched).await.unwrap();
    assert_eq!(untouched, TCP4);
}

#[tokio::test]
async fn tcp_waiting_header_is_cancellable() {
    let (_client, mut server, transport_peer) = connected().await;
    let cancel = CancellationToken::new();
    let controller = async {
        tokio::task::yield_now().await;
        cancel.cancel();
    };
    let (result, ()) = tokio::join!(read_tcp(&mut server, transport_peer, &cancel), controller);
    assert_eq!(result, Err(RuntimeNetError::Cancelled));
}

#[tokio::test]
async fn tcp_empty_header_times_out_at_total_deadline() {
    let (_client, mut server, transport_peer) = connected().await;
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    assert_eq!(
        read_tcp(&mut server, transport_peer, &CancellationToken::new()).await,
        Err(RuntimeNetError::Timeout)
    );
    // The Linux timer can advance just beyond the requested deadline. Keep a
    // small upper bound without requiring zero timer-alignment error.
    let elapsed = start.elapsed();
    assert!(
        (HEADER_TIMEOUT..HEADER_TIMEOUT + Duration::from_millis(10)).contains(&elapsed),
        "unexpected total header duration: {elapsed:?}"
    );
}

#[tokio::test]
async fn tcp_partial_progress_does_not_reset_total_deadline() {
    let (mut client, mut server, transport_peer) = connected().await;
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    let reader = tokio::spawn(async move {
        read_tcp(&mut server, transport_peer, &CancellationToken::new()).await
    });
    tokio::task::yield_now().await;
    client.write_all(b"P").await.unwrap();
    tokio::time::advance(Duration::from_secs(2)).await;
    client.write_all(b"RO").await.unwrap();
    tokio::time::advance(Duration::from_secs(3)).await;
    assert_eq!(reader.await.unwrap(), Err(RuntimeNetError::Timeout));
    // A timeout restarted by the second fragment would expire at seven seconds,
    // outside this narrow window around the original five-second deadline.
    let elapsed = start.elapsed();
    assert!(
        (HEADER_TIMEOUT..HEADER_TIMEOUT + Duration::from_millis(10)).contains(&elapsed),
        "partial reads changed the total header deadline: {elapsed:?}"
    );
}

#[test]
fn proxy_errors_have_only_fixed_categories() {
    for error in [
        RuntimeNetError::ProxyInvalid,
        RuntimeNetError::ProxyTooLarge,
        RuntimeNetError::ProxyUnsupported,
        RuntimeNetError::ProxyIo,
    ] {
        let text = format!("{error} {error:?}");
        assert!(!text.contains("192.0.2.10"));
        assert!(!text.contains("2001:db8"));
        assert!(!text.contains("PROXY TCP"));
    }
}
