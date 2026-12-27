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

#[tokio::test]
async fn optional_tcp_preserves_every_direct_first_byte_and_signature_mismatch() {
    let mut wires: Vec<Vec<u8>> = (0..=u8::MAX)
        .map(|first| vec![first, 0xff, 0, 1, 2, 3])
        .collect();
    for signature in [&V1_SIGNATURE[..], &V2_SIGNATURE[..]] {
        for index in 0..signature.len() {
            let mut wire = signature[..index].to_vec();
            wire.push(signature[index] ^ 0x80);
            wire.extend_from_slice(b"unchanged application");
            wires.push(wire);
        }
    }
    for wire in wires {
        let (mut client, mut server, transport_peer) = connected().await;
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        let (source, mut prefix) =
            read_tcp_optional(&mut server, transport_peer, &CancellationToken::new())
                .await
                .unwrap();
        assert_eq!(source, transport_peer);
        let consumed = prefix.len();
        let mismatch = (1..=wire.len())
            .find(|length| {
                !V1_SIGNATURE.starts_with(&wire[..*length])
                    && !V2_SIGNATURE.starts_with(&wire[..*length])
            })
            .unwrap();
        assert_eq!(consumed, mismatch);
        assert_eq!(prefix, wire[..consumed]);
        assert!(consumed <= V2_SIGNATURE.len());
        server.read_to_end(&mut prefix).await.unwrap();
        assert_eq!(prefix, wire);
    }
}

#[tokio::test]
async fn optional_tcp_signature_mismatch_fragments_return_at_the_first_different_byte() {
    for signature in [&V1_SIGNATURE[..], &V2_SIGNATURE[..]] {
        for split in 1..signature.len() {
            let (mut client, mut server, transport_peer) = connected().await;
            let mut direct = signature[..split].to_vec();
            direct.push(signature[split] ^ 0x80);
            let cancel = CancellationToken::new();
            let sender = async {
                for byte in &direct {
                    client.write_all(std::slice::from_ref(byte)).await.unwrap();
                    tokio::task::yield_now().await;
                }
            };
            let receiver = async {
                assert_eq!(
                    read_tcp_optional(&mut server, transport_peer, &cancel).await,
                    Ok((transport_peer, direct.clone()))
                );
            };
            tokio::join!(sender, receiver);
        }
    }
}

#[tokio::test]
async fn optional_tcp_returns_partial_signature_at_eof_without_losing_bytes() {
    for signature in [&V1_SIGNATURE[..], &V2_SIGNATURE[..]] {
        for length in 0..signature.len() {
            let (mut client, mut server, transport_peer) = connected().await;
            client.write_all(&signature[..length]).await.unwrap();
            client.shutdown().await.unwrap();
            assert_eq!(
                read_tcp_optional(&mut server, transport_peer, &CancellationToken::new()).await,
                Ok((transport_peer, signature[..length].to_vec()))
            );
        }
    }
}

#[tokio::test]
async fn optional_tcp_accepts_every_header_split_and_preserves_coalesced_payload() {
    for (header, expected) in [
        (TCP4.to_vec(), Some("192.0.2.10:12345")),
        (TCP6.to_vec(), Some("[2001:db8::10]:12345")),
        (v2(0x21, 0x11, &address4()), Some("192.0.2.10:12345")),
        (v2(0x21, 0x21, &address6()), Some("[2001:db8::10]:12345")),
        (v2(0x20, 0xff, &[1, 2, 3, 4]), None),
        (b"PROXY UNKNOWN\r\n".to_vec(), None),
    ] {
        for split in 1..=header.len() {
            let (mut client, mut server, transport_peer) = connected().await;
            let cancel = CancellationToken::new();
            let sender = async {
                client.write_all(&header[..split]).await.unwrap();
                tokio::task::yield_now().await;
                let mut remainder = header[split..].to_vec();
                remainder.extend_from_slice(b"application");
                client.write_all(&remainder).await.unwrap();
            };
            let receiver = async {
                let (source, prefix) = read_tcp_optional(&mut server, transport_peer, &cancel)
                    .await
                    .unwrap();
                assert!(prefix.is_empty());
                assert_eq!(
                    source,
                    expected
                        .map(|text| text.parse().unwrap())
                        .unwrap_or(transport_peer)
                );
                let mut payload = [0; 11];
                server.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload, b"application");
            };
            tokio::join!(sender, receiver);
        }
    }
}

#[tokio::test]
async fn optional_tcp_rejects_recognized_invalid_headers_without_direct_fallback() {
    let mut oversized = v2(0x21, 0x11, &[]);
    oversized[14..16].copy_from_slice(&u16::MAX.to_be_bytes());
    let mut invalid_tlv = address4();
    invalid_tlv.extend_from_slice(b"\x04\x00\x02x");
    let mut checksum = address4();
    checksum.extend_from_slice(b"\x03\x00\x04\0\0\0\0");
    for (wire, expected) in [
        (V1_SIGNATURE.to_vec(), RuntimeNetError::ProxyIo),
        (V2_SIGNATURE.to_vec(), RuntimeNetError::ProxyIo),
        (b"PROXY WRONG\r\n".to_vec(), RuntimeNetError::ProxyInvalid),
        (b"PROXY UNKNOWN\n".to_vec(), RuntimeNetError::ProxyInvalid),
        (
            V1_SIGNATURE
                .iter()
                .copied()
                .chain(std::iter::repeat_n(b'x', V1_MAX_WIRE_BYTES))
                .collect(),
            RuntimeNetError::ProxyTooLarge,
        ),
        (v2(0x11, 0x11, &address4()), RuntimeNetError::ProxyInvalid),
        (
            v2(0x21, 0x12, &address4()),
            RuntimeNetError::ProxyUnsupported,
        ),
        (v2(0x21, 0x11, &[0; 11]), RuntimeNetError::ProxyInvalid),
        (oversized, RuntimeNetError::ProxyTooLarge),
        (v2(0x21, 0x11, &invalid_tlv), RuntimeNetError::ProxyInvalid),
        (v2(0x21, 0x11, &checksum), RuntimeNetError::ProxyUnsupported),
    ] {
        let (mut client, mut server, transport_peer) = connected().await;
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(
            read_tcp_optional(&mut server, transport_peer, &CancellationToken::new()).await,
            Err(expected)
        );
    }
}

#[tokio::test]
async fn optional_tcp_cancellation_has_priority_without_consuming_direct_or_framed_bytes() {
    for wire in [&b"plain application"[..], TCP4, V2_SIGNATURE] {
        let (mut client, mut server, transport_peer) = connected().await;
        client.write_all(wire).await.unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert_eq!(
            read_tcp_optional(&mut server, transport_peer, &cancel).await,
            Err(RuntimeNetError::Cancelled)
        );
        let mut untouched = vec![0; wire.len()];
        server.read_exact(&mut untouched).await.unwrap();
        assert_eq!(untouched, wire);
    }
}

#[tokio::test]
async fn optional_tcp_pending_detection_and_headers_are_cancellable() {
    for partial in [&b""[..], b"P", b"\r\n", V1_SIGNATURE, V2_SIGNATURE] {
        let (mut client, mut server, transport_peer) = connected().await;
        client.write_all(partial).await.unwrap();
        let cancel = CancellationToken::new();
        let controller = async {
            tokio::task::yield_now().await;
            cancel.cancel();
        };
        let (result, ()) = tokio::join!(
            read_tcp_optional(&mut server, transport_peer, &cancel),
            controller
        );
        assert_eq!(result, Err(RuntimeNetError::Cancelled));
    }
}

#[tokio::test]
async fn optional_tcp_empty_detection_times_out() {
    let (_client, mut server, transport_peer) = connected().await;
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    assert_eq!(
        read_tcp_optional(&mut server, transport_peer, &CancellationToken::new()).await,
        Err(RuntimeNetError::Timeout)
    );
    assert!((HEADER_TIMEOUT..HEADER_TIMEOUT + Duration::from_millis(10)).contains(&start.elapsed()));
}

#[tokio::test]
async fn optional_tcp_detection_and_recognized_header_share_one_deadline() {
    for signature in [&V1_SIGNATURE[..], &V2_SIGNATURE[..]] {
        let (mut client, mut server, transport_peer) = connected().await;
        tokio::time::pause();
        let start = tokio::time::Instant::now();
        let reader = tokio::spawn(async move {
            read_tcp_optional(&mut server, transport_peer, &CancellationToken::new()).await
        });
        tokio::task::yield_now().await;
        client.write_all(&signature[..1]).await.unwrap();
        tokio::time::advance(Duration::from_secs(4)).await;
        client.write_all(&signature[1..]).await.unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(reader.await.unwrap(), Err(RuntimeNetError::Timeout));
        assert!(
            (HEADER_TIMEOUT..HEADER_TIMEOUT + Duration::from_millis(10)).contains(&start.elapsed())
        );
        tokio::time::resume();
    }
}

#[test]
fn optional_udp_preserves_direct_packets_and_requires_a_complete_signature() {
    for packet in [
        &b""[..],
        b"P",
        b"PROXY",
        b"PROXYX data",
        b"\rdata",
        b"plain",
    ] {
        let (source, payload) = parse_udp_optional(packet, peer()).unwrap();
        assert_eq!(source, peer());
        assert_eq!(payload, packet);
        assert_eq!(payload.as_ptr(), packet.as_ptr());
    }
    for length in 0..V2_SIGNATURE.len() {
        let partial = &V2_SIGNATURE[..length];
        assert_eq!(parse_udp_optional(partial, peer()), Ok((peer(), partial)));
    }
    for index in 0..V2_SIGNATURE.len() {
        let mut packet = v2(0x21, 0x12, &address4());
        packet[index] ^= 0x80;
        assert_eq!(
            parse_udp_optional(&packet, peer()),
            Ok((peer(), packet.as_slice()))
        );
    }
    assert_eq!(
        parse_udp_optional(V1_SIGNATURE, peer()),
        Err(RuntimeNetError::ProxyInvalid)
    );
    assert_eq!(
        parse_udp_optional(TCP4, peer()),
        Err(RuntimeNetError::ProxyInvalid)
    );
}

#[test]
fn optional_udp_keeps_all_strict_v2_errors_and_borrows_payload() {
    let valid = v2(0x21, 0x12, &address4());
    for length in V2_SIGNATURE.len()..valid.len() {
        assert_eq!(
            parse_udp_optional(&valid[..length], peer()),
            Err(RuntimeNetError::ProxyInvalid)
        );
    }
    let mut checksum = address4();
    checksum.extend_from_slice(b"\x03\x00\x04\0\0\0\0");
    let mut malformed_tlv = address4();
    malformed_tlv.extend_from_slice(b"\x04\x00\x02x");
    let mut oversized = valid.clone();
    oversized[14..16].copy_from_slice(&u16::MAX.to_be_bytes());
    for packet in [
        v2(0x11, 0x12, &address4()),
        v2(0x21, 0x11, &address4()),
        v2(0x21, 0x12, &checksum),
        v2(0x21, 0x12, &malformed_tlv),
        oversized,
    ] {
        let strict = parse_udp(&packet, peer());
        assert!(strict.is_err());
        assert_eq!(parse_udp_optional(&packet, peer()), strict);
    }
    for header in [valid, v2(0x21, 0x22, &address6()), v2(0x20, 0xff, &[1, 2])] {
        let mut packet = header;
        packet.extend_from_slice(b"application");
        let (source, payload) = parse_udp_optional(&packet, peer()).unwrap();
        assert_eq!((source, payload), parse_udp(&packet, peer()).unwrap());
        assert_eq!(payload, b"application");
        assert_eq!(
            payload.as_ptr(),
            packet[packet.len() - payload.len()..].as_ptr()
        );
    }
}
