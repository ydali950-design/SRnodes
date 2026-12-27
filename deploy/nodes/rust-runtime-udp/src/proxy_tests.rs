use super::*;

fn proxy_packet(source: SocketAddr, destination: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let (std::net::IpAddr::V4(source_ip), std::net::IpAddr::V4(destination_ip)) =
        (source.ip(), destination.ip())
    else {
        panic!("fixture requires IPv4")
    };
    let mut packet = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    packet.extend_from_slice(&[0x21, 0x12, 0, 12]);
    packet.extend_from_slice(&source_ip.octets());
    packet.extend_from_slice(&destination_ip.octets());
    packet.extend_from_slice(&source.port().to_be_bytes());
    packet.extend_from_slice(&destination.port().to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

#[tokio::test]
async fn automatic_udp_mixes_plain_and_proxy_on_one_transport_without_crossing_sessions() {
    let mut fixture = Fixture::new(false, 4);
    Arc::get_mut(&mut fixture.services).unwrap().proxy_protocol =
        jz_runtime_transport::ProxyProtocolMode::Auto;
    let native = Native::start(&fixture).await;
    let listener = native.socket.local_addr().unwrap();
    let target = socket().await;
    let client = socket().await;
    let claimed: SocketAddr = "198.51.100.7:42007".parse().unwrap();
    let mut origins = Vec::new();
    for (with_header, payload) in [(false, b"plain".as_slice()), (true, b"proxy".as_slice())] {
        let plain = encode_udp_response(target.local_addr().unwrap(), payload).unwrap();
        let wire = client_wire(&fixture.view, 7, &plain);
        let packet = if with_header {
            proxy_packet(claimed, listener, &wire)
        } else {
            wire
        };
        client.send_to(&packet, listener).await.unwrap();
        let (received, origin) = receive(&target).await;
        assert_eq!(received, payload);
        origins.push(origin);
    }
    assert_ne!(origins[0], origins[1]);
    let mut download = 0;
    for (origin, payload) in [
        (origins[0], b"plain-reply".as_slice()),
        (origins[1], b"proxy-reply".as_slice()),
    ] {
        target.send_to(payload, origin).await.unwrap();
        let (wire, source) = receive(&client).await;
        assert_eq!(source, listener);
        assert_eq!(
            plain_reply(&fixture.view, &wire),
            encode_udp_response(target.local_addr().unwrap(), payload).unwrap()
        );
        download += wire.len() as u64;
    }
    let counters = fixture.view.accounts[&7].meter.snapshot().unwrap();
    assert_eq!((counters.u, counters.d), (10, download));
    let sources: std::collections::BTreeSet<_> = fixture
        .services
        .events
        .capture()
        .unwrap()
        .alive
        .iter()
        .map(|entry| {
            assert_eq!(entry.user_id, 7);
            entry.ip
        })
        .collect();
    assert_eq!(
        sources,
        std::collections::BTreeSet::from([client.local_addr().unwrap().ip(), claimed.ip()])
    );
    native.stop().await;
    fixture.finish().await;
    assert_eq!(fixture.services.udp_session_slots.available_permits(), 4);
}

#[tokio::test]
async fn proxy_udp_separates_claims_and_transport_paths_and_reports_only_authenticated_sources() {
    for shared_transport in [true, false] {
        let mut fixture = Fixture::new(false, 4);
        Arc::get_mut(&mut fixture.services).unwrap().proxy_protocol =
            jz_runtime_transport::ProxyProtocolMode::Required;
        let native = Native::start(&fixture).await;
        let listener = native.socket.local_addr().unwrap();
        let target = socket().await;
        let proxy_a = Arc::new(socket().await);
        let proxy_b = if shared_transport {
            proxy_a.clone()
        } else {
            Arc::new(socket().await)
        };
        let source_a: SocketAddr = "198.51.100.7:42007".parse().unwrap();
        let source_b = if shared_transport {
            "198.51.100.8:42008".parse().unwrap()
        } else {
            source_a
        };
        let mut origins = Vec::new();
        for (proxy, source, payload) in [
            (&proxy_a, source_a, b"first".as_slice()),
            (&proxy_b, source_b, b"second".as_slice()),
        ] {
            let plain = encode_udp_response(target.local_addr().unwrap(), payload).unwrap();
            let wire = client_wire(&fixture.view, 7, &plain);
            proxy
                .send_to(&proxy_packet(source, listener, &wire), listener)
                .await
                .unwrap();
            let (received, origin) = receive(&target).await;
            assert_eq!(received, payload);
            origins.push(origin);
        }
        assert_ne!(origins[0], origins[1]);
        let mut expected_download = 0;
        for (proxy, origin, payload) in [
            (&proxy_a, origins[0], b"first-reply".as_slice()),
            (&proxy_b, origins[1], b"second-reply".as_slice()),
        ] {
            target.send_to(payload, origin).await.unwrap();
            let (wire, return_source) = receive(proxy).await;
            assert_eq!(return_source, listener);
            assert_eq!(
                plain_reply(&fixture.view, &wire),
                encode_udp_response(target.local_addr().unwrap(), payload).unwrap()
            );
            expected_download += wire.len() as u64;
        }
        let counters = fixture.view.accounts[&7].meter.snapshot().unwrap();
        assert_eq!(counters.u, 11);
        assert_eq!(counters.d, expected_download);
        let events = fixture.services.events.capture().unwrap();
        let actual: std::collections::BTreeSet<_> = events
            .alive
            .iter()
            .map(|entry| {
                assert_eq!(entry.user_id, 7);
                entry.ip
            })
            .collect();
        assert_eq!(
            actual,
            std::collections::BTreeSet::from([source_a.ip(), source_b.ip()])
        );
        native.stop().await;
        fixture.finish().await;
        assert_eq!(fixture.services.udp_session_slots.available_permits(), 4);
    }
}

#[tokio::test]
async fn proxy_udp_rejects_missing_header_and_unauthenticated_payload_without_billing() {
    let mut fixture = Fixture::new(false, 4);
    Arc::get_mut(&mut fixture.services).unwrap().proxy_protocol =
        jz_runtime_transport::ProxyProtocolMode::Required;
    let native = Native::start(&fixture).await;
    let listener = native.socket.local_addr().unwrap();
    let target = socket().await;
    let proxy = socket().await;
    let plain = encode_udp_response(target.local_addr().unwrap(), b"rejected").unwrap();
    let wire = client_wire(&fixture.view, 7, &plain);
    proxy.send_to(&wire, listener).await.unwrap();
    proxy
        .send_to(
            &proxy_packet(
                "198.51.100.7:42007".parse().unwrap(),
                listener,
                b"invalid SSR datagram",
            ),
            listener,
        )
        .await
        .unwrap();
    no_packet(&target).await;
    no_packet(&proxy).await;
    let counters = fixture.view.accounts[&7].meter.snapshot().unwrap();
    assert_eq!((counters.u, counters.d), (0, 0));
    assert!(fixture.services.events.capture().unwrap().alive.is_empty());
    assert_eq!(fixture.services.udp_session_slots.available_permits(), 4);
    native.stop().await;
    fixture.finish().await;
}
