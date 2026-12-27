use super::*;
use std::net::IpAddr;

fn fixture_with_dns(dns: &UdpSocket, ipv6: bool, limit: usize) -> Fixture {
    let mut fixture = Fixture::new(false, limit);
    fixture.services = Arc::new(
        Services::new(
            DnsResolver::with_server_addresses_and_ipv6([dns.local_addr().unwrap(); 2], ipv6)
                .unwrap(),
            4,
            limit,
        )
        .unwrap(),
    );
    fixture
}

fn domain(name: &str, port: u16, payload: &[u8]) -> UdpDatagram {
    UdpDatagram {
        header: TargetHeader {
            address: TargetAddress::Domain(name.into()),
            port,
            connect_type: ConnectType::Tcp,
        },
        payload: payload.to_vec(),
    }
}

// Minimal standard DNS wire fixtures avoid adding a second resolver dependency
// to this crate. We echo one exact question, return only A/AAAA, and use TTL=0
// so a fresh lookup cannot disguise an unintended per-packet DNS query.
fn question(packet: &[u8]) -> (u16, usize) {
    assert!(packet.len() >= 12);
    assert_eq!(&packet[4..6], &[0, 1]);
    let mut offset = 12;
    loop {
        let length = packet[offset] as usize;
        assert!(length < 64);
        offset += 1;
        if length == 0 {
            break;
        }
        offset += length;
    }
    assert_eq!(&packet[offset + 2..offset + 4], &[0, 1]);
    (
        u16::from_be_bytes([packet[offset], packet[offset + 1]]),
        offset + 4,
    )
}

async fn answer(dns: &UdpSocket, request: &[u8], peer: SocketAddr, ips: &[IpAddr]) {
    let (kind, end) = question(request);
    assert!(matches!(kind, 1 | 28));
    let matching: Vec<_> = ips
        .iter()
        .filter(|ip| (kind == 1 && ip.is_ipv4()) || (kind == 28 && ip.is_ipv6()))
        .collect();
    let mut response = request[..end].to_vec();
    response[2..4].copy_from_slice(&0x8580_u16.to_be_bytes());
    response[6..8].copy_from_slice(&(matching.len() as u16).to_be_bytes());
    response[8..12].fill(0);
    for ip in matching {
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&kind.to_be_bytes());
        response.extend_from_slice(&[0, 1, 0, 0, 0, 0]);
        match ip {
            IpAddr::V4(ip) => {
                response.extend_from_slice(&4_u16.to_be_bytes());
                response.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                response.extend_from_slice(&16_u16.to_be_bytes());
                response.extend_from_slice(&ip.octets());
            }
        }
    }
    dns.send_to(&response, peer).await.unwrap();
}

#[tokio::test]
async fn slow_dns_target_does_not_block_another_target_on_the_same_session() {
    let dns = socket().await;
    let fixture = fixture_with_dns(&dns, false, 2);
    let fast = socket().await;
    let denied = socket().await;
    let mut channel = UdpFactory::new().open(fixture.session(7)).unwrap();
    channel
        .requests
        .send(domain("slow.fixture.test.", 53, b"waiting"))
        .await
        .unwrap();
    receive(&dns).await;
    assert_eq!(fixture.services.udp_slots.available_permits(), 1);
    channel
        .requests
        .send(datagram(fast.local_addr().unwrap(), b"fast"))
        .await
        .unwrap();
    let (bytes, origin) = timeout(Duration::from_secs(1), receive(&fast))
        .await
        .unwrap();
    assert_eq!(bytes, b"fast");
    assert_eq!(fixture.services.udp_slots.available_permits(), 0);
    channel
        .requests
        .send(datagram(denied.local_addr().unwrap(), b"capacity"))
        .await
        .unwrap();
    no_packet(&denied).await;
    fast.send_to(b"healthy", origin).await.unwrap();
    assert_eq!(response(&mut channel).await.payload, b"healthy");
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 4);
    channel.cancel.cancel();
    closed(&mut channel).await;
    assert_eq!(fixture.services.udp_slots.available_permits(), 2);
    assert_eq!(fixture.services.udp_session_slots.available_permits(), 2);
    fixture.finish().await;
}

#[tokio::test]
async fn successful_domain_association_keeps_its_socket_without_requerying_dns() {
    let dns = socket().await;
    let fixture = fixture_with_dns(&dns, false, 4);
    let first = socket().await;
    let port = first.local_addr().unwrap().port();
    let replacement = UdpSocket::bind(("127.0.0.2", port)).await.unwrap();
    let mut channel = UdpFactory::new().open(fixture.session(7)).unwrap();
    let name = "MiXeD.stable.fixture.test.";
    channel
        .requests
        .send(domain(name, port, b"first"))
        .await
        .unwrap();
    let (query, peer) = receive(&dns).await;
    assert_eq!(question(&query).0, 1);
    answer(&dns, &query, peer, &[first.local_addr().unwrap().ip()]).await;
    let (_, origin) = receive(&first).await;
    channel
        .requests
        .send(domain(name, port, b"second"))
        .await
        .unwrap();
    let (bytes, second_origin) = receive(&first).await;
    assert_eq!(bytes, b"second");
    assert_eq!(origin, second_origin);
    no_packet(&dns).await;
    no_packet(&replacement).await;

    // A new session really observes the TTL-zero replacement answer. The live
    // association's stability above was not an accidentally retained DNS cache.
    let other = UdpFactory::new().open(fixture.session(7)).unwrap();
    other
        .requests
        .send(domain(name, port, b"new"))
        .await
        .unwrap();
    let (query, peer) = receive(&dns).await;
    assert_eq!(question(&query).0, 1);
    answer(
        &dns,
        &query,
        peer,
        &[replacement.local_addr().unwrap().ip()],
    )
    .await;
    assert_eq!(receive(&replacement).await.0, b"new");
    first.send_to(b"still-first", origin).await.unwrap();
    assert_eq!(response(&mut channel).await.payload, b"still-first");
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 14);
    drop((channel, other));
    fixture.finish().await;
}

#[tokio::test]
async fn empty_first_send_and_absent_reply_never_select_another_address() {
    let dns = socket().await;
    let fixture = fixture_with_dns(&dns, false, 2);
    let first = socket().await;
    let port = first.local_addr().unwrap().port();
    let second = UdpSocket::bind(("127.0.0.2", port)).await.unwrap();
    let channel = UdpFactory::new().open(fixture.session(7)).unwrap();
    let name = "empty.fixture.test.";
    channel
        .requests
        .send(domain(name, port, b""))
        .await
        .unwrap();
    let (query, peer) = receive(&dns).await;
    answer(
        &dns,
        &query,
        peer,
        &[
            first.local_addr().unwrap().ip(),
            second.local_addr().unwrap().ip(),
        ],
    )
    .await;
    let (bytes, origin) = receive(&first).await;
    assert!(bytes.is_empty());
    // Deliberately withhold every reply. A later packet still uses the first
    // target and source socket; there is no response-based replay or migration.
    no_packet(&second).await;
    channel
        .requests
        .send(domain(name, port, b"later"))
        .await
        .unwrap();
    let (bytes, later_origin) = receive(&first).await;
    assert_eq!(bytes, b"later");
    assert_eq!(origin, later_origin);
    no_packet(&second).await;
    no_packet(&dns).await;
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 5);
    drop(channel);
    fixture.finish().await;
}

#[tokio::test]
async fn each_preference_queries_the_other_family_only_after_no_address() {
    for ipv6 in [false, true] {
        let dns = socket().await;
        let fixture = fixture_with_dns(&dns, ipv6, 2);
        let target = if ipv6 {
            socket().await
        } else {
            UdpSocket::bind("[::1]:0").await.unwrap()
        };
        let address = target.local_addr().unwrap();
        let channel = UdpFactory::new().open(fixture.session(7)).unwrap();
        channel
            .requests
            .send(domain(
                "fallback.fixture.test.",
                address.port(),
                b"fallback",
            ))
            .await
            .unwrap();
        let (query, peer) = receive(&dns).await;
        assert_eq!(question(&query).0, if ipv6 { 28 } else { 1 });
        answer(&dns, &query, peer, &[]).await;
        let (query, peer) = receive(&dns).await;
        assert_eq!(question(&query).0, if ipv6 { 1 } else { 28 });
        answer(&dns, &query, peer, &[address.ip()]).await;
        assert_eq!(receive(&target).await.0, b"fallback");
        no_packet(&dns).await;
        assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 8);
        drop(channel);
        fixture.finish().await;
    }
}

#[tokio::test]
async fn preferred_family_success_does_not_start_the_other_dns_query() {
    for ipv6 in [false, true] {
        let dns = socket().await;
        let fixture = fixture_with_dns(&dns, ipv6, 2);
        let target = if ipv6 {
            UdpSocket::bind("[::1]:0").await.unwrap()
        } else {
            socket().await
        };
        let address = target.local_addr().unwrap();
        let channel = UdpFactory::new().open(fixture.session(7)).unwrap();
        channel
            .requests
            .send(domain(
                "preferred.fixture.test.",
                address.port(),
                b"preferred",
            ))
            .await
            .unwrap();
        let (query, peer) = receive(&dns).await;
        assert_eq!(question(&query).0, if ipv6 { 28 } else { 1 });
        answer(&dns, &query, peer, &[address.ip()]).await;
        assert_eq!(receive(&target).await.0, b"preferred");
        no_packet(&dns).await;
        assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 9);
        drop(channel);
        fixture.finish().await;
    }
}

#[tokio::test]
async fn cancelled_dns_and_queued_packets_cannot_send_a_late_answer() {
    for retire in [false, true] {
        let dns = socket().await;
        let mut fixture = fixture_with_dns(&dns, false, 2);
        let target = socket().await;
        let address = target.local_addr().unwrap();
        let mut channel = UdpFactory::new().open(fixture.session(7)).unwrap();
        let name = "cancel.fixture.test.";
        channel
            .requests
            .send(domain(name, address.port(), b"pending"))
            .await
            .unwrap();
        let (query, peer) = receive(&dns).await;
        for _ in 0..32 {
            channel
                .requests
                .send(domain(name, address.port(), b"queued"))
                .await
                .unwrap();
        }
        if retire {
            fixture.registry.retire_all().unwrap();
        } else {
            channel.cancel.cancel();
        }
        closed(&mut channel).await;
        answer(&dns, &query, peer, &[address.ip()]).await;
        no_packet(&target).await;
        assert!(channel.requests.is_closed());
        assert_eq!(fixture.services.udp_slots.available_permits(), 2);
        assert_eq!(fixture.services.udp_session_slots.available_permits(), 2);
        assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
        fixture.finish().await;
    }
}
