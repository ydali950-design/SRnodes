use super::*;
use hickory_resolver::proto::op::Message;
use hickory_resolver::proto::rr::{
    rdata::{A, AAAA},
    RData, Record, RecordType,
};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use tokio::net::UdpSocket;

#[derive(Clone, Copy)]
enum Answer {
    V4,
    V6,
    Many,
    Silent,
}

struct Fixture {
    address: SocketAddr,
    seen: Arc<Mutex<Vec<(String, RecordType)>>>,
    received: Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Fixture {
    async fn start(answer: Answer) -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::new(tokio::sync::Notify::new());
        let task_seen = seen.clone();
        let task_received = received.clone();
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            loop {
                let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let request = Message::from_vec(&buffer[..length]).unwrap();
                let query = request.queries.first().unwrap();
                task_seen
                    .lock()
                    .unwrap()
                    .push((query.name().to_ascii(), query.query_type()));
                task_received.notify_one();
                if matches!(answer, Answer::Silent) {
                    continue;
                }
                let mut response = Message::response(request.metadata.id, request.metadata.op_code);
                response.metadata.authoritative = true;
                response.metadata.recursion_available = true;
                response.metadata.recursion_desired = request.metadata.recursion_desired;
                response.edns = request.edns.clone();
                response.add_query(query.clone());
                match (answer, query.query_type()) {
                    (Answer::V4, RecordType::A) => {
                        response.add_answer(Record::from_rdata(
                            query.name().clone(),
                            3600,
                            RData::A(A(Ipv4Addr::new(192, 0, 2, 7))),
                        ));
                    }
                    (Answer::V6, RecordType::AAAA) => {
                        response.add_answer(Record::from_rdata(
                            query.name().clone(),
                            3600,
                            RData::AAAA(AAAA("2001:db8::7".parse::<Ipv6Addr>().unwrap())),
                        ));
                    }
                    (Answer::Many, RecordType::A) => {
                        for last in 1..=20 {
                            response.add_answer(Record::from_rdata(
                                query.name().clone(),
                                3600,
                                RData::A(A(Ipv4Addr::new(192, 0, 2, last))),
                            ));
                        }
                    }
                    _ => {}
                }
                socket
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        Self {
            address,
            seen,
            received,
            task,
        }
    }

    fn resolver(&self) -> DnsResolver {
        self.resolver_with_ipv6(false)
    }

    fn resolver_with_ipv6(&self, ipv6: bool) -> DnsResolver {
        let mut resolver =
            DnsResolver::with_server_addresses_and_ipv6([self.address; 2], ipv6).unwrap();
        set_hosts(&mut resolver, Hosts::default());
        resolver
    }
}

fn set_hosts(resolver: &mut DnsResolver, hosts: Hosts) {
    let hosts = Arc::new(hosts);
    resolver.resolver.set_hosts(hosts.clone());
    resolver.hosts = hosts;
}

#[tokio::test]
async fn ipv6_capability_preserves_legacy_aaaa_first_and_a_fallback() {
    for answer in [Answer::V6, Answer::V4] {
        let fixture = Fixture::start(answer).await;
        let resolver = fixture.resolver_with_ipv6(true);
        let result = resolver
            .resolve(
                &TargetAddress::Domain("ipv6-order.example".into()),
                443,
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        let seen = fixture.seen.lock().unwrap();
        assert_eq!(seen.first().unwrap().1, RecordType::AAAA);
        match answer {
            Answer::V6 => {
                assert!(result.iter().all(SocketAddr::is_ipv6));
                assert!(seen.iter().all(|(_, kind)| *kind == RecordType::AAAA));
            }
            Answer::V4 => {
                assert!(result.iter().all(SocketAddr::is_ipv4));
                assert!(seen.iter().any(|(_, kind)| *kind == RecordType::A));
            }
            _ => unreachable!(),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn a_success_stops_before_aaaa_and_shared_cache_avoids_new_query() {
    let fixture = Fixture::start(Answer::V4).await;
    let resolver = fixture.resolver();
    let cancel = CancellationToken::new();
    let target = TargetAddress::Domain("dns-fixture.example".into());
    assert_eq!(
        resolver.resolve(&target, 443, &cancel).await.unwrap(),
        vec!["192.0.2.7:443".parse().unwrap()]
    );
    let first = fixture.seen.lock().unwrap().clone();
    assert!(!first.is_empty());
    assert!(first
        .iter()
        .all(|(name, kind)| name == "dns-fixture.example." && *kind == RecordType::A));
    resolver
        .clone()
        .resolve(&target, 8443, &cancel)
        .await
        .unwrap();
    assert_eq!(*fixture.seen.lock().unwrap(), first);
    assert_eq!(
        resolver.resolver.options().positive_max_ttl,
        Some(Duration::from_secs(300))
    );
    assert_eq!(resolver.resolver.options().cache_size, 1024);
    assert_eq!(
        resolver.resolver.options().ip_strategy,
        LookupIpStrategy::Ipv4thenIpv6
    );
}

#[tokio::test]
async fn empty_a_falls_back_to_aaaa_in_order() {
    let fixture = Fixture::start(Answer::V6).await;
    let resolver = fixture.resolver();
    let target = TargetAddress::Domain("v6-fixture.example".into());
    let addresses = resolver
        .resolve(&target, 443, &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(addresses, vec!["[2001:db8::7]:443".parse().unwrap()]);
    let seen = fixture.seen.lock().unwrap();
    let first_aaaa = seen
        .iter()
        .position(|(_, kind)| *kind == RecordType::AAAA)
        .unwrap();
    assert!(first_aaaa > 0);
    assert!(seen[..first_aaaa]
        .iter()
        .all(|(_, kind)| *kind == RecordType::A));
    assert!(seen[first_aaaa..]
        .iter()
        .all(|(_, kind)| *kind == RecordType::AAAA));
}

#[tokio::test]
async fn hosts_and_numeric_ips_make_no_dns_request() {
    let fixture = Fixture::start(Answer::Silent).await;
    let mut resolver = fixture.resolver();
    let mut hosts = Hosts::default();
    hosts
        .read_hosts_conf(b"192.0.2.18 hosts-fixture.example alias-fixture.example\n".as_slice())
        .unwrap();
    set_hosts(&mut resolver, hosts);
    let cancel = CancellationToken::new();
    for target in [
        TargetAddress::Ip("192.0.2.18".parse().unwrap()),
        TargetAddress::Domain("192.0.2.18".into()),
        TargetAddress::Domain("hosts-fixture.example".into()),
        TargetAddress::Domain("alias-fixture.example".into()),
    ] {
        assert_eq!(
            resolver.resolve(&target, 53, &cancel).await.unwrap(),
            vec!["192.0.2.18:53".parse().unwrap()]
        );
    }
    assert!(fixture.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn hosts_in_fallback_family_precede_preferred_network_answers() {
    for (ipv6, answer, source, expected) in [
        (
            true,
            Answer::V6,
            "192.0.2.18 hosts-fixture.example alias-fixture.example\n",
            "192.0.2.18:443",
        ),
        (
            false,
            Answer::V4,
            "2001:db8::18 hosts-fixture.example alias-fixture.example\n",
            "[2001:db8::18]:443",
        ),
    ] {
        let fixture = Fixture::start(answer).await;
        let mut resolver = fixture.resolver_with_ipv6(ipv6);
        let mut hosts = Hosts::default();
        hosts.read_hosts_conf(source.as_bytes()).unwrap();
        set_hosts(&mut resolver, hosts);
        let shared = resolver.clone();
        assert!(Arc::ptr_eq(&resolver.hosts, &shared.hosts));
        for host in ["hosts-fixture.example", "alias-fixture.example"] {
            assert_eq!(
                shared
                    .resolve(
                        &TargetAddress::Domain(host.into()),
                        443,
                        &CancellationToken::new(),
                    )
                    .await
                    .unwrap(),
                vec![expected.parse::<SocketAddr>().unwrap()]
            );
        }
        assert!(fixture.seen.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn dual_family_hosts_follow_preference_and_bound_unique_results() {
    for ipv6 in [false, true] {
        let fixture = Fixture::start(Answer::Silent).await;
        let mut resolver = fixture.resolver_with_ipv6(ipv6);
        let mut source = String::new();
        for last in 1..=20 {
            for _ in 0..2 {
                source.push_str(&format!(
                    "192.0.2.{last} hosts-fixture.example\n2001:db8::{last:x} hosts-fixture.example\n"
                ));
            }
        }
        let mut hosts = Hosts::default();
        hosts.read_hosts_conf(source.as_bytes()).unwrap();
        set_hosts(&mut resolver, hosts);
        let addresses = resolver
            .resolve(
                &TargetAddress::Domain("hosts-fixture.example".into()),
                443,
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        let expected: Vec<SocketAddr> = (1..=16)
            .map(|last| {
                if ipv6 {
                    format!("[2001:db8::{last:x}]:443").parse().unwrap()
                } else {
                    format!("192.0.2.{last}:443").parse().unwrap()
                }
            })
            .collect();
        assert_eq!(addresses, expected);
        assert!(fixture.seen.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn cancellation_interrupts_dns_and_queued_admission() {
    let fixture = Fixture::start(Answer::Silent).await;
    let resolver = fixture.resolver();
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    let task_resolver = resolver.clone();
    let task = tokio::spawn(async move {
        task_resolver
            .resolve(
                &TargetAddress::Domain("cancel-fixture.example".into()),
                443,
                &task_cancel,
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(1), fixture.received.notified())
        .await
        .unwrap();
    cancel.cancel();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap(),
        Err(RuntimeNetError::Cancelled)
    );
    let held = resolver
        .permits
        .acquire_many(MAX_CONCURRENT as u32)
        .await
        .unwrap();
    let cancel = CancellationToken::new();
    cancel.cancel();
    assert_eq!(
        resolver
            .resolve(
                &TargetAddress::Domain("queued-fixture.example".into()),
                443,
                &cancel
            )
            .await,
        Err(RuntimeNetError::Cancelled)
    );
    drop(held);
}

#[tokio::test(start_paused = true)]
async fn queue_time_is_included_in_total_deadline() {
    let resolver =
        DnsResolver::with_server_addresses(["127.0.0.1:5353".parse().unwrap(); 2]).unwrap();
    let _held = resolver
        .permits
        .acquire_many(MAX_CONCURRENT as u32)
        .await
        .unwrap();
    let start = tokio::time::Instant::now();
    assert_eq!(
        resolver
            .resolve(
                &TargetAddress::Domain("queued-fixture.example".into()),
                443,
                &CancellationToken::new()
            )
            .await,
        Err(RuntimeNetError::Timeout)
    );
    assert_eq!(start.elapsed(), TOTAL_TIMEOUT);
}

#[tokio::test]
async fn response_count_and_invalid_inputs_are_bounded() {
    let fixture = Fixture::start(Answer::Many).await;
    let resolver = fixture.resolver();
    let cancel = CancellationToken::new();
    assert_eq!(
        resolver
            .resolve(
                &TargetAddress::Domain("many-fixture.example".into()),
                443,
                &cancel
            )
            .await
            .unwrap()
            .len(),
        MAX_RESULTS
    );
    for host in [
        "",
        "-invalid.example",
        "bad..example",
        "bad/name",
        "bad name",
        "é.example",
    ] {
        assert_eq!(
            resolver
                .resolve(&TargetAddress::Domain(host.into()), 443, &cancel)
                .await,
            Err(RuntimeNetError::DnsInvalid)
        );
    }
    assert_eq!(
        resolver
            .resolve(
                &TargetAddress::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                0,
                &cancel
            )
            .await,
        Err(RuntimeNetError::DnsInvalid)
    );
    cancel.cancel();
    assert_eq!(
        resolver
            .resolve(
                &TargetAddress::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                443,
                &cancel
            )
            .await,
        Err(RuntimeNetError::Cancelled)
    );
    assert_eq!(
        RuntimeNetError::DnsFailed.to_string(),
        "runtime_dns_lookup_failed"
    );
}
