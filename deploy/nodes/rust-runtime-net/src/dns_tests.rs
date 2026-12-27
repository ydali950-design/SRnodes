use super::*;
use hickory_resolver::lookup::Lookup;
use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::rr::{
    rdata::{A, AAAA, CNAME, SOA},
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
    V4SilentV6,
    V6SilentV4,
    Both,
    Negative,
    CnameV6,
}

struct Fixture {
    address: SocketAddr,
    seen: Arc<Mutex<Vec<(String, RecordType)>>>,
    received: Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Fixture {
    async fn start(answer: Answer) -> Self {
        Self::start_with_ttl(answer, 3600).await
    }

    async fn start_with_ttl(answer: Answer, ttl: u32) -> Self {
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
                if matches!(
                    (answer, query.query_type()),
                    (Answer::V4SilentV6, RecordType::AAAA) | (Answer::V6SilentV4, RecordType::A)
                ) {
                    continue;
                }
                let mut response = Message::response(request.metadata.id, request.metadata.op_code);
                response.metadata.authoritative = true;
                response.metadata.recursion_available = true;
                response.metadata.recursion_desired = request.metadata.recursion_desired;
                response.edns = request.edns.clone();
                response.add_query(query.clone());
                match (answer, query.query_type()) {
                    (Answer::V4 | Answer::V4SilentV6 | Answer::Both, RecordType::A) => {
                        response.add_answer(Record::from_rdata(
                            query.name().clone(),
                            ttl,
                            RData::A(A(Ipv4Addr::new(192, 0, 2, 7))),
                        ));
                    }
                    (Answer::V6 | Answer::V6SilentV4 | Answer::Both, RecordType::AAAA) => {
                        response.add_answer(Record::from_rdata(
                            query.name().clone(),
                            ttl,
                            RData::AAAA(AAAA("2001:db8::7".parse::<Ipv6Addr>().unwrap())),
                        ));
                    }
                    (Answer::Many, RecordType::A) => {
                        for last in 1..=20 {
                            response.add_answer(Record::from_rdata(
                                query.name().clone(),
                                ttl,
                                RData::A(A(Ipv4Addr::new(192, 0, 2, last))),
                            ));
                        }
                    }
                    (Answer::Negative, _) => {
                        response.metadata.response_code = ResponseCode::NXDomain;
                        response.add_authority(Record::from_rdata(
                            query.name().clone(),
                            ttl,
                            RData::SOA(SOA::new(
                                exact_name("ns.example").unwrap(),
                                exact_name("hostmaster.example").unwrap(),
                                1,
                                3600,
                                60,
                                86400,
                                ttl,
                            )),
                        ));
                    }
                    (Answer::CnameV6, RecordType::AAAA) => {
                        let target = exact_name("alias-target.example").unwrap();
                        response.add_answer(Record::from_rdata(
                            query.name().clone(),
                            ttl,
                            RData::CNAME(CNAME(target.clone())),
                        ));
                        response.add_answer(Record::from_rdata(
                            target,
                            ttl.saturating_add(30),
                            RData::AAAA(AAAA("2001:db8::7".parse::<Ipv6Addr>().unwrap())),
                        ));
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
async fn default_resolver_preference_is_ipv4_without_a_loopback_capability_probe() {
    let resolver =
        DnsResolver::with_server_addresses(["127.0.0.1:5353".parse().unwrap(); 2]).unwrap();
    assert_eq!(
        resolver.resolver.options().ip_strategy,
        LookupIpStrategy::Ipv4thenIpv6
    );
}

#[tokio::test]
async fn literal_lookup_has_one_exact_family_and_never_queries_dns() {
    let fixture = Fixture::start(Answer::Silent).await;
    let resolver = fixture.resolver_with_ipv6(true);
    for ip in ["192.0.2.18", "2001:db8::18"] {
        for target in [
            TargetAddress::Ip(ip.parse().unwrap()),
            TargetAddress::Domain(ip.into()),
        ] {
            let mut lookup = resolver
                .ordered_lookup(&target, 8443, &CancellationToken::new())
                .unwrap();
            assert_eq!(
                lookup.next().await.unwrap().unwrap(),
                vec![SocketAddr::new(ip.parse().unwrap(), 8443)]
            );
            assert!(!lookup.has_pending_family());
            assert!(lookup.next().await.is_none());
        }
    }
    assert!(fixture.seen.lock().unwrap().is_empty());
    let expected: Vec<SocketAddr> = vec![
        "127.0.0.1:1".parse().unwrap(),
        "127.0.0.1:2".parse().unwrap(),
    ];
    let mut lookup = TcpLookup::from_addresses(expected.clone());
    assert_eq!(lookup.next().await.unwrap().unwrap(), expected);
}

#[tokio::test]
async fn hosts_yield_separate_ordered_families_without_network_supplement() {
    let fixture = Fixture::start(Answer::Both).await;
    for ipv6 in [false, true] {
        let mut resolver = fixture.resolver_with_ipv6(ipv6);
        let mut hosts = Hosts::default();
        hosts
            .read_hosts_conf(
                b"192.0.2.18 ordered-hosts.example\n2001:db8::18 ordered-hosts.example\n"
                    .as_slice(),
            )
            .unwrap();
        set_hosts(&mut resolver, hosts);
        let cancel = CancellationToken::new();
        let target = TargetAddress::Domain("ordered-hosts.example".into());
        let mut lookup = resolver.ordered_lookup(&target, 443, &cancel).unwrap();
        for family in [ipv6, !ipv6] {
            let addresses = lookup.next().await.unwrap().unwrap();
            assert_eq!(addresses.len(), 1);
            assert_eq!(addresses[0].is_ipv6(), family);
        }
        assert!(!lookup.has_pending_family());
        let mut cancelled = resolver.ordered_lookup(&target, 443, &cancel).unwrap();
        cancel.cancel();
        assert_eq!(
            cancelled.next().await.unwrap(),
            Err(RuntimeNetError::Cancelled)
        );
    }
    assert!(fixture.seen.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn each_family_bounds_queue_time_from_its_first_poll_and_drop_advances() {
    let resolver =
        DnsResolver::with_server_addresses(["127.0.0.1:5353".parse().unwrap(); 2]).unwrap();
    let _held = resolver
        .permits
        .acquire_many(MAX_CONCURRENT as u32)
        .await
        .unwrap();
    let target = TargetAddress::Domain("ordered-queue.example".into());
    let mut lookup = resolver
        .ordered_lookup(&target, 443, &CancellationToken::new())
        .unwrap();
    tokio::time::advance(Duration::from_secs(20)).await;
    let started = tokio::time::Instant::now();
    assert_eq!(lookup.next().await.unwrap(), Err(RuntimeNetError::Timeout));
    assert_eq!(started.elapsed(), TOTAL_TIMEOUT);
    assert!(lookup.has_pending_family());
    let started = tokio::time::Instant::now();
    assert_eq!(lookup.next().await.unwrap(), Err(RuntimeNetError::Timeout));
    assert_eq!(started.elapsed(), TOTAL_TIMEOUT);
    assert!(!lookup.has_pending_family());

    let cancel = CancellationToken::new();
    let mut lookup = resolver.ordered_lookup(&target, 443, &cancel).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(1), lookup.next())
            .await
            .is_err()
    );
    assert!(lookup.has_pending_family());
    cancel.cancel();
    assert_eq!(
        lookup.next().await.unwrap(),
        Err(RuntimeNetError::Cancelled)
    );
    assert!(!lookup.has_pending_family());
}

#[tokio::test]
async fn preferred_dns_failure_does_not_start_fallback_until_requested() {
    for (answer, ipv6) in [(Answer::V6SilentV4, false), (Answer::V4SilentV6, true)] {
        let fixture = Fixture::start(answer).await;
        let resolver = fixture.resolver_with_ipv6(ipv6);
        let mut lookup = resolver
            .ordered_lookup(
                &TargetAddress::Domain("ordered-silent.example".into()),
                443,
                &CancellationToken::new(),
            )
            .unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(6), lookup.next())
            .await
            .unwrap()
            .unwrap()
            .is_err());
        let preferred = if ipv6 {
            RecordType::AAAA
        } else {
            RecordType::A
        };
        assert!(fixture
            .seen
            .lock()
            .unwrap()
            .iter()
            .all(|(_, kind)| *kind == preferred));
        let addresses = lookup.next().await.unwrap().unwrap();
        assert!(addresses.iter().all(|address| address.is_ipv6() != ipv6));
    }
}

#[tokio::test]
async fn ordered_lookup_queries_only_the_requested_family_in_preference_order() {
    for ipv6 in [false, true] {
        let fixture = Fixture::start(Answer::Both).await;
        let resolver = fixture.resolver_with_ipv6(ipv6);
        let cancel = CancellationToken::new();
        let mut lookup = resolver
            .ordered_lookup(
                &TargetAddress::Domain("tcp-fast-family.example".into()),
                443,
                &cancel,
            )
            .unwrap();
        assert!(lookup.has_pending_family());
        assert!(fixture.seen.lock().unwrap().is_empty());
        let addresses = tokio::time::timeout(Duration::from_secs(1), lookup.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].is_ipv6(), ipv6);
        let preferred = if ipv6 {
            RecordType::AAAA
        } else {
            RecordType::A
        };
        assert_eq!(fixture.seen.lock().unwrap().len(), 1);
        assert_eq!(fixture.seen.lock().unwrap()[0].1, preferred);
        assert!(lookup.has_pending_family());
        let addresses = lookup.next().await.unwrap().unwrap();
        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].is_ipv6(), !ipv6);
        assert_eq!(fixture.seen.lock().unwrap().len(), 2);
        assert!(!lookup.has_pending_family());
        assert!(lookup.next().await.is_none());
        drop(lookup);
        assert_eq!(resolver.permits.available_permits(), MAX_CONCURRENT);
    }
}

#[tokio::test]
async fn tcp_yields_both_families_and_shares_the_existing_dns_cache() {
    let fixture = Fixture::start(Answer::Both).await;
    let resolver = fixture.resolver();
    let cancel = CancellationToken::new();
    let target = TargetAddress::Domain("tcp-shared-cache.example".into());
    let mut lookup = resolver.tcp_lookup(&target, 443, &cancel).unwrap();
    let mut addresses = Vec::new();
    while let Some(batch) = lookup.next().await {
        addresses.extend(batch.unwrap());
    }
    assert_eq!(addresses.len(), 2);
    assert!(addresses.iter().any(SocketAddr::is_ipv4));
    assert!(addresses.iter().any(SocketAddr::is_ipv6));
    let queries = fixture.seen.lock().unwrap().len();
    assert_eq!(queries, 2);
    // The unchanged UDP resolver uses the A record from this same resolver/cache.
    assert!(resolver
        .resolve(&target, 443, &cancel)
        .await
        .unwrap()
        .iter()
        .all(SocketAddr::is_ipv4));
    assert_eq!(fixture.seen.lock().unwrap().len(), queries);
}

#[tokio::test]
async fn tcp_single_family_retains_all_sixteen_unique_dns_results() {
    let fixture = Fixture::start(Answer::Many).await;
    let resolver = fixture.resolver();
    let mut lookup = resolver
        .tcp_lookup(
            &TargetAddress::Domain("tcp-many.example".into()),
            443,
            &CancellationToken::new(),
        )
        .unwrap();
    let mut addresses = Vec::new();
    while let Some(batch) = lookup.next().await {
        if let Ok(batch) = batch {
            addresses.extend(batch);
        }
    }
    assert_eq!(addresses.len(), MAX_RESULTS);
    assert!(addresses.iter().all(SocketAddr::is_ipv4));
}

#[tokio::test]
async fn tcp_hosts_are_authoritative_and_numeric_targets_do_not_query_dns() {
    let fixture = Fixture::start(Answer::Both).await;
    let mut resolver = fixture.resolver_with_ipv6(true);
    let mut hosts = Hosts::default();
    hosts
        .read_hosts_conf(b"192.0.2.18 tcp-hosts.example\n".as_slice())
        .unwrap();
    set_hosts(&mut resolver, hosts);
    for target in [
        TargetAddress::Domain("tcp-hosts.example".into()),
        TargetAddress::Domain("192.0.2.18".into()),
        TargetAddress::Ip("192.0.2.18".parse().unwrap()),
    ] {
        let mut lookup = resolver
            .tcp_lookup(&target, 443, &CancellationToken::new())
            .unwrap();
        assert_eq!(
            lookup.next().await.unwrap().unwrap(),
            vec!["192.0.2.18:443".parse().unwrap()]
        );
        assert!(lookup.next().await.is_none());
    }
    assert!(fixture.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn tcp_cancelled_queued_family_lookups_release_shared_admission() {
    let fixture = Fixture::start(Answer::Silent).await;
    let resolver = fixture.resolver();
    let held = resolver
        .permits
        .acquire_many(MAX_CONCURRENT as u32)
        .await
        .unwrap();
    let cancel = CancellationToken::new();
    let mut lookup = resolver
        .tcp_lookup(
            &TargetAddress::Domain("tcp-queued.example".into()),
            443,
            &cancel,
        )
        .unwrap();
    let cancel_task = cancel.clone();
    let cancellation = async move {
        tokio::task::yield_now().await;
        cancel_task.cancel();
    };
    let (first, _) = tokio::join!(lookup.next(), cancellation);
    assert_eq!(first.unwrap().unwrap_err(), RuntimeNetError::Cancelled);
    assert_eq!(
        lookup.next().await.unwrap().unwrap_err(),
        RuntimeNetError::Cancelled
    );
    drop(held);
    assert_eq!(resolver.permits.available_permits(), MAX_CONCURRENT);
    assert!(fixture.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn explicit_ipv6_preference_queries_aaaa_first_and_falls_back_to_a() {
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
        let mut ordered = resolver
            .ordered_lookup(
                &TargetAddress::Domain("hosts-fixture.example".into()),
                443,
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(ordered.next().await.unwrap().unwrap(), expected);
        assert!(ordered.has_pending_family());
        let fallback = ordered.next().await.unwrap().unwrap();
        assert_eq!(fallback.len(), MAX_RESULTS);
        assert!(fallback.iter().all(|address| address.is_ipv6() != ipv6));
        assert!(!ordered.has_pending_family());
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

#[tokio::test]
async fn tcp_and_udp_hot_cache_bypass_full_admission() {
    for ipv6 in [false, true] {
        let fixture = Fixture::start(Answer::Both).await;
        let resolver = fixture.resolver_with_ipv6(ipv6);
        let cancel = CancellationToken::new();
        let target = TargetAddress::Domain("hot-both.example".into());
        let mut warm = resolver.tcp_lookup(&target, 443, &cancel).unwrap();
        while let Some(result) = warm.next().await {
            assert_eq!(result.unwrap().len(), 1);
        }
        let queries = fixture.seen.lock().unwrap().len();
        assert_eq!(queries, 2);
        let _held = resolver
            .permits
            .acquire_many(MAX_CONCURRENT as u32)
            .await
            .unwrap();
        let shared = resolver.clone();
        let udp = tokio::time::timeout(
            Duration::from_millis(100),
            shared.resolve(&target, 8443, &cancel),
        )
        .await
        .expect("warm UDP lookup must not wait for DNS admission")
        .unwrap();
        assert_eq!(udp.len(), 1);
        assert_eq!(udp[0].is_ipv6(), ipv6);
        assert_eq!(udp[0].port(), 8443);
        let mut tcp = shared.tcp_lookup(&target, 9443, &cancel).unwrap();
        for expected_ipv6 in [ipv6, !ipv6] {
            let batch = tokio::time::timeout(Duration::from_millis(100), tcp.next())
                .await
                .expect("warm TCP family must not wait for DNS admission")
                .unwrap()
                .unwrap();
            assert_eq!(batch.len(), 1);
            assert_eq!(batch[0].is_ipv6(), expected_ipv6);
            assert_eq!(batch[0].port(), 9443);
        }
        assert!(tcp.next().await.is_none());
        assert_eq!(resolver.permits.available_permits(), 0);
        assert_eq!(fixture.seen.lock().unwrap().len(), queries);
    }
}

#[tokio::test]
async fn udp_hot_cache_is_shared_with_tcp_without_querying_the_other_family() {
    for ipv6 in [false, true] {
        let fixture = Fixture::start(Answer::Both).await;
        let resolver = fixture.resolver_with_ipv6(ipv6);
        let target = TargetAddress::Domain("hot-udp-first.example".into());
        let cancel = CancellationToken::new();
        resolver.resolve(&target, 443, &cancel).await.unwrap();
        assert_eq!(fixture.seen.lock().unwrap().len(), 1);
        let _held = resolver
            .permits
            .acquire_many(MAX_CONCURRENT as u32)
            .await
            .unwrap();
        let mut tcp = resolver.tcp_lookup(&target, 9443, &cancel).unwrap();
        let batch = tokio::time::timeout(Duration::from_millis(100), tcp.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].is_ipv6(), ipv6);
        assert_eq!(batch[0].port(), 9443);
        drop(tcp);
        assert_eq!(fixture.seen.lock().unwrap().len(), 1);
        assert_eq!(resolver.permits.available_permits(), 0);
    }
}

#[tokio::test]
async fn udp_hot_fallback_does_not_skip_its_preferred_family() {
    let fixture = Fixture::start(Answer::V6).await;
    let resolver = fixture.resolver();
    let target = TargetAddress::Domain("hot-fallback.example".into());
    let cancel = CancellationToken::new();
    let expected = resolver.resolve(&target, 443, &cancel).await.unwrap();
    assert!(expected.iter().all(SocketAddr::is_ipv6));
    let queries = fixture.seen.lock().unwrap().len();
    let held = resolver
        .permits
        .acquire_many(MAX_CONCURRENT as u32)
        .await
        .unwrap();
    assert!(tokio::time::timeout(
        Duration::from_millis(50),
        resolver.resolve(&target, 443, &cancel),
    )
    .await
    .is_err());
    assert_eq!(fixture.seen.lock().unwrap().len(), queries);
    drop(held);
    assert_eq!(
        resolver.resolve(&target, 443, &cancel).await.unwrap(),
        expected
    );
}

#[tokio::test]
async fn hosts_in_the_other_family_override_a_hot_network_answer() {
    let fixture = Fixture::start(Answer::V4).await;
    let mut resolver = fixture.resolver();
    let target = TargetAddress::Domain("hot-hosts.example".into());
    let cancel = CancellationToken::new();
    resolver.resolve(&target, 443, &cancel).await.unwrap();
    let mut hosts = Hosts::default();
    hosts
        .read_hosts_conf(b"2001:db8::18 hot-hosts.example\n".as_slice())
        .unwrap();
    set_hosts(&mut resolver, hosts);
    let _held = resolver
        .permits
        .acquire_many(MAX_CONCURRENT as u32)
        .await
        .unwrap();
    let expected = vec!["[2001:db8::18]:8443".parse::<SocketAddr>().unwrap()];
    assert_eq!(
        resolver.resolve(&target, 8443, &cancel).await.unwrap(),
        expected
    );
    let mut tcp = resolver.tcp_lookup(&target, 8443, &cancel).unwrap();
    assert_eq!(tcp.next().await.unwrap().unwrap(), expected);
    assert!(tcp.next().await.is_none());
    assert_eq!(fixture.seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn hot_cache_preserves_cancellation_and_unused_families_start_their_budget_on_poll() {
    let fixture = Fixture::start(Answer::Both).await;
    let resolver = fixture.resolver();
    let target = TargetAddress::Domain("hot-cancel.example".into());
    let cancel = CancellationToken::new();
    let mut warm = resolver.tcp_lookup(&target, 443, &cancel).unwrap();
    while let Some(batch) = warm.next().await {
        batch.unwrap();
    }
    let _held = resolver
        .permits
        .acquire_many(MAX_CONCURRENT as u32)
        .await
        .unwrap();
    let mut tcp = resolver.tcp_lookup(&target, 443, &cancel).unwrap();
    cancel.cancel();
    assert_eq!(
        resolver.resolve(&target, 443, &cancel).await,
        Err(RuntimeNetError::Cancelled)
    );
    for _ in 0..2 {
        assert_eq!(tcp.next().await.unwrap(), Err(RuntimeNetError::Cancelled));
    }
    let mut delayed = resolver
        .tcp_lookup(&target, 443, &CancellationToken::new())
        .unwrap();
    // A caller may spend time dialing the previous family. An unpolled family
    // has not spent any DNS budget; the caller separately bounds the target.
    tokio::time::pause();
    tokio::time::advance(TOTAL_TIMEOUT + Duration::from_millis(1)).await;
    for ipv6 in [false, true] {
        let addresses = delayed.next().await.unwrap().unwrap();
        assert!(addresses.iter().all(|address| address.is_ipv6() == ipv6));
    }
    assert_eq!(fixture.seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_new_resolver_does_not_inherit_hot_addresses_from_old_servers() {
    let original = Fixture::start(Answer::V4).await;
    let replacement = Fixture::start(Answer::V6).await;
    let first = original.resolver();
    let second = replacement.resolver();
    let target = TargetAddress::Domain("hot-isolation.example".into());
    let cancel = CancellationToken::new();
    assert!(first
        .resolve(&target, 443, &cancel)
        .await
        .unwrap()
        .iter()
        .all(SocketAddr::is_ipv4));
    let held = second
        .permits
        .acquire_many(MAX_CONCURRENT as u32)
        .await
        .unwrap();
    assert!(tokio::time::timeout(
        Duration::from_millis(50),
        second.resolve(&target, 443, &cancel),
    )
    .await
    .is_err());
    assert!(replacement.seen.lock().unwrap().is_empty());
    drop(held);
    assert!(second
        .resolve(&target, 443, &cancel)
        .await
        .unwrap()
        .iter()
        .all(SocketAddr::is_ipv6));
    assert!(!replacement.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn expired_positive_addresses_cannot_bypass_full_admission() {
    let fixture = Fixture::start_with_ttl(Answer::V4, 2).await;
    let resolver = fixture.resolver();
    let target = TargetAddress::Domain("hot-expiry.example".into());
    let cancel = CancellationToken::new();
    resolver.resolve(&target, 443, &cancel).await.unwrap();
    assert_eq!(resolver.hot_cache.len(), 1);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let held = resolver
        .permits
        .acquire_many(MAX_CONCURRENT as u32)
        .await
        .unwrap();
    assert!(tokio::time::timeout(
        Duration::from_millis(50),
        resolver.resolve(&target, 443, &cancel),
    )
    .await
    .is_err());
    drop(held);
    resolver.resolve(&target, 443, &cancel).await.unwrap();
    assert_eq!(fixture.seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn negative_responses_keep_hickory_cache_and_expire_without_becoming_addresses() {
    let fixture = Fixture::start_with_ttl(Answer::Negative, 1).await;
    let resolver = fixture.resolver();
    let target = TargetAddress::Domain("hot-negative.example".into());
    let cancel = CancellationToken::new();
    assert_eq!(
        resolver.resolve(&target, 443, &cancel).await,
        Err(RuntimeNetError::DnsFailed)
    );
    let queries = fixture.seen.lock().unwrap().len();
    assert!(queries >= 2);
    let mut tcp = resolver.tcp_lookup(&target, 443, &cancel).unwrap();
    for _ in 0..2 {
        assert_eq!(tcp.next().await.unwrap(), Err(RuntimeNetError::DnsFailed));
    }
    assert_eq!(fixture.seen.lock().unwrap().len(), queries);
    assert_eq!(resolver.hot_cache.len(), 0);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(
        resolver.resolve(&target, 443, &cancel).await,
        Err(RuntimeNetError::DnsFailed)
    );
    assert!(fixture.seen.lock().unwrap().len() > queries);
    assert_eq!(resolver.hot_cache.len(), 0);
}

fn cached_lookup(query: &Query, valid_until: std::time::Instant) -> Lookup {
    Lookup::new_with_deadline(
        query.clone(),
        [Record::from_rdata(
            query.name().clone(),
            3600,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 7))),
        )],
        valid_until,
    )
}

#[test]
fn hot_cache_uses_lookup_deadline_without_extending_it_on_reads_or_reinsertion() {
    let cache = HotCache::default();
    let query = Query::query(exact_name("hot-deadline.example").unwrap(), RecordType::A);
    let now = std::time::Instant::now();
    let deadline = now + Duration::from_secs(10);
    let response = cached_lookup(&query, deadline);
    let addresses = vec!["192.0.2.7:443".parse::<SocketAddr>().unwrap()];
    cache.remember(query.clone(), &response, &addresses, now);
    assert_eq!(
        cache.get(&query, 8443, now),
        Some(vec!["192.0.2.7:8443".parse().unwrap()])
    );
    assert!(cache
        .get(&query, 443, now + Duration::from_secs(1))
        .is_some());
    // A repeated completion with a later deadline cannot renew a live entry.
    let repeated = cached_lookup(&query, deadline + Duration::from_secs(30));
    cache.remember(query.clone(), &repeated, &addresses, now);
    assert!(cache
        .get(&query, 443, deadline - Duration::from_secs(1))
        .is_none());
    assert!(cache
        .get(&query, 443, deadline + Duration::from_secs(1))
        .is_none());
    let empty = Query::query(exact_name("hot-empty.example").unwrap(), RecordType::A);
    cache.remember(empty.clone(), &response, &[], now);
    assert!(cache.get(&empty, 443, now).is_none());
    let expired = Query::query(
        exact_name("hot-already-expired.example").unwrap(),
        RecordType::A,
    );
    cache.remember(
        expired.clone(),
        &cached_lookup(&expired, now),
        &addresses,
        now,
    );
    assert!(cache.get(&expired, 443, now).is_none());
}

#[test]
fn hot_cache_capacity_and_result_count_are_bounded() {
    let cache = HotCache::default();
    let now = std::time::Instant::now();
    let deadline = now + Duration::from_secs(300);
    let addresses: Vec<SocketAddr> = (1..=20)
        .map(|last| SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), 443)))
        .collect();
    for index in 0..hot_cache::MAX_HOT_CACHE_ENTRIES {
        let query = Query::query(
            exact_name(&format!("hot-{index}.example")).unwrap(),
            RecordType::A,
        );
        cache.remember(
            query.clone(),
            &cached_lookup(&query, deadline),
            &addresses,
            now,
        );
    }
    assert_eq!(cache.len(), hot_cache::MAX_HOT_CACHE_ENTRIES);
    let first = Query::query(exact_name("hot-0.example").unwrap(), RecordType::A);
    assert_eq!(cache.get(&first, 443, now).unwrap().len(), MAX_RESULTS);
    cache.remember(
        first.clone(),
        &cached_lookup(&first, deadline),
        &addresses,
        now,
    );
    let next = Query::query(exact_name("hot-new.example").unwrap(), RecordType::A);
    cache.remember(
        next.clone(),
        &cached_lookup(&next, deadline),
        &addresses,
        now,
    );
    assert_eq!(cache.len(), hot_cache::MAX_HOT_CACHE_ENTRIES);
    assert!(cache.get(&first, 443, now).is_none());
    assert!(cache.get(&next, 443, now).is_some());
}

#[test]
fn hot_cache_margin_covers_query_scheduling_and_rejects_insufficient_ttl() {
    let cache = HotCache::default();
    let now = std::time::Instant::now();
    let query = Query::query(
        exact_name("hot-delayed-lookup.example").unwrap(),
        RecordType::A,
    );
    let response = cached_lookup(&query, now + Duration::from_secs(10));
    let addresses = vec!["192.0.2.7:443".parse::<SocketAddr>().unwrap()];
    // Model a lookup paused for three seconds before its result is retained.
    cache.remember(
        query.clone(),
        &response,
        &addresses,
        now - Duration::from_secs(3),
    );
    assert!(cache.get(&query, 443, now).is_some());
    assert!(cache
        .get(&query, 443, now + Duration::from_secs(6))
        .is_none());

    for ttl in [Duration::ZERO, Duration::from_secs(1)] {
        let short = Query::query(exact_name("hot-short-ttl.example").unwrap(), RecordType::A);
        cache.remember(
            short.clone(),
            &cached_lookup(&short, now + ttl),
            &addresses,
            now,
        );
        assert!(cache.get(&short, 443, now).is_none());
    }
    let paused = Query::query(
        exact_name("hot-paused-past-ttl.example").unwrap(),
        RecordType::A,
    );
    cache.remember(
        paused.clone(),
        &response,
        &addresses,
        now - Duration::from_secs(10),
    );
    assert!(cache.get(&paused, 443, now).is_none());
}

#[tokio::test]
async fn hickory_cache_reconstruction_and_hot_eviction_cannot_extend_original_expiry() {
    // Exercise ordinary records and a CNAME whose own TTL is shorter than the
    // terminal address record. Only Hickory sees the first native lookup.
    for (answer, ipv6, record_type) in [
        (Answer::V4, false, RecordType::A),
        (Answer::CnameV6, true, RecordType::AAAA),
    ] {
        let fixture = Fixture::start_with_ttl(answer, 2).await;
        let resolver = fixture.resolver_with_ipv6(ipv6);
        let name = exact_name("hot-native-prewarm.example").unwrap();
        let query = Query::query(name.clone(), record_type);
        let original = resolver.resolver.lookup(name, record_type).await.unwrap();
        let original_deadline = original.valid_until();
        // The CNAME branch must retain the shorter alias TTL, not terminal TTL.
        assert!(original_deadline <= std::time::Instant::now() + Duration::from_secs(2));
        assert_eq!(resolver.hot_cache.len(), 0);
        let cancel = CancellationToken::new();
        let target = TargetAddress::Domain("hot-native-prewarm.example".into());
        tokio::time::sleep(Duration::from_millis(300)).await;
        let expected = resolver.resolve(&target, 443, &cancel).await.unwrap();
        assert!(resolver
            .hot_cache
            .get(&query, 443, std::time::Instant::now())
            .is_some());
        assert_eq!(fixture.seen.lock().unwrap().len(), 1);

        // Remove only the new hot entry through its normal bounded FIFO. The
        // native Hickory response remains live, so re-filling must also subtract
        // the reconstruction margin even though there is no old hot deadline.
        let filler_addresses = [SocketAddr::from((Ipv4Addr::new(192, 0, 2, 99), 443))];
        for index in 0..hot_cache::MAX_HOT_CACHE_ENTRIES {
            let filler = Query::query(
                exact_name(&format!("eviction-{index}.example")).unwrap(),
                RecordType::A,
            );
            let now = std::time::Instant::now();
            resolver.hot_cache.remember(
                filler.clone(),
                &cached_lookup(&filler, now + Duration::from_secs(300)),
                &filler_addresses,
                now,
            );
        }
        assert!(resolver
            .hot_cache
            .get(&query, 443, std::time::Instant::now())
            .is_none());
        assert_eq!(
            resolver.resolve(&target, 443, &cancel).await.unwrap(),
            expected
        );
        assert_eq!(fixture.seen.lock().unwrap().len(), 1);
        assert!(resolver
            .hot_cache
            .get(&query, 443, std::time::Instant::now())
            .is_some());
        tokio::time::sleep_until(
            tokio::time::Instant::from_std(original_deadline) + Duration::from_millis(20),
        )
        .await;
        let _held = resolver
            .permits
            .acquire_many(MAX_CONCURRENT as u32)
            .await
            .unwrap();
        assert!(tokio::time::timeout(
            Duration::from_millis(50),
            resolver.resolve(&target, 443, &cancel),
        )
        .await
        .is_err());
        let mut tcp = resolver.tcp_lookup(&target, 443, &cancel).unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(50), tcp.next())
            .await
            .is_err());
        assert_eq!(fixture.seen.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn cname_fallback_hot_key_preserves_original_name_case_and_final_dot() {
    let fixture = Fixture::start_with_ttl(Answer::CnameV6, 30).await;
    let resolver = fixture.resolver();
    let cancel = CancellationToken::new();
    let original = TargetAddress::Domain("MiXeD-Alias.Example".into());
    let equivalent = TargetAddress::Domain("mixed-alias.example.".into());
    let expected = resolver.resolve(&original, 443, &cancel).await.unwrap();
    assert_eq!(
        expected,
        vec!["[2001:db8::7]:443".parse::<SocketAddr>().unwrap()]
    );
    let queries = fixture.seen.lock().unwrap().len();
    assert_eq!(queries, 2);
    let _held = resolver
        .permits
        .acquire_many(MAX_CONCURRENT as u32)
        .await
        .unwrap();
    let mut tcp = resolver.tcp_lookup(&equivalent, 8443, &cancel).unwrap();
    // Only AAAA is hot. Ordered lookup must first wait for A admission;
    // abandoning that family is the caller's explicit fallback boundary.
    assert!(tokio::time::timeout(Duration::from_millis(100), tcp.next())
        .await
        .is_err());
    assert!(tcp.has_pending_family());
    assert_eq!(resolver.permits.available_permits(), 0);
    assert_eq!(fixture.seen.lock().unwrap().len(), queries);
    // The original mixed-case name and its lowercase absolute form must still
    // share the CNAME result, even while every DNS permit remains unavailable.
    let actual = tokio::time::timeout(Duration::from_millis(100), tcp.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        actual,
        vec!["[2001:db8::7]:8443".parse::<SocketAddr>().unwrap()]
    );
    assert!(!tcp.has_pending_family());
    drop(tcp);
    // Only AAAA is hot; case normalization must not accidentally skip UDP's A.
    assert!(tokio::time::timeout(
        Duration::from_millis(50),
        resolver.resolve(&equivalent, 443, &cancel)
    )
    .await
    .is_err());
    assert_eq!(fixture.seen.lock().unwrap().len(), queries);
}
