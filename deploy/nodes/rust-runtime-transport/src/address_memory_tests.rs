use super::*;
use crate::tests::setup;
use jz_node_config::header::ConnectType;
use jz_node_relay::TrafficBook;
use std::sync::Arc;

fn header(domain: &str, port: u16) -> TargetHeader {
    TargetHeader {
        address: TargetAddress::Domain(domain.into()),
        port,
        connect_type: ConnectType::Tcp,
    }
}

fn address(last: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, last], 443))
}

#[tokio::test]
async fn success_starts_fixed_window_without_refreshing_same_or_new_winner() {
    let (_registry, _, context) = setup();
    let memory = TcpAddressMemory::default();
    let target = header("fixed-window.example", 443);
    let start = Instant::now();
    let initial = memory.begin_at(&context, &target, start).unwrap();
    assert_eq!(initial.preferred_at(start), None);
    initial
        .succeeded_at(address(1), start + Duration::from_secs(2))
        .unwrap();
    let repeat = memory
        .begin_at(&context, &target, start + Duration::from_secs(20))
        .unwrap();
    assert_eq!(
        repeat.preferred_at(start + Duration::from_secs(20)),
        Some(address(1))
    );
    repeat
        .succeeded_at(address(1), start + Duration::from_secs(20))
        .unwrap();
    let changed = memory
        .begin_at(&context, &target, start + Duration::from_secs(31))
        .unwrap();
    changed.failed(address(1));
    changed
        .succeeded_at(address(2), start + Duration::from_secs(31))
        .unwrap();
    let expired = memory
        .begin_at(&context, &target, start + Duration::from_secs(32))
        .unwrap();
    assert_eq!(expired.preferred_at(start + Duration::from_secs(32)), None);
}

#[tokio::test]
async fn failure_at_twenty_nine_seconds_preserves_original_window() {
    let (_registry, _, context) = setup();
    let memory = TcpAddressMemory::default();
    let target = header("failure-window.example", 443);
    let start = Instant::now();
    memory
        .begin_at(&context, &target, start)
        .unwrap()
        .succeeded_at(address(1), start)
        .unwrap();
    let retry = memory
        .begin_at(&context, &target, start + Duration::from_secs(29))
        .unwrap();
    retry.failed(address(1));
    retry
        .succeeded_at(address(2), start + Duration::from_secs(29))
        .unwrap();
    let original = memory.begin_at(&context, &target, start + WINDOW).unwrap();
    assert_eq!(original.preferred_at(start + WINDOW), None);
    original.succeeded_at(address(1), start + WINDOW).unwrap();
    assert_eq!(
        memory
            .begin_at(&context, &target, start + WINDOW)
            .unwrap()
            .preferred_at(start + WINDOW),
        Some(address(1))
    );
}

#[tokio::test]
async fn old_window_lease_cannot_restart_expired_window_even_without_new_begin() {
    let (_registry, _, context) = setup();
    let memory = TcpAddressMemory::default();
    let target = header("late-expiry.example", 443);
    let start = Instant::now();
    memory
        .begin_at(&context, &target, start)
        .unwrap()
        .succeeded_at(address(1), start)
        .unwrap();
    let old = memory
        .begin_at(&context, &target, start + Duration::from_secs(29))
        .unwrap();
    assert_eq!(old.preferred_at(start + WINDOW), None);
    old.succeeded_at(address(2), start + Duration::from_secs(31))
        .unwrap();
    let fresh = memory
        .begin_at(&context, &target, start + Duration::from_secs(31))
        .unwrap();
    assert_eq!(fresh.preferred_at(start + Duration::from_secs(31)), None);
    fresh
        .succeeded_at(address(3), start + Duration::from_secs(31))
        .unwrap();
    old.succeeded_at(address(2), start + Duration::from_secs(32))
        .unwrap();
    assert_eq!(
        memory
            .begin_at(&context, &target, start + Duration::from_secs(32))
            .unwrap()
            .preferred_at(start + Duration::from_secs(32)),
        Some(address(3))
    );
}

#[tokio::test]
async fn newer_connection_blocks_late_success_and_late_failure() {
    let (_registry, _, context) = setup();
    let memory = TcpAddressMemory::default();
    let target = header("out-of-order.example", 443);
    let now = Instant::now();
    memory
        .begin_at(&context, &target, now)
        .unwrap()
        .succeeded_at(address(1), now)
        .unwrap();
    let old = memory.begin_at(&context, &target, now).unwrap();
    let newer = memory.begin_at(&context, &target, now).unwrap();
    newer.succeeded_at(address(1), now).unwrap();
    old.failed(address(1));
    old.succeeded_at(address(2), now).unwrap();
    assert_eq!(
        memory
            .begin_at(&context, &target, now)
            .unwrap()
            .preferred_at(now),
        Some(address(1))
    );
}

#[tokio::test]
async fn dropped_connection_preserves_history_but_does_not_reauthorize_older_writer() {
    let (_registry, _, context) = setup();
    let memory = TcpAddressMemory::default();
    let target = header("cancelled-writer.example", 443);
    let now = Instant::now();
    memory
        .begin_at(&context, &target, now)
        .unwrap()
        .succeeded_at(address(1), now)
        .unwrap();
    let old = memory.begin_at(&context, &target, now).unwrap();
    drop(memory.begin_at(&context, &target, now).unwrap());
    old.succeeded_at(address(2), now).unwrap();
    assert_eq!(
        memory
            .begin_at(&context, &target, now)
            .unwrap()
            .preferred_at(now),
        Some(address(1))
    );
}

#[tokio::test]
async fn bounded_capacity_eviction_and_same_key_reinsertion_reject_old_lease() {
    let (_registry, _, context) = setup();
    let memory = TcpAddressMemory::default();
    let now = Instant::now();
    let target = header("evicted.example", 443);
    let old = memory.begin_at(&context, &target, now).unwrap();
    old.succeeded_at(address(1), now).unwrap();
    for index in 0..CAPACITY * 3 {
        let item = header(&format!("bounded-{index}.example"), 443);
        memory.begin_at(&context, &item, now).unwrap();
        let state = memory.0.lock().unwrap();
        assert!(state.entries.len() <= CAPACITY);
        assert_eq!(state.fifo.len(), state.entries.len());
    }
    assert!(!memory.0.lock().unwrap().entries.contains_key(&old.key));
    old.succeeded_at(address(2), now).unwrap();
    assert!(!memory.0.lock().unwrap().entries.contains_key(&old.key));
    let fresh = memory.begin_at(&context, &target, now).unwrap();
    assert_ne!(fresh.sequence, old.sequence);
    fresh.succeeded_at(address(1), now).unwrap();
    old.failed(address(1));
    old.succeeded_at(address(2), now).unwrap();
    assert_eq!(
        memory
            .begin_at(&context, &target, now)
            .unwrap()
            .preferred_at(now),
        Some(address(1))
    );
    assert_eq!(memory.0.lock().unwrap().entries.len(), CAPACITY);
    assert_eq!(memory.0.lock().unwrap().fifo.len(), CAPACITY);
}

#[tokio::test]
async fn repeated_begin_expiration_and_failure_do_not_grow_fifo() {
    let (_registry, _, context) = setup();
    let memory = TcpAddressMemory::default();
    let target = header("bounded-fifo.example", 443);
    let start = Instant::now();
    for second in 0..100 {
        let now = start + Duration::from_secs(second);
        let lease = memory.begin_at(&context, &target, now).unwrap();
        lease.failed(address(1));
        lease.succeeded_at(address(1), now).unwrap();
        let state = memory.0.lock().unwrap();
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.fifo.len(), 1);
        assert!(state.entries.contains_key(state.fifo.front().unwrap()));
    }
}

#[tokio::test]
async fn original_domain_target_port_and_services_are_separate() {
    let (_registry, _, context) = setup();
    let memory = TcpAddressMemory::default();
    let now = Instant::now();
    let target = header("Exact.example", 443);
    memory
        .begin_at(&context, &target, now)
        .unwrap()
        .succeeded_at(address(1), now)
        .unwrap();
    for separate in [
        header("exact.example", 443),
        header("Exact.example.", 443),
        header("Exact.example", 8443),
    ] {
        assert_eq!(
            memory
                .begin_at(&context, &separate, now)
                .unwrap()
                .preferred_at(now),
            None
        );
    }
    let separate = TcpAddressMemory::default();
    assert_eq!(
        separate
            .begin_at(&context, &target, now)
            .unwrap()
            .preferred_at(now),
        None
    );
}

#[tokio::test]
async fn real_meter_account_port_uid_and_generation_are_separate() {
    let (_registry, _, context) = setup();
    let memory = TcpAddressMemory::default();
    let target = header("identity.example", 443);
    let now = Instant::now();
    let mut book = TrafficBook::new(4).unwrap();
    let first = book.open_account(32001, 17).unwrap();
    let mut port_book = TrafficBook::new(1).unwrap();
    let other_port = port_book.open_account(32002, 17).unwrap();
    let mut uid_book = TrafficBook::new(1).unwrap();
    let other_uid = uid_book.open_account(32001, 18).unwrap();
    let mut one = context.clone();
    one.user.meter = first.clone();
    Arc::make_mut(&mut one.user.config).id = 17;
    Arc::make_mut(&mut one.user.config).port = 32001;
    one.account = one.user.after_authentication().unwrap();
    memory
        .begin_at(&one, &target, now)
        .unwrap()
        .succeeded_at(address(1), now)
        .unwrap();
    for meter in [other_port, other_uid] {
        let mut other = context.clone();
        other.user.meter = meter.clone();
        Arc::make_mut(&mut other.user.config).id = u32::try_from(meter.user_id()).unwrap();
        Arc::make_mut(&mut other.user.config).port = meter.port();
        other.account = other.user.after_authentication().unwrap();
        assert_eq!(
            memory
                .begin_at(&other, &target, now)
                .unwrap()
                .preferred_at(now),
            None
        );
    }
    book.retire(&first).unwrap();
    let replacement = book.open_account(32001, 17).unwrap();
    assert_ne!(replacement.generation(), first.generation());
    one.user.meter = replacement.clone();
    one.account = one.user.after_authentication().unwrap();
    assert_eq!(
        memory
            .begin_at(&one, &target, now)
            .unwrap()
            .preferred_at(now),
        None
    );
}

#[tokio::test]
async fn cancelled_or_revoked_context_cannot_record_success() {
    for revoke in [false, true] {
        let (mut registry, _, context) = setup();
        let target = header("revoked.example", 443);
        let lease = context.tcp_address_history(&target).unwrap().unwrap();
        if revoke {
            registry.retire_all().unwrap();
        } else {
            context.view.cancel.cancel();
        }
        assert!(matches!(
            lease.succeeded(address(1)),
            Err(TransportError::Cancelled)
        ));
        assert!(matches!(
            context.tcp_address_history(&target),
            Err(TransportError::Cancelled)
        ));
        assert!(context
            .services
            .tcp_address_memory
            .0
            .lock()
            .unwrap()
            .entries
            .values()
            .all(|entry| entry.preferred.is_none()));
    }
}

#[tokio::test]
async fn ip_literals_and_unbounded_or_empty_keys_do_not_enter_memory() {
    let (_registry, _, context) = setup();
    let memory = TcpAddressMemory::default();
    let now = Instant::now();
    let mut literal = header("unused.example", 443);
    literal.address = TargetAddress::Ip(address(1).ip());
    for target in [
        literal,
        header("192.0.2.1", 443),
        header("2001:db8::1", 443),
        header("", 443),
        header(&"x".repeat(MAX_DOMAIN_BYTES + 1), 443),
        header("valid.example", 0),
    ] {
        assert!(memory.begin_at(&context, &target, now).is_none());
    }
    assert!(memory.0.lock().unwrap().entries.is_empty());
    memory.0.lock().unwrap().sequence = u64::MAX;
    assert!(memory
        .begin_at(&context, &header("exhausted.example", 443), now)
        .is_none());
}
