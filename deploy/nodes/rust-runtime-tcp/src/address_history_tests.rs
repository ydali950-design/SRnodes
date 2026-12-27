use super::*;
use jz_node_config::header::{ConnectType, TargetAddress};

fn header() -> TargetHeader {
    TargetHeader {
        address: TargetAddress::Domain("address-history.example".into()),
        port: 443,
        connect_type: ConnectType::Tcp,
    }
}

fn remember(context: &SessionContext, address: SocketAddr) {
    context
        .tcp_address_history(&header())
        .unwrap()
        .unwrap()
        .succeeded(address)
        .unwrap();
}

fn preferred(context: &SessionContext) -> Option<SocketAddr> {
    context
        .tcp_address_history(&header())
        .unwrap()
        .unwrap()
        .preferred()
}

async fn remembered_sequence<'a>(
    context: &'a SessionContext,
    lookup: impl AddressLookup,
    dial: impl FnMut(SocketAddr) -> Dial<'a>,
) -> Result<TcpStream, TransportError> {
    let history = context.tcp_address_history(&header())?;
    schedule(context, lookup, Instant::now(), &mut None, history, dial).await
}

#[tokio::test(start_paused = true)]
async fn successful_second_address_avoids_repeated_first_blackhole() {
    let (_registry, context) = setup();
    let targets = addresses(2);
    let healthy = targets[1];
    for expected in [ROTATE_AFTER, Duration::ZERO] {
        let (connected, _peer) = sockets().await;
        let mut connected = Some(connected);
        let probe = Arc::new(Probe::default());
        let start = Instant::now();
        let _stream = remembered_sequence(
            &context,
            TcpLookup::from_addresses(targets.clone()),
            |address| {
                if address == healthy {
                    probe.dial(address, Duration::ZERO, Ok(connected.take().unwrap()))
                } else {
                    probe.dial(address, Duration::from_secs(30), blackhole())
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(start.elapsed(), expected);
        assert_eq!(
            probe.starts.lock().unwrap().len(),
            if expected.is_zero() { 1 } else { 2 }
        );
        assert_eq!(probe.live.load(Ordering::SeqCst), 0);
    }
    assert_eq!(preferred(&context), Some(healthy));
    assert_eq!(
        (
            context.user.meter.snapshot().unwrap().u,
            context.user.meter.snapshot().unwrap().d
        ),
        (0, 0)
    );
}

#[tokio::test(start_paused = true)]
async fn preferred_failure_clears_it_and_tries_the_next_address_immediately() {
    let (_registry, context) = setup();
    let targets = addresses(2);
    remember(&context, targets[1]);
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let probe = Arc::new(Probe::default());
    let _stream = remembered_sequence(
        &context,
        TcpLookup::from_addresses(targets.clone()),
        |address| {
            let result = if address == targets[0] {
                Ok(connected.take().unwrap())
            } else {
                Err(io::Error::from(io::ErrorKind::ConnectionRefused))
            };
            probe.dial(address, Duration::ZERO, result)
        },
    )
    .await
    .unwrap();
    let starts = probe.starts.lock().unwrap();
    assert_eq!(
        starts.iter().map(|item| item.0).collect::<Vec<_>>(),
        vec![targets[1], targets[0]]
    );
    assert_eq!(starts[0].1, starts[1].1);
    assert_eq!(preferred(&context), Some(targets[0]));
}

#[tokio::test(start_paused = true)]
async fn fixed_window_expiry_gives_recovered_original_address_a_turn() {
    let (_registry, context) = setup();
    let targets = addresses(2);
    remember(&context, targets[1]);
    tokio::time::advance(Duration::from_secs(29)).await;
    remember(&context, targets[1]);
    tokio::time::advance(Duration::from_secs(1)).await;
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let mut starts = Vec::new();
    let _stream = remembered_sequence(
        &context,
        TcpLookup::from_addresses(targets.clone()),
        |address| {
            starts.push(address);
            Box::pin(std::future::ready(Ok(connected.take().unwrap())))
        },
    )
    .await
    .unwrap();
    assert_eq!(starts, vec![targets[0]]);
    assert_eq!(preferred(&context), Some(targets[0]));
}

#[tokio::test(start_paused = true)]
async fn changed_dns_never_injects_the_previous_success() {
    let (_registry, context) = setup();
    let targets = addresses(3);
    remember(&context, targets[0]);
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let mut starts = Vec::new();
    let _stream = remembered_sequence(
        &context,
        TcpLookup::from_addresses(targets[1..].to_vec()),
        |address| {
            starts.push(address);
            Box::pin(std::future::ready(Ok(connected.take().unwrap())))
        },
    )
    .await
    .unwrap();
    assert_eq!(starts, vec![targets[1]]);
    assert_eq!(preferred(&context), Some(targets[1]));
}

#[tokio::test(start_paused = true)]
async fn fallback_history_is_used_only_after_the_preferred_family_budget() {
    let (_registry, context) = setup();
    let first = addresses(2);
    let other: Vec<SocketAddr> = vec![
        "[2001:db8::1]:443".parse().unwrap(),
        "[2001:db8::2]:443".parse().unwrap(),
    ];
    remember(&context, other[1]);
    let (connected, _peer) = sockets().await;
    let start = Instant::now();
    let lookup = Batches(VecDeque::from([
        (start, Ok(first.clone())),
        (start + Duration::from_millis(100), Ok(other.clone())),
    ]));
    let mut connected = Some(connected);
    let probe = Arc::new(Probe::default());
    let _stream = remembered_sequence(&context, lookup, |address| {
        if address == other[0] {
            probe.dial(address, Duration::ZERO, Ok(connected.take().unwrap()))
        } else {
            probe.dial(address, Duration::from_secs(30), blackhole())
        }
    })
    .await
    .unwrap();
    let starts = probe.starts.lock().unwrap();
    assert_eq!(starts.len(), 4);
    assert_eq!(starts[0], (first[0], start));
    assert_eq!(starts[1], (first[1], start + ROTATE_AFTER));
    assert_eq!(starts[2], (other[1], start + FAMILY_BUDGET));
    assert_eq!(starts[3], (other[0], start + FAMILY_BUDGET + ROTATE_AFTER));
    assert_eq!(probe.maximum.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn successful_address_history_does_not_skip_the_preferred_family() {
    let (_registry, context) = setup();
    let v4 = addresses(2);
    let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    remember(&context, v4[1]);
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let _stream = remembered_sequence(
        &context,
        TcpLookup::from_addresses(vec![v4[0], v4[1], v6]),
        |address| {
            if address == v6 {
                probe.dial(address, Duration::ZERO, Ok(connected.take().unwrap()))
            } else {
                probe.dial(address, Duration::from_secs(30), blackhole())
            }
        },
    )
    .await
    .unwrap();
    let starts = probe.starts.lock().unwrap();
    assert_eq!(starts.len(), 3);
    assert_eq!(starts[0], (v4[1], start));
    assert_eq!(starts[1], (v4[0], start + ROTATE_AFTER));
    assert_eq!(starts[2], (v6, start + FAMILY_BUDGET));
}

#[tokio::test(start_paused = true)]
async fn confirmed_acl_denial_clears_history_without_a_socket() {
    let (_registry, mut context) = setup();
    let blocked = addresses(1)[0];
    remember(&context, blocked);
    Arc::make_mut(&mut context.user.config).policy =
        jz_node_config::AccessPolicy::parse("192.0.2.0/24", "", "").unwrap();
    let result = remembered_sequence(&context, TcpLookup::from_addresses(vec![blocked]), |_| {
        panic!("ACL denied address was dialed")
    })
    .await;
    assert!(matches!(result, Err(TransportError::Policy)));
    assert_eq!(preferred(&context), None);
}

#[tokio::test(start_paused = true)]
async fn cancelling_pending_preference_keeps_history_and_releases_permits() {
    let (_registry, context) = setup();
    let target = addresses(1)[0];
    remember(&context, target);
    let probe = Arc::new(Probe::default());
    let result = tokio::time::timeout(
        Duration::from_millis(500),
        remembered_sequence(
            &context,
            TcpLookup::from_addresses(vec![target]),
            |address| probe.dial(address, Duration::from_secs(30), blackhole()),
        ),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(preferred(&context), Some(target));
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
    assert_eq!(context.services.tcp_dial_slots.available_permits(), 4);
}

#[tokio::test(start_paused = true)]
async fn global_admission_timeout_does_not_mark_preferred_address_failed() {
    let (_registry, context) = setup();
    let target = addresses(1)[0];
    remember(&context, target);
    let held = context
        .services
        .tcp_dial_slots
        .acquire_many(4)
        .await
        .unwrap();
    let result = remembered_sequence(&context, TcpLookup::from_addresses(vec![target]), |_| {
        Box::pin(async { panic!("dial without admission") })
    })
    .await;
    assert!(matches!(result, Err(TransportError::Timeout)));
    assert_eq!(preferred(&context), Some(target));
    drop(held);
}

#[tokio::test(start_paused = true)]
async fn actual_preferred_socket_timeout_clears_history() {
    let (_registry, context) = setup();
    let target = addresses(1)[0];
    remember(&context, target);
    let result = remembered_sequence(&context, TcpLookup::from_addresses(vec![target]), |_| {
        Box::pin(std::future::pending())
    })
    .await;
    assert!(matches!(result, Err(TransportError::Timeout)));
    assert_eq!(preferred(&context), None);
    assert_eq!(context.services.tcp_dial_slots.available_permits(), 4);
}

#[tokio::test(start_paused = true)]
async fn preferred_rotation_clears_only_that_history_and_keeps_limits() {
    let (_registry, mut context) = setup();
    Arc::get_mut(&mut context.services).unwrap().tcp_dial_slots =
        Arc::new(tokio::sync::Semaphore::new(1));
    let targets = addresses(2);
    remember(&context, targets[1]);
    let start = Instant::now();
    let probe = Arc::new(Probe::default());
    let result = remembered_sequence(
        &context,
        TcpLookup::from_addresses(targets.clone()),
        |address| {
            let probe = probe.clone();
            Box::pin(async move {
                probe
                    .dial(address, Duration::from_secs(30), blackhole())
                    .await
            })
        },
    )
    .await;
    assert!(matches!(result, Err(TransportError::Timeout)));
    assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
    let starts = probe.starts.lock().unwrap();
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[0], (targets[1], start));
    assert_eq!(starts[1], (targets[0], start + ROTATE_AFTER));
    assert_eq!(preferred(&context), None);
    assert_eq!(probe.maximum.load(Ordering::SeqCst), 1);
    assert_eq!(context.services.tcp_dial_slots.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn late_old_connection_success_does_not_overwrite_newer_success() {
    let (_registry, context) = setup();
    let targets = addresses(2);
    let (old_stream, _old_peer) = sockets().await;
    let (new_stream, _new_peer) = sockets().await;
    let mut old_stream = Some(old_stream);
    let mut new_stream = Some(new_stream);
    let old = remembered_sequence(
        &context,
        TcpLookup::from_addresses(vec![targets[0]]),
        |_| {
            let stream = old_stream.take().unwrap();
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok(stream)
            })
        },
    );
    let newer = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        remembered_sequence(
            &context,
            TcpLookup::from_addresses(vec![targets[1]]),
            |_| Box::pin(std::future::ready(Ok(new_stream.take().unwrap()))),
        )
        .await
    };
    let (old, newer) = tokio::join!(old, newer);
    assert!(old.is_ok() && newer.is_ok());
    assert_eq!(preferred(&context), Some(targets[1]));
}
