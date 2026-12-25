use super::*;
use crate::tests::setup;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[path = "address_history_tests.rs"]
mod history;

// Scheduling tests start paused before creating sockets. Tokio 1.55.0 rounds
// timer deadlines upward to milliseconds relative to TimeSource::start_time;
// pausing after real socket setup leaves a fractional-tick clock base, so even
// sleep(0) can advance it. Starting paused preserves exact timing assertions.
struct Batches(VecDeque<(Instant, Result<Vec<SocketAddr>, RuntimeNetError>)>);
impl AddressLookup for Batches {
    async fn next(&mut self) -> Option<Result<Vec<SocketAddr>, RuntimeNetError>> {
        let (ready, _) = self.0.front()?;
        tokio::time::sleep_until(*ready).await;
        self.0.pop_front().map(|(_, result)| result)
    }
}

#[derive(Default)]
struct Probe {
    live: AtomicUsize,
    maximum: AtomicUsize,
    starts: Mutex<Vec<(SocketAddr, Instant)>>,
}
struct Live(Arc<Probe>);
impl Drop for Live {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::SeqCst);
    }
}
impl Probe {
    fn dial(
        self: &Arc<Self>,
        address: SocketAddr,
        delay: Duration,
        result: io::Result<TcpStream>,
    ) -> Dial<'static> {
        let live = self.live.fetch_add(1, Ordering::SeqCst) + 1;
        self.maximum.fetch_max(live, Ordering::SeqCst);
        self.starts.lock().unwrap().push((address, Instant::now()));
        let guard = Live(self.clone());
        Box::pin(async move {
            let _guard = guard;
            tokio::time::sleep(delay).await;
            result
        })
    }
}

fn blackhole() -> io::Result<TcpStream> {
    Err(io::Error::from(io::ErrorKind::TimedOut))
}
fn addresses(count: u8) -> Vec<SocketAddr> {
    (1..=count)
        .map(|last| SocketAddr::from(([192, 0, 2, last], 443)))
        .collect()
}

async fn sockets() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (stream, accepted) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    (stream.unwrap(), accepted.unwrap().0)
}

#[tokio::test(start_paused = true)]
async fn single_address_keeps_ten_seconds_and_records_one_timeout() {
    let (_registry, mut context) = setup();
    Arc::get_mut(&mut context.services).unwrap().tcp_dial_slots =
        Arc::new(tokio::sync::Semaphore::new(1));
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let error = race(
        &context,
        TcpLookup::from_addresses(addresses(1)),
        start,
        |address| probe.dial(address, Duration::from_secs(30), blackhole()),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, TransportError::Timeout));
    assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
    assert_eq!(probe.starts.lock().unwrap().len(), 1);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
    assert_eq!(context.services.tcp_dial_slots.available_permits(), 1);
    let summaries = context.services.connect_diagnostics.take();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].to_string(), "event=target_connect_attempt_summary family=ipv4 outcome=timed_out count=1 elapsed_ms_total=10000 elapsed_ms_max=10000");
}

#[tokio::test(start_paused = true)]
async fn slow_dns_does_not_shorten_the_single_address_connection_deadline() {
    let (_registry, context) = setup();
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let lookup = Batches(VecDeque::from([(
        start + Duration::from_secs(4),
        Ok(addresses(1)),
    )]));
    let error = race(&context, lookup, start, |address| {
        probe.dial(address, Duration::from_secs(30), blackhole())
    })
    .await
    .unwrap_err();
    assert!(matches!(error, TransportError::Timeout));
    assert_eq!(start.elapsed(), Duration::from_secs(14));
    let starts = probe.starts.lock().unwrap();
    assert_eq!(starts.len(), 1);
    assert_eq!(starts[0].1.duration_since(start), Duration::from_secs(4));
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn ninth_address_of_single_family_remains_available() {
    let (_registry, context) = setup();
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let targets = addresses(16);
    let healthy = targets[8];
    let probe = Arc::new(Probe::default());
    let _stream = race(
        &context,
        TcpLookup::from_addresses(targets),
        Instant::now(),
        |address| {
            let result = if address == healthy {
                Ok(connected.take().unwrap())
            } else {
                Err(io::Error::from(io::ErrorKind::ConnectionRefused))
            };
            probe.dial(address, Duration::ZERO, result)
        },
    )
    .await
    .unwrap();
    assert_eq!(probe.starts.lock().unwrap().len(), 9);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn ready_connection_at_rotation_boundary_is_not_discarded() {
    let (_registry, context) = setup();
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let targets = addresses(5);
    let first = targets[0];
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let _stream = race(
        &context,
        TcpLookup::from_addresses(targets),
        start,
        |address| {
            if address == first {
                probe.dial(address, ROTATE_AFTER, Ok(connected.take().unwrap()))
            } else {
                probe.dial(address, Duration::from_secs(30), blackhole())
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(start.elapsed(), ROTATE_AFTER);
    assert_eq!(probe.starts.lock().unwrap().len(), 4);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn global_dial_slots_bound_socket_polls_across_sessions() {
    let (_registry, context) = setup();
    let second = context.clone();
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let first_connection = context.guard(race(
        &context,
        TcpLookup::from_addresses(addresses(8)),
        start,
        |address| {
            let probe = probe.clone();
            Box::pin(async move {
                probe
                    .dial(address, Duration::from_secs(30), blackhole())
                    .await
            })
        },
    ));
    let second_connection = second.guard(race(
        &second,
        TcpLookup::from_addresses(addresses(8)),
        start,
        |address| {
            let probe = probe.clone();
            Box::pin(async move {
                probe
                    .dial(address, Duration::from_secs(30), blackhole())
                    .await
            })
        },
    ));
    let cancellation = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        context.view.cancel.cancel();
    };
    let (first, second_result, _) = tokio::join!(first_connection, second_connection, cancellation);
    assert!(matches!(first, Err(TransportError::Cancelled)));
    assert!(matches!(second_result, Err(TransportError::Cancelled)));
    assert_eq!(probe.maximum.load(Ordering::SeqCst), 4);
    assert_eq!(probe.starts.lock().unwrap().len(), 4);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
    assert_eq!(context.services.tcp_dial_slots.available_permits(), 4);
}

#[tokio::test(start_paused = true)]
async fn global_dial_admission_wait_is_bounded_and_cancellable() {
    let (_registry, context) = setup();
    let held = context
        .services
        .tcp_dial_slots
        .acquire_many(4)
        .await
        .unwrap();
    let start = Instant::now();
    let error = race(
        &context,
        TcpLookup::from_addresses(addresses(1)),
        start,
        |_| Box::pin(async { panic!("socket operation ran without global admission") }),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, TransportError::Timeout));
    assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
    drop(held);
    assert_eq!(context.services.tcp_dial_slots.available_permits(), 4);
}

#[tokio::test(start_paused = true)]
async fn one_global_slot_rotates_blackhole_for_the_second_waiting_address() {
    let (_registry, mut context) = setup();
    Arc::get_mut(&mut context.services).unwrap().tcp_dial_slots =
        Arc::new(tokio::sync::Semaphore::new(1));
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let targets = addresses(2);
    let healthy = targets[1];
    let probe = Arc::new(Probe::default());
    let mut scheduled = Vec::new();
    let start = Instant::now();
    let _stream = race(
        &context,
        TcpLookup::from_addresses(targets),
        start,
        |address| {
            scheduled.push((address, Instant::now()));
            let (delay, result) = if address == healthy {
                (Duration::ZERO, Ok(connected.take().unwrap()))
            } else {
                (Duration::from_secs(30), blackhole())
            };
            let probe = probe.clone();
            Box::pin(async move { probe.dial(address, delay, result).await })
        },
    )
    .await
    .unwrap();
    assert_eq!(scheduled.len(), 2);
    assert_eq!(scheduled[1].1.duration_since(start), STAGGER);
    let starts = probe.starts.lock().unwrap();
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[0].1.duration_since(start), Duration::ZERO);
    assert_eq!(starts[1].0, healthy);
    assert_eq!(starts[1].1.duration_since(start), ROTATE_AFTER);
    assert_eq!(start.elapsed(), ROTATE_AFTER);
    assert_eq!(probe.maximum.load(Ordering::SeqCst), 1);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
    assert_eq!(context.services.tcp_dial_slots.available_permits(), 1);
    assert_eq!(context.user.meter.snapshot().unwrap().u, 0);
    assert_eq!(context.user.meter.snapshot().unwrap().d, 0);
    let summaries: Vec<_> = context
        .services
        .connect_diagnostics
        .take()
        .into_iter()
        .map(|row| row.to_string())
        .collect();
    assert_eq!(summaries.len(), 2);
    assert!(summaries.iter().any(|row| row == "event=target_connect_attempt_summary family=ipv4 outcome=timed_out count=1 elapsed_ms_total=3000 elapsed_ms_max=3000"));
    assert!(summaries.iter().any(|row| row == "event=target_connect_attempt_summary family=ipv4 outcome=connected count=1 elapsed_ms_total=2750 elapsed_ms_max=2750"));
}

#[tokio::test(start_paused = true)]
async fn global_admission_wait_does_not_consume_socket_rotation_budget() {
    let (_registry, mut context) = setup();
    Arc::get_mut(&mut context.services).unwrap().tcp_dial_slots =
        Arc::new(tokio::sync::Semaphore::new(1));
    let held = context.services.tcp_dial_slots.acquire().await.unwrap();
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let targets = addresses(2);
    let healthy = targets[1];
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let connection = race(
        &context,
        TcpLookup::from_addresses(targets),
        start,
        |address| {
            let (delay, result) = if address == healthy {
                (Duration::ZERO, Ok(connected.take().unwrap()))
            } else {
                (Duration::from_secs(30), blackhole())
            };
            let probe = probe.clone();
            Box::pin(async move { probe.dial(address, delay, result).await })
        },
    );
    let release = async move {
        tokio::time::sleep(Duration::from_secs(4)).await;
        drop(held);
    };
    let (result, ()) = tokio::join!(connection, release);
    let _stream = result.unwrap();
    let starts = probe.starts.lock().unwrap();
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[0].1.duration_since(start), Duration::from_secs(4));
    assert_eq!(starts[1].0, healthy);
    assert_eq!(starts[1].1.duration_since(start), Duration::from_secs(7));
    assert_eq!(start.elapsed(), Duration::from_secs(7));
    assert_eq!(probe.maximum.load(Ordering::SeqCst), 1);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
    assert_eq!(context.services.tcp_dial_slots.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn one_global_slot_keeps_the_last_socket_until_the_total_deadline() {
    let (_registry, mut context) = setup();
    Arc::get_mut(&mut context.services).unwrap().tcp_dial_slots =
        Arc::new(tokio::sync::Semaphore::new(1));
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let error = race(
        &context,
        TcpLookup::from_addresses(addresses(2)),
        start,
        |address| {
            let probe = probe.clone();
            Box::pin(async move {
                probe
                    .dial(address, Duration::from_secs(30), blackhole())
                    .await
            })
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(error, TransportError::Timeout));
    let starts = probe.starts.lock().unwrap();
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[0].1.duration_since(start), Duration::ZERO);
    assert_eq!(starts[1].1.duration_since(start), ROTATE_AFTER);
    assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
    assert_eq!(probe.maximum.load(Ordering::SeqCst), 1);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
    assert_eq!(context.services.tcp_dial_slots.available_permits(), 1);
    let summaries = context.services.connect_diagnostics.take();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].to_string(), "event=target_connect_attempt_summary family=ipv4 outcome=timed_out count=2 elapsed_ms_total=12750 elapsed_ms_max=9750");
}

#[tokio::test(start_paused = true)]
async fn one_queued_address_only_rotates_one_of_simultaneously_admitted_sockets() {
    let (_registry, context) = setup();
    let held = context
        .services
        .tcp_dial_slots
        .acquire_many(4)
        .await
        .unwrap();
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let targets = addresses(5);
    let healthy = targets[1];
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let connection = race(
        &context,
        TcpLookup::from_addresses(targets),
        start,
        |address| {
            let (delay, result) = if address == healthy {
                (Duration::from_millis(3100), Ok(connected.take().unwrap()))
            } else {
                (Duration::from_secs(30), blackhole())
            };
            let probe = probe.clone();
            Box::pin(async move { probe.dial(address, delay, result).await })
        },
    );
    let release = async move {
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(held);
    };
    let (result, ()) = tokio::join!(connection, release);
    let _stream = result.unwrap();
    assert_eq!(start.elapsed(), Duration::from_millis(4100));
    let starts = probe.starts.lock().unwrap();
    assert_eq!(starts.len(), 5);
    assert!(starts[..4]
        .iter()
        .all(|(_, started)| started.duration_since(start) == Duration::from_secs(1)));
    assert_eq!(starts[4].1.duration_since(start), Duration::from_secs(4));
    assert_eq!(probe.maximum.load(Ordering::SeqCst), MAX_IN_FLIGHT);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
    assert_eq!(context.services.tcp_dial_slots.available_permits(), 4);
    let summaries: Vec<_> = context
        .services
        .connect_diagnostics
        .take()
        .into_iter()
        .map(|row| row.to_string())
        .collect();
    assert!(summaries.iter().any(|row| row == "event=target_connect_attempt_summary family=ipv4 outcome=timed_out count=1 elapsed_ms_total=4000 elapsed_ms_max=4000"));
}

#[tokio::test(start_paused = true)]
async fn sixteen_blackholes_rotate_without_exceeding_four_sockets_or_total_deadline() {
    let (_registry, context) = setup();
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let error = race(
        &context,
        TcpLookup::from_addresses(addresses(16)),
        start,
        |address| probe.dial(address, Duration::from_secs(30), blackhole()),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, TransportError::Timeout));
    assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
    let starts = probe.starts.lock().unwrap();
    assert_eq!(starts.len(), 16);
    assert_eq!(starts[0].1.duration_since(start), Duration::ZERO);
    assert_eq!(starts[1].1.duration_since(start), STAGGER);
    assert_eq!(starts[4].1.duration_since(start), ROTATE_AFTER);
    assert_eq!(
        starts[15].1.duration_since(start),
        Duration::from_millis(9750)
    );
    assert_eq!(probe.maximum.load(Ordering::SeqCst), MAX_IN_FLIGHT);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn blackhole_first_address_cannot_delay_a_healthy_second_address() {
    let (_registry, context) = setup();
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let probe = Arc::new(Probe::default());
    let targets = addresses(2);
    let healthy = targets[1];
    let start = Instant::now();
    let stream = race(
        &context,
        TcpLookup::from_addresses(targets),
        start,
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
    assert_eq!(start.elapsed(), STAGGER);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
    assert_eq!(probe.maximum.load(Ordering::SeqCst), 2);
    assert_eq!(context.user.meter.snapshot().unwrap().u, 0);
    drop(stream);
}

#[tokio::test(start_paused = true)]
async fn late_family_is_polled_and_gets_the_next_slot_ahead_of_queued_first_family() {
    let (_registry, context) = setup();
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let healthy: SocketAddr = "[2001:db8::7]:443".parse().unwrap();
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let lookup = Batches(VecDeque::from([
        (start, Ok(addresses(8))),
        (start + Duration::from_millis(100), Ok(vec![healthy])),
    ]));
    let _stream = race(&context, lookup, start, |address| {
        if address == healthy {
            probe.dial(address, Duration::ZERO, Ok(connected.take().unwrap()))
        } else {
            probe.dial(address, Duration::from_secs(30), blackhole())
        }
    })
    .await
    .unwrap();
    let starts = probe.starts.lock().unwrap();
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[1].0, healthy);
    assert_eq!(starts[1].1.duration_since(start), STAGGER);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn late_family_with_four_blackholes_uses_the_first_rotated_slot() {
    let (_registry, context) = setup();
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let healthy: SocketAddr = "[2001:db8::9]:443".parse().unwrap();
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let lookup = Batches(VecDeque::from([
        (start, Ok(addresses(8))),
        (start + Duration::from_secs(1), Ok(vec![healthy])),
    ]));
    let _stream = race(&context, lookup, start, |address| {
        if address == healthy {
            probe.dial(address, Duration::ZERO, Ok(connected.take().unwrap()))
        } else {
            probe.dial(address, Duration::from_secs(30), blackhole())
        }
    })
    .await
    .unwrap();
    let starts = probe.starts.lock().unwrap();
    assert_eq!(starts.len(), 5);
    assert_eq!(starts[4].0, healthy);
    assert_eq!(starts[4].1.duration_since(start), ROTATE_AFTER);
    assert_eq!(probe.maximum.load(Ordering::SeqCst), MAX_IN_FLIGHT);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn waiting_dns_family_does_not_rotate_single_live_attempt_and_can_still_succeed() {
    let (_registry, context) = setup();
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let healthy: SocketAddr = "[2001:db8::8]:443".parse().unwrap();
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let lookup = Batches(VecDeque::from([
        (start, Ok(addresses(1))),
        (start + Duration::from_secs(4), Ok(vec![healthy])),
    ]));
    let stream = race(&context, lookup, start, |address| {
        if address == healthy {
            probe.dial(address, Duration::ZERO, Ok(connected.take().unwrap()))
        } else {
            probe.dial(address, Duration::from_secs(30), blackhole())
        }
    })
    .await
    .unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(4));
    let summaries: Vec<_> = context
        .services
        .connect_diagnostics
        .take()
        .into_iter()
        .map(|row| row.to_string())
        .collect();
    assert!(summaries
        .iter()
        .any(|row| row.contains("family=ipv4 outcome=timed_out count=1 elapsed_ms_total=4000")));
    assert_eq!(probe.starts.lock().unwrap().len(), 2);
    drop(stream);
}

#[tokio::test(start_paused = true)]
async fn successful_dns_family_does_not_wait_for_later_dns_timeout() {
    let (_registry, context) = setup();
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let lookup = Batches(VecDeque::from([
        (start, Ok(addresses(1))),
        (
            start + Duration::from_secs(5),
            Err(RuntimeNetError::Timeout),
        ),
    ]));
    let _stream = race(&context, lookup, start, |address| {
        probe.dial(address, Duration::ZERO, Ok(connected.take().unwrap()))
    })
    .await
    .unwrap();
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(probe.starts.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn failed_ipv6_family_and_healthy_ipv4_family_select_one_payload_destination() {
    let (_registry, context) = setup();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let ipv6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port));
    let ipv4 = listener.local_addr().unwrap();
    let stream = resolved(&context, vec![ipv6, ipv4]).await.unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    // Use the authenticated production writer for the unique selected stream.
    let (_read, write) = stream.into_split();
    let mut upload = jz_node_relay::TcpUpload::unauthenticated(write);
    upload.bind_authenticated(&context.account).unwrap();
    upload.write_all(b"one selected destination").await.unwrap();
    upload.shutdown().await.unwrap();
    let mut bytes = Vec::new();
    peer.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, b"one selected destination");
    assert_eq!(context.user.meter.snapshot().unwrap().u, bytes.len() as u64);
}

#[tokio::test(start_paused = true)]
async fn simultaneous_success_drops_loser_without_sending_payload() {
    let (_registry, context) = setup();
    let (first, mut first_peer) = sockets().await;
    let (second, mut second_peer) = sockets().await;
    let mut streams = VecDeque::from([first, second]);
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let mut winner = race(
        &context,
        TcpLookup::from_addresses(addresses(2)),
        start,
        |address| {
            let delay =
                (start + Duration::from_millis(500)).saturating_duration_since(Instant::now());
            probe.dial(address, delay, Ok(streams.pop_front().unwrap()))
        },
    )
    .await
    .unwrap();
    assert_eq!(probe.maximum.load(Ordering::SeqCst), 2);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
    tokio::time::resume();
    winner.write_all(b"winner only").await.unwrap();
    winner.shutdown().await.unwrap();
    let mut one = Vec::new();
    let mut two = Vec::new();
    tokio::try_join!(
        first_peer.read_to_end(&mut one),
        second_peer.read_to_end(&mut two)
    )
    .unwrap();
    assert_eq!(one, b"winner only");
    assert!(two.is_empty());
    assert_eq!(context.user.meter.snapshot().unwrap().u, 0);
}

#[tokio::test(start_paused = true)]
async fn listener_cancel_and_account_retirement_drop_every_pending_attempt() {
    for slots in [1, 4] {
        for retire in [false, true] {
            let (mut registry, mut context) = setup();
            Arc::get_mut(&mut context.services).unwrap().tcp_dial_slots =
                Arc::new(tokio::sync::Semaphore::new(slots));
            let probe = Arc::new(Probe::default());
            let start = Instant::now();
            let cancelled = async {
                tokio::time::sleep(Duration::from_millis(900)).await;
                if retire {
                    registry.retire_all().unwrap();
                } else {
                    context.view.cancel.cancel();
                }
            };
            let connection = context.guard(race(
                &context,
                TcpLookup::from_addresses(addresses(8)),
                start,
                |address| {
                    let probe = probe.clone();
                    Box::pin(async move {
                        probe
                            .dial(address, Duration::from_secs(30), blackhole())
                            .await
                    })
                },
            ));
            let (result, _) = tokio::join!(connection, cancelled);
            assert!(matches!(result, Err(TransportError::Cancelled)));
            assert_eq!(probe.starts.lock().unwrap().len(), slots);
            assert_eq!(probe.maximum.load(Ordering::SeqCst), slots);
            assert_eq!(probe.live.load(Ordering::SeqCst), 0);
            assert_eq!(context.services.tcp_dial_slots.available_permits(), slots);
            assert_eq!(context.user.meter.snapshot().unwrap().u, 0);
            assert_eq!(context.user.meter.snapshot().unwrap().d, 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn acl_filters_every_early_and_late_address_before_dial() {
    let (_registry, mut context) = setup();
    Arc::make_mut(&mut context.user.config).policy =
        jz_node_config::AccessPolicy::parse("192.0.2.0/24,2001:db8::/32", "", "").unwrap();
    let start = Instant::now();
    let lookup = Batches(VecDeque::from([
        (start, Ok(addresses(8))),
        (
            start + Duration::from_millis(100),
            Ok(vec!["[2001:db8::7]:443".parse().unwrap()]),
        ),
    ]));
    let error = race(&context, lookup, start, |_| {
        panic!("blocked target reached a socket operation")
    })
    .await
    .unwrap_err();
    assert!(matches!(error, TransportError::Policy));
    assert!(context.services.connect_diagnostics.take().is_empty());
}
