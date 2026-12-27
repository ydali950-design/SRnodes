use super::*;
use crate::tests::setup;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[path = "address_history_tests.rs"]
mod history;

// Pause before socket setup so timer assertions have an integral clock base.
struct Batches(VecDeque<(Instant, Result<Vec<SocketAddr>, RuntimeNetError>)>);
impl AddressLookup for Batches {
    fn has_pending_family(&self) -> bool {
        !self.0.is_empty()
    }

    async fn next(&mut self) -> Option<Result<Vec<SocketAddr>, RuntimeNetError>> {
        // Match production: timing out this call abandons this family.
        let (ready, result) = self.0.pop_front()?;
        tokio::time::sleep_until(ready).await;
        Some(result)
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
    let error = sequence(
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
async fn slow_dns_consumes_the_same_target_deadline_as_connect() {
    let (_registry, context) = setup();
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let lookup = Batches(VecDeque::from([(
        start + Duration::from_secs(4),
        Ok(addresses(1)),
    )]));
    let error = sequence(&context, lookup, start, |address| {
        probe.dial(address, Duration::from_secs(30), blackhole())
    })
    .await
    .unwrap_err();
    assert!(matches!(error, TransportError::Timeout));
    assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
    assert_eq!(
        probe.starts.lock().unwrap().as_slice(),
        &[(addresses(1)[0], start + Duration::from_secs(4))]
    );
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn ninth_address_of_single_family_remains_available_after_immediate_failures() {
    let (_registry, context) = setup();
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let targets = addresses(16);
    let healthy = targets[8];
    let probe = Arc::new(Probe::default());
    let _stream = sequence(
        &context,
        TcpLookup::from_addresses(targets),
        Instant::now(),
        |address| {
            assert_eq!(probe.live.load(Ordering::SeqCst), 0);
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
    assert_eq!(probe.maximum.load(Ordering::SeqCst), 1);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn ready_connection_at_socket_slice_boundary_is_not_discarded() {
    let (_registry, context) = setup();
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let _stream = sequence(
        &context,
        TcpLookup::from_addresses(addresses(2)),
        start,
        |address| probe.dial(address, ROTATE_AFTER, Ok(connected.take().unwrap())),
    )
    .await
    .unwrap();
    assert_eq!(start.elapsed(), ROTATE_AFTER);
    assert_eq!(probe.starts.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn successful_socket_at_the_total_deadline_is_not_returned() {
    let (_registry, context) = setup();
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let error = sequence(
        &context,
        TcpLookup::from_addresses(addresses(1)),
        start,
        |address| probe.dial(address, CONNECT_TIMEOUT, Ok(connected.take().unwrap())),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, TransportError::Timeout));
    assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn first_socket_is_dropped_before_a_healthy_second_address_is_started() {
    let (_registry, context) = setup();
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let targets = addresses(2);
    let healthy = targets[1];
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let _stream = sequence(
        &context,
        TcpLookup::from_addresses(targets),
        start,
        |address| {
            assert_eq!(probe.live.load(Ordering::SeqCst), 0);
            if address == healthy {
                probe.dial(address, Duration::ZERO, Ok(connected.take().unwrap()))
            } else {
                probe.dial(address, Duration::from_secs(30), blackhole())
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(start.elapsed(), ROTATE_AFTER);
    assert_eq!(probe.starts.lock().unwrap().len(), 2);
    assert_eq!(probe.maximum.load(Ordering::SeqCst), 1);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
    assert_eq!(context.user.meter.snapshot().unwrap().u, 0);
    assert_eq!(context.user.meter.snapshot().unwrap().d, 0);
}

#[tokio::test(start_paused = true)]
async fn preferred_family_blackholes_cannot_starve_the_fallback_family() {
    for ipv6 in [false, true] {
        let (_registry, context) = setup();
        let (connected, _peer) = sockets().await;
        let mut connected = Some(connected);
        let preferred: Vec<SocketAddr> = if ipv6 {
            (1..=16)
                .map(|last| format!("[2001:db8::{last:x}]:443").parse().unwrap())
                .collect()
        } else {
            addresses(16)
        };
        let fallback = if ipv6 {
            addresses(1)[0]
        } else {
            "[2001:db8::20]:443".parse().unwrap()
        };
        let targets = preferred.iter().copied().chain([fallback]).collect();
        let probe = Arc::new(Probe::default());
        let start = Instant::now();
        let _stream = sequence(
            &context,
            TcpLookup::from_addresses(targets),
            start,
            |address| {
                assert_eq!(probe.live.load(Ordering::SeqCst), 0);
                if address == fallback {
                    probe.dial(address, Duration::ZERO, Ok(connected.take().unwrap()))
                } else {
                    probe.dial(address, Duration::from_secs(30), blackhole())
                }
            },
        )
        .await
        .unwrap();
        let starts = probe.starts.lock().unwrap();
        assert_eq!(
            starts.as_slice(),
            &[
                (preferred[0], start),
                (preferred[1], start + ROTATE_AFTER),
                (fallback, start + FAMILY_BUDGET),
            ]
        );
        assert_eq!(probe.maximum.load(Ordering::SeqCst), 1);
        assert_eq!(probe.live.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_silent_preferred_dns_family_is_abandoned_before_fallback() {
    let (_registry, context) = setup();
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let healthy: SocketAddr = "[2001:db8::7]:443".parse().unwrap();
    let start = Instant::now();
    let lookup = Batches(VecDeque::from([
        (start + Duration::from_secs(30), Ok(addresses(1))),
        (start, Ok(vec![healthy])),
    ]));
    let probe = Arc::new(Probe::default());
    let _stream = sequence(&context, lookup, start, |address| {
        assert_eq!(address, healthy);
        probe.dial(address, Duration::ZERO, Ok(connected.take().unwrap()))
    })
    .await
    .unwrap();
    assert_eq!(start.elapsed(), FAMILY_BUDGET);
    assert_eq!(
        probe.starts.lock().unwrap().as_slice(),
        &[(healthy, start + FAMILY_BUDGET)]
    );
}

struct UnrequestedFallback(Option<Vec<SocketAddr>>);
impl AddressLookup for UnrequestedFallback {
    fn has_pending_family(&self) -> bool {
        true
    }
    async fn next(&mut self) -> Option<Result<Vec<SocketAddr>, RuntimeNetError>> {
        Some(Ok(self.0.take().expect(
            "successful preferred connection requested fallback DNS",
        )))
    }
}

#[tokio::test(start_paused = true)]
async fn preferred_success_does_not_poll_fallback_dns() {
    let (_registry, context) = setup();
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let start = Instant::now();
    let _stream = sequence(
        &context,
        UnrequestedFallback(Some(addresses(1))),
        start,
        |_| Box::pin(std::future::ready(Ok(connected.take().unwrap()))),
    )
    .await
    .unwrap();
    assert_eq!(start.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn two_dns_families_and_all_sockets_share_one_total_deadline() {
    let (_registry, context) = setup();
    let start = Instant::now();
    let lookup = Batches(VecDeque::from([
        (start + Duration::from_secs(30), Ok(addresses(1))),
        (
            start + Duration::from_secs(30),
            Ok(vec!["[2001:db8::7]:443".parse().unwrap()]),
        ),
    ]));
    let error = sequence(&context, lookup, start, |_| {
        panic!("socket ran while DNS was still pending")
    })
    .await
    .unwrap_err();
    assert!(matches!(error, TransportError::Timeout));
    assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
    assert!(context.services.connect_diagnostics.take().is_empty());
}

#[tokio::test(start_paused = true)]
async fn global_dial_slots_bound_sessions_without_creating_waiting_socket_futures() {
    for slots in [1, 4] {
        let (_registry, mut context) = setup();
        Arc::get_mut(&mut context.services).unwrap().tcp_dial_slots =
            Arc::new(tokio::sync::Semaphore::new(slots));
        let second = context.clone();
        let probe = Arc::new(Probe::default());
        let start = Instant::now();
        let first = sequence(
            &context,
            TcpLookup::from_addresses(addresses(8)),
            start,
            |address| probe.dial(address, Duration::from_secs(30), blackhole()),
        );
        let other = sequence(
            &second,
            TcpLookup::from_addresses(addresses(8)),
            start,
            |address| probe.dial(address, Duration::from_secs(30), blackhole()),
        );
        let cancellation = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            context.view.cancel.cancel();
        };
        let (first, other, _) = tokio::join!(first, other, cancellation);
        assert!(matches!(first, Err(TransportError::Cancelled)));
        assert!(matches!(other, Err(TransportError::Cancelled)));
        assert_eq!(probe.maximum.load(Ordering::SeqCst), slots.min(2));
        assert_eq!(probe.starts.lock().unwrap().len(), slots.min(2));
        assert_eq!(probe.live.load(Ordering::SeqCst), 0);
        assert_eq!(context.services.tcp_dial_slots.available_permits(), slots);
    }
}

#[tokio::test(start_paused = true)]
async fn global_admission_wait_is_bounded_without_polling_any_socket() {
    let (_registry, context) = setup();
    let held = context
        .services
        .tcp_dial_slots
        .acquire_many(4)
        .await
        .unwrap();
    let start = Instant::now();
    let error = sequence(
        &context,
        TcpLookup::from_addresses(addresses(1)),
        start,
        |_| panic!("socket operation ran without global admission"),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, TransportError::Timeout));
    assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
    drop(held);
    assert_eq!(context.services.tcp_dial_slots.available_permits(), 4);
}

#[tokio::test(start_paused = true)]
async fn global_admission_wait_does_not_consume_the_socket_slice() {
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
    let connection = sequence(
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
    );
    let release = async move {
        tokio::time::sleep(Duration::from_secs(4)).await;
        drop(held);
    };
    let (result, ()) = tokio::join!(connection, release);
    let _stream = result.unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(7));
    assert_eq!(
        probe.starts.lock().unwrap().as_slice(),
        &[
            (addresses(2)[0], start + Duration::from_secs(4)),
            (healthy, start + Duration::from_secs(7)),
        ]
    );
    assert_eq!(probe.maximum.load(Ordering::SeqCst), 1);
    assert_eq!(context.services.tcp_dial_slots.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn admission_pressure_cannot_consume_the_fallback_family_budget() {
    let (_registry, context) = setup();
    let held = context
        .services
        .tcp_dial_slots
        .acquire_many(4)
        .await
        .unwrap();
    let (connected, _peer) = sockets().await;
    let mut connected = Some(connected);
    let fallback: SocketAddr = "[2001:db8::7]:443".parse().unwrap();
    let start = Instant::now();
    let connection = sequence(
        &context,
        TcpLookup::from_addresses(vec![addresses(1)[0], fallback]),
        start,
        |address| {
            assert_eq!(address, fallback);
            Box::pin(std::future::ready(Ok(connected.take().unwrap())))
        },
    );
    let release = async move {
        tokio::time::sleep(Duration::from_secs(6)).await;
        drop(held);
    };
    let (result, ()) = tokio::join!(connection, release);
    assert!(result.is_ok());
    assert_eq!(start.elapsed(), Duration::from_secs(6));
    assert_eq!(context.services.tcp_dial_slots.available_permits(), 4);
}

#[tokio::test(start_paused = true)]
async fn serial_blackholes_keep_one_socket_and_the_fixed_total_deadline() {
    let (_registry, context) = setup();
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let error = sequence(
        &context,
        TcpLookup::from_addresses(addresses(16)),
        start,
        |address| {
            assert_eq!(probe.live.load(Ordering::SeqCst), 0);
            probe.dial(address, Duration::from_secs(30), blackhole())
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(error, TransportError::Timeout));
    assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
    let starts = probe.starts.lock().unwrap();
    assert_eq!(starts.len(), 4);
    for (index, (_, at)) in starts.iter().enumerate() {
        assert_eq!(
            at.duration_since(start),
            Duration::from_secs(index as u64 * 3)
        );
    }
    assert_eq!(probe.maximum.load(Ordering::SeqCst), 1);
    assert_eq!(probe.live.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn final_address_without_another_family_uses_the_remaining_budget() {
    let (_registry, context) = setup();
    let probe = Arc::new(Probe::default());
    let start = Instant::now();
    let error = sequence(
        &context,
        TcpLookup::from_addresses(addresses(2)),
        start,
        |address| probe.dial(address, Duration::from_secs(30), blackhole()),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, TransportError::Timeout));
    assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
    assert_eq!(probe.starts.lock().unwrap().len(), 2);
    let summaries = context.services.connect_diagnostics.take();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].to_string(), "event=target_connect_attempt_summary family=ipv4 outcome=timed_out count=2 elapsed_ms_total=10000 elapsed_ms_max=7000");
}

#[tokio::test(start_paused = true)]
async fn listener_cancel_and_account_retirement_interrupt_dns_admission_and_socket() {
    for stage in 0..3 {
        for retire in [false, true] {
            let (mut registry, context) = setup();
            let held = if stage == 1 {
                Some(
                    context
                        .services
                        .tcp_dial_slots
                        .acquire_many(4)
                        .await
                        .unwrap(),
                )
            } else {
                None
            };
            let probe = Arc::new(Probe::default());
            let start = Instant::now();
            let ready = if stage == 0 {
                start + Duration::from_secs(30)
            } else {
                start
            };
            let lookup = Batches(VecDeque::from([
                (ready, Ok(addresses(2))),
                (start, Ok(vec!["[2001:db8::7]:443".parse().unwrap()])),
            ]));
            let connection = sequence(&context, lookup, start, |address| {
                probe.dial(address, Duration::from_secs(30), blackhole())
            });
            let cancellation = async {
                tokio::time::sleep(Duration::from_millis(900)).await;
                if retire {
                    registry.retire_all().unwrap();
                } else {
                    context.view.cancel.cancel();
                }
            };
            let (result, ()) = tokio::join!(connection, cancellation);
            assert!(matches!(result, Err(TransportError::Cancelled)));
            assert_eq!(start.elapsed(), Duration::from_millis(900));
            assert_eq!(
                probe.starts.lock().unwrap().len(),
                if stage == 2 { 1 } else { 0 }
            );
            assert_eq!(probe.live.load(Ordering::SeqCst), 0);
            drop(held);
            assert_eq!(context.services.tcp_dial_slots.available_permits(), 4);
            assert_eq!(context.user.meter.snapshot().unwrap().u, 0);
            assert_eq!(context.user.meter.snapshot().unwrap().d, 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn acl_filters_every_family_before_any_socket_operation() {
    let (_registry, mut context) = setup();
    Arc::make_mut(&mut context.user.config).policy =
        jz_node_config::AccessPolicy::parse("192.0.2.0/24,2001:db8::/32", "", "").unwrap();
    let start = Instant::now();
    let lookup = Batches(VecDeque::from([
        (start, Ok(addresses(8))),
        (start, Ok(vec!["[2001:db8::7]:443".parse().unwrap()])),
    ]));
    let error = sequence(&context, lookup, start, |_| {
        panic!("blocked address reached a socket operation")
    })
    .await
    .unwrap_err();
    assert!(matches!(error, TransportError::Policy));
    assert!(context.services.connect_diagnostics.take().is_empty());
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
