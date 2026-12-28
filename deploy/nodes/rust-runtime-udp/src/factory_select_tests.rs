use super::*;
use crate::tests::Fixture;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

const WAIT: Duration = Duration::from_secs(5);
type DelayedFamily = (Duration, Result<Vec<SocketAddr>, RuntimeNetError>);

struct Lookup {
    families: VecDeque<DelayedFamily>,
    started: Arc<Notify>,
    polls: Arc<Mutex<Vec<Instant>>>,
}

impl Lookup {
    fn new(families: Vec<DelayedFamily>) -> Self {
        Self {
            families: families.into(),
            started: Arc::new(Notify::new()),
            polls: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl AddressLookup for Lookup {
    fn has_pending_family(&self) -> bool {
        !self.families.is_empty()
    }

    async fn next(&mut self) -> Option<Result<Vec<SocketAddr>, RuntimeNetError>> {
        let (delay, result) = self.families.pop_front()?;
        self.polls.lock().unwrap().push(Instant::now());
        self.started.notify_one();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        Some(result)
    }
}

async fn socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

async fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = [0; 64];
    let (length, source) = timeout_at(Instant::now() + WAIT, socket.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    (buffer[..length].to_vec(), source)
}

async fn no_packet(socket: &UdpSocket) {
    let mut buffer = [0; 64];
    assert!(timeout_at(
        Instant::now() + Duration::from_millis(100),
        socket.recv_from(&mut buffer)
    )
    .await
    .is_err());
}

#[test]
fn bind_failure_uses_only_the_explicit_platform_errno_allowlist() {
    let supported = cfg!(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ));
    for errno in [97, 99, 101] {
        assert_eq!(
            BindFailure::from_bind(io::Error::from_raw_os_error(errno)).can_retry_target,
            supported
        );
    }
    for errno in [1, 5, 11, 13, 22, 90, 98, 100, 105, 110, 111, 113] {
        assert!(!BindFailure::from_bind(io::Error::from_raw_os_error(errno)).can_retry_target);
    }
    for kind in [
        io::ErrorKind::AddrNotAvailable,
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::TimedOut,
    ] {
        assert!(
            !BindFailure::from_bind(io::Error::new(kind, "synthetic_bind_failure"))
                .can_retry_target
        );
    }
}

#[tokio::test(start_paused = true)]
async fn preferred_dns_wait_is_abandoned_at_five_seconds_before_fallback() {
    let fixture = Fixture::new(false, 2);
    let target = socket().await;
    let address = target.local_addr().unwrap();
    let lookup = Lookup::new(vec![
        (
            Duration::from_secs(60),
            Ok(vec!["[::1]:53".parse().unwrap()]),
        ),
        (Duration::ZERO, Ok(vec![address])),
    ]);
    let started = lookup.started.clone();
    let polls = lookup.polls.clone();
    let session = fixture.session(7);
    let began = Instant::now();
    let worker = tokio::spawn(async move {
        session
            .guard(schedule(
                &session,
                lookup,
                b"once",
                &session.view.cancel,
                began,
                |address| Box::pin(UdpSocket::bind(address)),
            ))
            .await
    });
    started.notified().await;
    // Starting paused also fixes the timer driver's origin. Pausing after real
    // socket setup leaves a fractional-millisecond origin whose timer-wheel
    // rounding is unrelated to the target's five-second selection budget.
    tokio::time::advance(FAMILY_BUDGET - Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(polls.lock().unwrap().as_slice(), &[began]);
    assert!(!worker.is_finished());
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
    tokio::time::advance(Duration::from_millis(1)).await;
    started.notified().await;
    tokio::time::resume();
    let (upload, selected) = worker.await.unwrap().unwrap();
    assert_eq!(selected, address);
    assert_eq!(receive(&target).await.0, b"once");
    let recorded = polls.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[1] - recorded[0], FAMILY_BUDGET);
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 4);
    drop(upload);
    fixture.finish().await;
}

#[tokio::test(start_paused = true)]
async fn both_dns_families_share_one_ten_second_deadline() {
    let fixture = Fixture::new(false, 2);
    let lookup = Lookup::new(vec![
        (
            Duration::from_secs(60),
            Ok(vec!["127.0.0.1:53".parse().unwrap()]),
        ),
        (
            Duration::from_secs(60),
            Ok(vec!["[::1]:53".parse().unwrap()]),
        ),
    ]);
    let polls = lookup.polls.clone();
    let session = fixture.session(7);
    let began = Instant::now();
    let result = session
        .guard(schedule(
            &session,
            lookup,
            b"never",
            &session.view.cancel,
            began,
            |_| panic!("DNS timeout must not bind a socket"),
        ))
        .await;
    assert!(matches!(result, Err(TransportError::Timeout)));
    assert_eq!(began.elapsed(), CONNECT_TIMEOUT);
    let recorded = polls.lock().unwrap().clone();
    assert_eq!(recorded, vec![began, began + FAMILY_BUDGET]);
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
    fixture.finish().await;
}

#[tokio::test(start_paused = true)]
async fn bind_timeout_uses_remaining_budget_and_does_not_authorize_replay() {
    let fixture = Fixture::new(false, 2);
    let lookup = Lookup::new(vec![
        (
            Duration::from_secs(4),
            Ok(vec!["127.0.0.1:53".parse().unwrap()]),
        ),
        (Duration::ZERO, Ok(vec!["[::1]:53".parse().unwrap()])),
    ]);
    let polls = lookup.polls.clone();
    let session = fixture.session(7);
    let began = Instant::now();
    let result = session
        .guard(schedule(
            &session,
            lookup,
            b"never",
            &session.view.cancel,
            began,
            |_| Box::pin(std::future::pending()),
        ))
        .await;
    assert!(matches!(result, Err(TransportError::Timeout)));
    assert_eq!(began.elapsed(), FAMILY_BUDGET);
    assert_eq!(polls.lock().unwrap().len(), 1);
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
    fixture.finish().await;
}

#[tokio::test(start_paused = true)]
async fn single_family_binding_can_use_the_remaining_total_budget() {
    let fixture = Fixture::new(false, 2);
    let lookup = Lookup::new(vec![(
        Duration::from_secs(4),
        Ok(vec!["127.0.0.1:53".parse().unwrap()]),
    )]);
    let session = fixture.session(7);
    let began = Instant::now();
    let result = session
        .guard(schedule(
            &session,
            lookup,
            b"never",
            &session.view.cancel,
            began,
            |_| Box::pin(std::future::pending()),
        ))
        .await;
    assert!(matches!(result, Err(TransportError::Timeout)));
    assert_eq!(began.elapsed(), CONNECT_TIMEOUT);
    fixture.finish().await;
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[tokio::test]
async fn permitted_bind_error_advances_serially_without_billing_the_failed_attempt() {
    let fixture = Fixture::new(false, 2);
    let target = socket().await;
    let address = target.local_addr().unwrap();
    let lookup = TcpLookup::from_addresses(vec!["[::1]:53".parse().unwrap(), address]);
    let session = fixture.session(7);
    let mut binds = Vec::new();
    let (upload, selected) = session
        .guard(schedule(
            &session,
            lookup,
            b"once",
            &session.view.cancel,
            Instant::now(),
            |local| {
                binds.push(local);
                if local.is_ipv6() {
                    Box::pin(async { Err(io::Error::from_raw_os_error(97)) })
                } else {
                    Box::pin(UdpSocket::bind(local))
                }
            },
        ))
        .await
        .unwrap();
    assert_eq!(selected, address);
    assert_eq!(binds.len(), 2);
    assert!(binds[0].is_ipv6());
    assert!(binds[1].is_ipv4());
    assert_eq!(receive(&target).await.0, b"once");
    no_packet(&target).await;
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 4);
    drop(upload);
    fixture.finish().await;
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[tokio::test]
async fn real_unrouted_first_send_falls_back_and_charges_the_packet_once() {
    let fixture = Fixture::new(false, 2);
    let target = socket().await;
    let address = target.local_addr().unwrap();
    let unreachable = SocketAddr::new("fe80::1".parse().unwrap(), address.port());
    // Authorized acceptance runs in an isolated network namespace with loopback
    // enabled and no link-local route. Verify that exact precondition, never
    // assume an arbitrary WAN address is unreachable on a general host.
    let probe = UdpSocket::bind("[::]:0").await.unwrap();
    assert_eq!(
        probe
            .send_to(b"probe", unreachable)
            .await
            .unwrap_err()
            .raw_os_error(),
        Some(101)
    );
    drop(probe);
    let lookup = TcpLookup::from_addresses(vec![unreachable, address]);
    let session = fixture.session(7);
    let mut binds = Vec::new();
    let (upload, selected) = session
        .guard(schedule(
            &session,
            lookup,
            b"exactly-once",
            &session.view.cancel,
            Instant::now(),
            |local| {
                binds.push(local);
                Box::pin(UdpSocket::bind(local))
            },
        ))
        .await
        .unwrap();
    assert_eq!(selected, address);
    assert_eq!(binds.len(), 2);
    assert!(binds[0].is_ipv6());
    assert!(binds[1].is_ipv4());
    assert_eq!(receive(&target).await.0, b"exactly-once");
    no_packet(&target).await;
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 12);
    drop(upload);
    fixture.finish().await;
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[tokio::test]
async fn real_send_permission_error_does_not_fallback_or_retire_the_account() {
    let fixture = Fixture::new(false, 2);
    let target = socket().await;
    let address = target.local_addr().unwrap();
    // The isolated loopback-only acceptance namespace has no default route.
    // Its limited broadcast fails with ENETUNREACH instead of EACCES, so use
    // the verified loopback broadcast and assert the actual syscall evidence.
    let broadcast = SocketAddr::from(([127, 255, 255, 255], address.port()));
    let probe = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    assert_eq!(
        probe
            .send_to(b"probe", broadcast)
            .await
            .unwrap_err()
            .raw_os_error(),
        Some(13)
    );
    drop(probe);
    let session = fixture.session(7);
    let mut binds = 0;
    let result = session
        .guard(schedule(
            &session,
            TcpLookup::from_addresses(vec![broadcast, address]),
            b"never",
            &session.view.cancel,
            Instant::now(),
            |local| {
                binds += 1;
                Box::pin(UdpSocket::bind(local))
            },
        ))
        .await;
    assert!(matches!(
        result,
        Err(TransportError::Io(io::ErrorKind::PermissionDenied))
    ));
    assert_eq!(binds, 1);
    assert!(session.ensure_active().is_ok());
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
    no_packet(&target).await;
    fixture.finish().await;
}

#[tokio::test]
async fn nonretryable_bind_error_does_not_try_another_address() {
    let fixture = Fixture::new(false, 2);
    let session = fixture.session(7);
    let mut binds = 0;
    let result = session
        .guard(schedule(
            &session,
            TcpLookup::from_addresses(vec![
                "127.0.0.1:53".parse().unwrap(),
                "[::1]:53".parse().unwrap(),
            ]),
            b"never",
            &session.view.cancel,
            Instant::now(),
            |_| {
                binds += 1;
                Box::pin(async { Err(io::Error::from(io::ErrorKind::PermissionDenied)) })
            },
        ))
        .await;
    assert!(matches!(
        result,
        Err(TransportError::Io(io::ErrorKind::PermissionDenied))
    ));
    assert_eq!(binds, 1);
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
    fixture.finish().await;
}

#[tokio::test]
async fn account_retirement_during_dns_stops_before_binding() {
    let mut fixture = Fixture::new(false, 2);
    let lookup = Lookup::new(vec![(
        Duration::from_secs(60),
        Ok(vec!["127.0.0.1:53".parse().unwrap()]),
    )]);
    let started = lookup.started.clone();
    let session = fixture.session(7);
    let worker = tokio::spawn(async move {
        session
            .guard(schedule(
                &session,
                lookup,
                b"never",
                &session.view.cancel,
                Instant::now(),
                |_| panic!("retired account must not bind"),
            ))
            .await
    });
    started.notified().await;
    fixture.registry.retire_all().unwrap();
    assert!(matches!(
        worker.await.unwrap(),
        Err(TransportError::Cancelled)
    ));
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
    fixture.finish().await;
}

#[tokio::test]
async fn cancellation_after_binding_prevents_the_first_send() {
    let fixture = Fixture::new(false, 2);
    let target = socket().await;
    let address = target.local_addr().unwrap();
    let session = fixture.session(7);
    let cancel = session.view.cancel.clone();
    let result = session
        .guard(schedule(
            &session,
            TcpLookup::from_addresses(vec![address]),
            b"never",
            &session.view.cancel,
            Instant::now(),
            |local| {
                let cancel = cancel.clone();
                Box::pin(async move {
                    let socket = UdpSocket::bind(local).await?;
                    cancel.cancel();
                    Ok(socket)
                })
            },
        ))
        .await;
    assert!(matches!(result, Err(TransportError::Cancelled)));
    no_packet(&target).await;
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
    fixture.finish().await;
}

#[tokio::test]
async fn every_resolved_address_obeys_both_udp_policy_layers() {
    use jz_node_config::AccessPolicy;
    use jz_runtime_transport::ListenerView;
    use tokio_util::sync::CancellationToken;

    for carrier in [false, true] {
        let mut fixture = Fixture::new(true, 2);
        let denied = socket().await;
        let allowed = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let policy = AccessPolicy::parse("127.0.0.1/32", "", "").unwrap();
        let mut config = fixture.view.config.as_ref().clone();
        let mut accounts = fixture.view.accounts.as_ref().clone();
        if carrier {
            config.policy = policy;
        } else {
            let user = accounts.get_mut(&7).unwrap();
            let mut configuration = user.config.as_ref().clone();
            configuration.policy = policy;
            user.config = Arc::new(configuration);
        }
        fixture.view = Arc::new(
            ListenerView::new(
                config,
                fixture.view.security.clone(),
                Arc::new(accounts),
                fixture.view.audit.clone(),
                CancellationToken::new(),
            )
            .unwrap(),
        );
        let session = fixture.session(7);
        let mut binds = 0;
        let (upload, selected) = session
            .guard(schedule(
                &session,
                TcpLookup::from_addresses(vec![
                    denied.local_addr().unwrap(),
                    allowed.local_addr().unwrap(),
                ]),
                b"allowed",
                &session.view.cancel,
                Instant::now(),
                |local| {
                    binds += 1;
                    Box::pin(UdpSocket::bind(local))
                },
            ))
            .await
            .unwrap();
        assert_eq!(selected, allowed.local_addr().unwrap());
        assert_eq!(binds, 1);
        assert_eq!(receive(&allowed).await.0, b"allowed");
        no_packet(&denied).await;
        assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 7);
        drop(upload);
        fixture.finish().await;
    }
}

#[tokio::test]
async fn local_cancel_inside_ready_bind_prevents_any_first_send() {
    let fixture = Fixture::new(false, 2);
    let target = socket().await;
    let address = target.local_addr().unwrap();
    let session = fixture.session(7);
    let cancel = CancellationToken::new();
    let result = crate::guarded(
        &session,
        &cancel,
        schedule(
            &session,
            TcpLookup::from_addresses(vec![address]),
            b"never",
            &cancel,
            Instant::now(),
            |local| {
                let cancel = cancel.clone();
                Box::pin(async move {
                    let socket = UdpSocket::bind(local).await?;
                    socket.writable().await?;
                    cancel.cancel();
                    Ok(socket)
                })
            },
        ),
    )
    .await;
    assert!(matches!(result, Err(TransportError::Cancelled)));
    assert!(session.ensure_active().is_ok());
    no_packet(&target).await;
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
    fixture.finish().await;
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[tokio::test]
async fn local_cancel_after_retryable_failure_stops_before_the_next_bind() {
    let fixture = Fixture::new(false, 2);
    let session = fixture.session(7);
    let cancel = CancellationToken::new();
    let mut binds = 0;
    let result = crate::guarded(
        &session,
        &cancel,
        schedule(
            &session,
            TcpLookup::from_addresses(vec![
                "127.0.0.1:53".parse().unwrap(),
                "127.0.0.1:54".parse().unwrap(),
            ]),
            b"never",
            &cancel,
            Instant::now(),
            |_| {
                binds += 1;
                cancel.cancel();
                Box::pin(async { Err(io::Error::from_raw_os_error(97)) })
            },
        ),
    )
    .await;
    assert!(matches!(result, Err(TransportError::Cancelled)));
    assert_eq!(binds, 1);
    assert!(session.ensure_active().is_ok());
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
    fixture.finish().await;
}

#[tokio::test]
async fn first_send_observation_survives_guard_cancellation_after_write() {
    use crate::tests::{diagnostic_lines, diagnostic_totals};

    let fixture = Fixture::new(false, 1);
    let target = socket().await;
    let address = target.local_addr().unwrap();
    let session = fixture.session(7);
    let mut sent = false;
    let result = session
        .guard(async {
            let selected = schedule_observed(
                &session,
                TcpLookup::from_addresses(vec![address]),
                b"once",
                &session.view.cancel,
                Instant::now(),
                |local| Box::pin(UdpSocket::bind(local)),
                &mut sent,
            )
            .await?;
            // Gate cancellation after the real send reports success, before the
            // outer guard's final lifecycle check. No timing race is required.
            session.view.cancel.cancel();
            Ok(selected)
        })
        .await;
    assert!(matches!(result, Err(TransportError::Cancelled)));
    assert!(sent);
    assert_eq!(receive(&target).await.0, b"once");
    no_packet(&target).await;
    let lines = diagnostic_lines(&fixture);
    assert_eq!(
        diagnostic_totals(&lines, "target_send", "accepted", Some("none")),
        (1, 4)
    );
    assert!(lines.iter().all(|line| !line.contains("outcome=dropped")));
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 4);
    fixture.finish().await;
}
