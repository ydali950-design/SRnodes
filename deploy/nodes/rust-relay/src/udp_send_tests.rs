use super::*;
use crate::{AccountMeter, AuthenticatedAccount, TrafficBook, UdpUpload};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

const ROUTE_ERRNOS: [i32; 3] = [97, 99, 101];
const LINUX_ROUTE_ERRORS_SUPPORTED: bool = cfg!(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
));

fn bound(meter: &AccountMeter) -> UdpSendState {
    let mut state = UdpSendState::default();
    state
        .upload
        .bind(&AuthenticatedAccount::after_authentication(meter).unwrap())
        .unwrap();
    state
}

#[test]
fn only_exact_synchronous_route_errors_before_success_allow_target_fallback() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    for errno in ROUTE_ERRNOS {
        let mut state = bound(&meter);
        let mut calls = 0;
        let error = state
            .try_send(b"fixture", |_| {
                calls += 1;
                Err(io::Error::from_raw_os_error(errno))
            })
            .unwrap_err();
        assert_eq!(calls, 1);
        assert_eq!(error.origin(), UdpSendErrorOrigin::SocketSend);
        assert_eq!(error.raw_os_error(), Some(errno));
        assert_eq!(error.can_retry_target(), LINUX_ROUTE_ERRORS_SUPPORTED);
        assert_eq!(error.to_string(), "relay_target_write_failed");
        let original_kind = io::Error::from_raw_os_error(errno).kind();
        let legacy = error.into_io();
        assert_eq!(legacy.kind(), original_kind);
        assert_eq!(legacy.raw_os_error(), None);
        assert_eq!(legacy.to_string(), "relay_target_write_failed");
    }
    assert_eq!(meter.snapshot().unwrap().u, 0);
}

#[test]
fn error_kind_or_message_without_syscall_errno_never_allows_fallback() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    for kind in [
        io::ErrorKind::AddrNotAvailable,
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::Other,
    ] {
        let error = bound(&meter)
            .try_send(b"fixture", |_| {
                Err(io::Error::new(kind, "fixture-private-error-detail"))
            })
            .unwrap_err();
        assert_eq!(error.origin(), UdpSendErrorOrigin::SocketSend);
        assert_eq!(error.kind(), kind);
        assert_eq!(error.raw_os_error(), None);
        assert!(!error.can_retry_target());
        assert_eq!(error.to_string(), "relay_target_write_failed");
        assert!(!format!("{error:?}").contains("fixture-private-error-detail"));
    }
    assert_eq!(meter.snapshot().unwrap().u, 0);
}

#[test]
fn other_raw_errors_and_readiness_errors_never_allow_target_fallback() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    for errno in [4, 11, 13, 22, 90, 111, 113] {
        let error = bound(&meter)
            .try_send(b"fixture", |_| Err(io::Error::from_raw_os_error(errno)))
            .unwrap_err();
        assert_eq!(error.origin(), UdpSendErrorOrigin::SocketSend);
        assert_eq!(error.raw_os_error(), Some(errno));
        assert!(!error.can_retry_target());
    }
    for errno in ROUTE_ERRNOS {
        let error = UdpSendError::readiness(io::Error::from_raw_os_error(errno));
        assert_eq!(error.origin(), UdpSendErrorOrigin::SocketReadiness);
        assert_eq!(error.raw_os_error(), Some(errno));
        assert!(!error.can_retry_target());
        assert_eq!(error.to_string(), "relay_target_write_failed");
    }
    assert_eq!(meter.snapshot().unwrap().u, 0);
}

#[test]
fn account_and_capacity_failures_do_not_claim_a_socket_send() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    let mut unbound = UdpSendState::default();
    let error = unbound
        .try_send(b"fixture", |_| panic!("unauthenticated socket call"))
        .unwrap_err();
    assert_eq!(error.origin(), UdpSendErrorOrigin::AccountOrState);
    assert_eq!(error.raw_os_error(), None);
    assert!(!error.can_retry_target());

    let mut state = bound(&meter);
    meter.seed_counters(i64::MAX as u64 - 2, 0);
    let error = state
        .try_send(b"too-large", |_| panic!("capacity-rejected socket call"))
        .unwrap_err();
    assert_eq!(error.origin(), UdpSendErrorOrigin::AccountOrState);
    assert_eq!(error.to_string(), "relay_datagram_capacity_insufficient");
    assert!(!error.can_retry_target());
    assert_eq!(state.try_send(b"ok", |_| Ok(2)).unwrap(), 2);
    let error = state
        .try_send(b"x", |_| panic!("exhausted socket call"))
        .unwrap_err();
    assert_eq!(error.origin(), UdpSendErrorOrigin::AccountOrState);
    assert_eq!(error.to_string(), "relay_counter_exhausted");
    assert!(!error.can_retry_target());

    let mut retired = bound(&meter);
    book.retire(&meter).unwrap();
    let error = retired
        .try_send(b"x", |_| panic!("retired socket call"))
        .unwrap_err();
    assert_eq!(error.origin(), UdpSendErrorOrigin::AccountOrState);
    assert_eq!(error.to_string(), "relay_account_revoked");
    assert!(!error.can_retry_target());
}

#[test]
fn any_success_including_empty_datagram_disables_later_target_fallback() {
    for payload in [b"".as_slice(), b"fixture".as_slice()] {
        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let mut state = bound(&meter);
        let mut calls = 0;
        assert_eq!(
            state
                .try_send(payload, |offered| {
                    calls += 1;
                    Ok(offered.len())
                })
                .unwrap(),
            payload.len()
        );
        for errno in ROUTE_ERRNOS {
            let error = state
                .try_send(b"later", |_| Err(io::Error::from_raw_os_error(errno)))
                .unwrap_err();
            assert_eq!(error.origin(), UdpSendErrorOrigin::SocketSend);
            assert_eq!(error.raw_os_error(), Some(errno));
            assert!(!error.can_retry_target());
        }
        assert_eq!(calls, 1);
        assert_eq!(meter.snapshot().unwrap().u, payload.len() as u64);
    }
}

#[test]
fn partial_zero_and_invalid_write_results_are_not_retryable_send_failures() {
    for (returned, counted, message) in [
        (2, 2, "relay_datagram_partial_write"),
        (0, 0, "relay_target_write_zero"),
        (5, 0, "relay_socket_count_invalid"),
    ] {
        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let mut state = bound(&meter);
        let error = state.try_send(b"data", |_| Ok(returned)).unwrap_err();
        assert_eq!(error.origin(), UdpSendErrorOrigin::WriteResult);
        assert_eq!(error.raw_os_error(), None);
        assert_eq!(error.to_string(), message);
        assert!(!error.can_retry_target());
        assert_eq!(meter.snapshot().unwrap().u, counted);
        assert!(state.succeeded);
        let next = state
            .try_send(b"data", |_| panic!("invalid write must close upload"))
            .unwrap_err();
        assert_eq!(next.origin(), UdpSendErrorOrigin::AccountOrState);
        assert!(!next.can_retry_target());
    }
}

#[test]
fn would_block_preserves_same_socket_attempt_and_counts_only_later_success() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    let mut state = bound(&meter);
    let error = state
        .try_send(b"data", |_| Err(io::ErrorKind::WouldBlock.into()))
        .unwrap_err();
    assert_eq!(error.origin(), UdpSendErrorOrigin::SocketSend);
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert!(!error.can_retry_target());
    assert!(!state.succeeded);
    assert_eq!(meter.snapshot().unwrap().u, 0);
    assert_eq!(state.try_send(b"data", |_| Ok(4)).unwrap(), 4);
    assert!(state.succeeded);
    assert_eq!(meter.snapshot().unwrap().u, 4);
}

#[tokio::test]
async fn legacy_and_classified_sends_share_success_history_on_real_socket() {
    timeout(Duration::from_secs(5), async {
        for classified in [false, true] {
            let mut book = TrafficBook::new(1).unwrap();
            let meter = book.open_account(9001, 17).unwrap();
            let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target = receiver.local_addr().unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut upload = UdpUpload::unauthenticated(socket);
            upload
                .bind_authenticated(&AuthenticatedAccount::after_authentication(&meter).unwrap())
                .unwrap();
            let result = if classified {
                upload.send_to_classified(&[], target).await.unwrap()
            } else {
                upload.send_to(&[], target).await.unwrap()
            };
            assert_eq!(result, 0);
            let mut buffer = [0; 1];
            assert_eq!(receiver.recv_from(&mut buffer).await.unwrap().0, 0);
            let error = upload
                .state
                .lock()
                .unwrap()
                .try_send(b"later", |_| Err(io::Error::from_raw_os_error(101)))
                .unwrap_err();
            assert_eq!(error.origin(), UdpSendErrorOrigin::SocketSend);
            assert!(!error.can_retry_target());
            assert_eq!(meter.snapshot().unwrap().u, 0);
            book.retire(&meter).unwrap();
            let error = upload
                .send_to_classified(b"late", target)
                .await
                .unwrap_err();
            assert_eq!(error.origin(), UdpSendErrorOrigin::AccountOrState);
            assert!(!error.can_retry_target());
        }
    })
    .await
    .expect("bounded real classified and legacy send fixture");
}
