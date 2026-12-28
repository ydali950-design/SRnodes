use std::future::{poll_fn, Future};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use jz_node_control::TrafficRow;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::upload::UploadState;
use crate::{
    AccountMeter, AuthenticatedAccount, BookError, TcpDownload, TcpUpload, TrafficBook, UdpUpload,
};

fn authenticated(meter: &AccountMeter) -> AuthenticatedAccount {
    AuthenticatedAccount::after_authentication(meter).unwrap()
}

fn bound(meter: &AccountMeter) -> UploadState {
    let mut state = UploadState::default();
    state.bind(&authenticated(meter)).unwrap();
    state
}

fn poll(
    state: &mut UploadState,
    bytes: &[u8],
    datagram: bool,
    write: impl FnOnce(&[u8]) -> Poll<io::Result<usize>>,
) -> Poll<io::Result<usize>> {
    state.poll(
        &mut Context::from_waker(Waker::noop()),
        bytes,
        datagram,
        write,
    )
}

fn value(result: Poll<io::Result<usize>>) -> io::Result<usize> {
    match result {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("expected completed poll"),
    }
}

fn write_success(state: &mut UploadState, bytes: &[u8], datagram: bool) -> usize {
    value(poll(state, bytes, datagram, |offered| {
        Poll::Ready(Ok(offered.len()))
    }))
    .unwrap()
}

fn row(user_id: u64, u: u64, d: u64) -> TrafficRow {
    TrafficRow { user_id, u, d }
}

#[tokio::test]
async fn empty_udp_is_sent_but_adds_no_upload_bytes_and_revocation_still_blocks_it() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(31007, 7).unwrap();
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut upload = UdpUpload::unauthenticated(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    upload.bind_authenticated(&authenticated(&meter)).unwrap();
    let target = receiver.local_addr().unwrap();
    assert_eq!(upload.send_to(&[], target).await.unwrap(), 0);
    let mut buffer = [0u8; 1];
    assert_eq!(
        timeout(Duration::from_secs(1), receiver.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap()
            .0,
        0
    );
    assert!(book.capture().unwrap().data.is_empty());
    book.retire(&meter).unwrap();
    assert!(upload.send_to(&[], target).await.is_err());
}

#[test]
fn identity_and_capacity_are_validated_without_creating_partial_accounts() {
    assert!(matches!(
        TrafficBook::new(0),
        Err(BookError::InvalidCapacity)
    ));
    assert!(matches!(
        TrafficBook::new(65536),
        Err(BookError::InvalidCapacity)
    ));
    let mut book = TrafficBook::new(2).unwrap();
    for (port, user) in [(0, 1), (1, 0), (1, i32::MAX as u64 + 1)] {
        assert!(matches!(
            book.open_account(port, user),
            Err(BookError::InvalidIdentity)
        ));
    }
    let account = book.open_account(9001, 17).unwrap();
    assert_eq!(account.generation(), 1);
    assert!(matches!(
        book.open_account(9001, 18),
        Err(BookError::AlreadyActive)
    ));
    assert!(matches!(
        book.open_account(9002, 17),
        Err(BookError::AlreadyActive)
    ));
    assert!(matches!(book.account(9001, 18), Err(BookError::NotCurrent)));
    assert!(matches!(book.account(9002, 17), Err(BookError::NotCurrent)));
    let maximum = book.open_account(u16::MAX, i32::MAX as u64).unwrap();
    assert_eq!(maximum.generation(), 2);
    assert!(matches!(
        book.open_account(9003, 19),
        Err(BookError::CapacityReached)
    ));
    assert_eq!(
        book.account(9001, 17).unwrap().generation(),
        account.generation()
    );
}

#[test]
fn short_tcp_writes_count_four_plus_six_as_ten() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    let mut writer = bound(&meter);
    let bytes = b"0123456789";
    let first = value(poll(&mut writer, bytes, false, |offered| {
        assert_eq!(offered, bytes);
        Poll::Ready(Ok(4))
    }))
    .unwrap();
    let second = value(poll(&mut writer, &bytes[first..], false, |offered| {
        assert_eq!(offered, b"456789");
        Poll::Ready(Ok(6))
    }))
    .unwrap();
    assert_eq!((first, second), (4, 6));
    assert_eq!(book.capture().unwrap().data, vec![row(17, 10, 0)]);
}

#[test]
fn would_block_interrupted_and_pending_do_not_add_or_replay_bytes() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    let mut writer = bound(&meter);
    for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::Interrupted] {
        let mut calls = 0;
        let error = value(poll(&mut writer, b"0123456789", false, |_| {
            calls += 1;
            Poll::Ready(Err(io::Error::new(
                kind,
                "synthetic private target details",
            )))
        }))
        .unwrap_err();
        assert_eq!(calls, 1);
        assert_eq!(error.kind(), kind);
        assert_eq!(error.to_string(), "relay_target_write_failed");
        assert_eq!(meter.snapshot().unwrap().u, 0);
    }
    assert!(poll(&mut writer, b"0123456789", false, |_| Poll::Pending).is_pending());
    assert_eq!(meter.snapshot().unwrap().u, 0);
    assert_eq!(write_success(&mut writer, b"0123456789", false), 10);
    assert_eq!(meter.snapshot().unwrap().u, 10);
}

#[test]
fn successful_prefix_survives_failure_and_future_cancellation() {
    let mut book = TrafficBook::new(2).unwrap();
    let failed = book.open_account(9001, 17).unwrap();
    let mut first = bound(&failed);
    assert_eq!(write_success(&mut first, b"0123", false), 4);
    let error = value(poll(&mut first, b"456789", false, |_| {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "private target",
        )))
    }))
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert!(value(poll(&mut first, b"456789", false, |_| panic!(
        "closed writer touched socket"
    )))
    .is_err());
    assert_eq!(failed.snapshot().unwrap().u, 4);

    let cancelled = book.open_account(9002, 18).unwrap();
    let mut second = bound(&cancelled);
    write_success(&mut second, b"0123", false);
    let mut pending = Box::pin(poll_fn(|cx| {
        second.poll(cx, b"456789", false, |_| Poll::Pending)
    }));
    assert!(pending
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_pending());
    // Dropping the pending future cannot commit its unaccepted suffix.
    drop(pending);
    drop(second);
    assert_eq!(cancelled.snapshot().unwrap().u, 4);
    assert_eq!(
        book.capture().unwrap().data,
        vec![row(17, 4, 0), row(18, 4, 0)]
    );
}

#[test]
fn unauthenticated_data_never_reaches_socket_or_later_account() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    let mut writer = UploadState::default();
    let error = value(poll(&mut writer, b"1234567", false, |_| {
        panic!("unauthenticated upload touched socket")
    }))
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(book.capture().unwrap().data.is_empty());
    writer.bind(&authenticated(&meter)).unwrap();
    write_success(&mut writer, b"abc", false);
    assert_eq!(book.capture().unwrap().data, vec![row(17, 3, 0)]);
}

#[test]
fn binding_is_once_only_for_tcp_and_udp_even_to_the_same_account() {
    let mut book = TrafficBook::new(2).unwrap();
    let first = book.open_account(9001, 17).unwrap();
    let second = book.open_account(9002, 18).unwrap();
    for datagram in [false, true] {
        let mut writer = bound(&first);
        assert!(writer.bind(&authenticated(&first)).is_err());
        assert!(writer.bind(&authenticated(&second)).is_err());
        write_success(&mut writer, b"abc", datagram);
    }
    assert_eq!(first.snapshot().unwrap().u, 6);
    assert_eq!(second.snapshot().unwrap().u, 0);
}

#[test]
fn connections_and_transports_share_one_logical_account_without_cross_user_counts() {
    let mut book = TrafficBook::new(2).unwrap();
    let first = book.open_account(9001, 17).unwrap();
    let second = book.open_account(9002, 18).unwrap();
    let same = book.account(9001, 17).unwrap();
    write_success(&mut bound(&first), b"tcp", false);
    write_success(&mut bound(&same), b"second", false);
    write_success(&mut bound(&same), b"udp", true);
    write_success(&mut bound(&second), b"other", true);
    authenticated(&first).record_encoded_download(31).unwrap();
    authenticated(&second).record_encoded_download(7).unwrap();
    assert_eq!(
        book.capture().unwrap().data,
        vec![row(17, 12, 31), row(18, 5, 7)]
    );
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn retirement_wakes_all_pending_writers_and_blocks_new_socket_polls() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    let mut writers = [bound(&meter), bound(&meter)];
    let session = authenticated(&meter);
    let wakes = [
        Arc::new(WakeCount::default()),
        Arc::new(WakeCount::default()),
    ];
    for (writer, wake) in writers.iter_mut().zip(&wakes) {
        let waker = Waker::from(wake.clone());
        assert!(writer
            .poll(&mut Context::from_waker(&waker), b"pending", false, |_| {
                Poll::Pending
            })
            .is_pending());
    }
    assert!(book.retire(&meter).unwrap().data.is_empty());
    for (writer, wake) in writers.iter_mut().zip(&wakes) {
        assert!(wake.0.load(Ordering::SeqCst) > 0);
        let error = value(poll(writer, b"pending", false, |_| {
            panic!("revoked socket poll")
        }))
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
    assert!(session.record_encoded_download(1).is_err());
}

#[test]
fn old_retirement_cannot_clear_new_generation_for_same_user_and_port() {
    let mut book = TrafficBook::new(1).unwrap();
    let old = book.open_account(9001, 17).unwrap();
    let mut old_writer = bound(&old);
    write_success(&mut old_writer, b"1234", false);
    assert_eq!(book.retire(&old).unwrap().data, vec![row(17, 4, 0)]);
    let current = book.open_account(9001, 17).unwrap();
    assert!(current.generation() > old.generation());
    let mut current_writer = bound(&current);
    write_success(&mut current_writer, b"abc", false);
    assert_eq!(book.capture().unwrap().data, vec![row(17, 3, 0)]);
    assert_eq!(book.retire(&old), Err(BookError::NotCurrent));
    assert!(value(poll(&mut old_writer, b"stale", false, |_| panic!(
        "old socket poll"
    )))
    .is_err());
    write_success(&mut current_writer, b"next", false);
    assert_eq!(book.capture().unwrap().data, vec![row(17, 4, 0)]);
    assert_eq!(old.snapshot().unwrap().u, 4);
    assert_eq!(current.snapshot().unwrap().u, 7);
}

#[test]
fn same_port_new_user_and_foreign_book_are_never_rebound() {
    let mut book = TrafficBook::new(1).unwrap();
    let mut foreign = TrafficBook::new(1).unwrap();
    let old = book.open_account(9001, 17).unwrap();
    let lookalike = foreign.open_account(9001, 17).unwrap();
    assert_eq!(lookalike.generation(), old.generation());
    assert_eq!(book.retire(&lookalike), Err(BookError::NotCurrent));
    write_success(&mut bound(&old), b"old", false);
    assert_eq!(book.retire(&old).unwrap().data, vec![row(17, 3, 0)]);
    let new = book.open_account(9001, 18).unwrap();
    write_success(&mut bound(&new), b"newest", false);
    assert_eq!(book.capture().unwrap().data, vec![row(18, 6, 0)]);
}

#[test]
fn batch_retirement_includes_active_deltas_and_all_retiring_tails_once() {
    let mut book = TrafficBook::new(3).unwrap();
    let active = book.open_account(9001, 17).unwrap();
    let first = book.open_account(9002, 18).unwrap();
    let second = book.open_account(9003, 19).unwrap();
    for meter in [&active, &first, &second] {
        write_success(&mut bound(meter), b"old", false);
    }
    assert_eq!(book.capture().unwrap().data.len(), 3);
    write_success(&mut bound(&active), b"four", false);
    write_success(&mut bound(&first), b"one", true);
    write_success(&mut bound(&second), b"xx", false);
    authenticated(&first).record_encoded_download(5).unwrap();
    let batch = book.retire_many(&[second.clone(), first.clone()]).unwrap();
    assert_eq!(
        batch.data,
        vec![row(17, 4, 0), row(18, 3, 5), row(19, 2, 0)]
    );
    assert!(bound_attempt(&first).is_err());
    assert!(bound_attempt(&second).is_err());
    assert!(matches!(book.account(9002, 18), Err(BookError::NotCurrent)));
    assert!(matches!(book.account(9003, 19), Err(BookError::NotCurrent)));
    // A failed HTTP submission discards this single whole-book batch.
    drop(batch);
    assert!(book.capture().unwrap().data.is_empty());
    write_success(&mut bound(&active), b"alive", false);
    assert_eq!(book.capture().unwrap().data, vec![row(17, 5, 0)]);

    let renewed = book.open_account(9002, 18).unwrap();
    assert!(renewed.generation() > first.generation());
    write_success(&mut bound(&renewed), b"new", false);
    assert_eq!(book.capture().unwrap().data, vec![row(18, 3, 0)]);
    write_success(&mut bound(&active), b"a", false);
    write_success(&mut bound(&renewed), b"bb", false);
    assert_eq!(
        book.retire_many(&[active.clone(), first]),
        Err(BookError::NotCurrent)
    );
    assert_eq!(
        book.capture().unwrap().data,
        vec![row(17, 1, 0), row(18, 2, 0)]
    );
    assert!(bound_attempt(&active).is_ok());
    assert!(bound_attempt(&renewed).is_ok());
}

#[test]
fn invalid_or_duplicate_batch_rejects_every_retirement_without_advancing_baselines() {
    let mut book = TrafficBook::new(2).unwrap();
    let first = book.open_account(9001, 17).unwrap();
    let second = book.open_account(9002, 18).unwrap();
    let mut foreign = TrafficBook::new(2).unwrap();
    foreign.open_account(9001, 17).unwrap();
    let lookalike = foreign.open_account(9002, 18).unwrap();
    assert_eq!(lookalike.generation(), second.generation());
    for meter in [&first, &second] {
        write_success(&mut bound(meter), b"old", false);
    }
    book.capture().unwrap();
    for meter in [&first, &second] {
        write_success(&mut bound(meter), b"delta", false);
    }
    assert_eq!(
        book.retire_many(&[first.clone(), lookalike]),
        Err(BookError::NotCurrent)
    );
    assert_eq!(
        book.retire_many(&[first.clone(), first.clone()]),
        Err(BookError::DuplicateRetirement)
    );
    assert_eq!(
        book.capture().unwrap().data,
        vec![row(17, 5, 0), row(18, 5, 0)]
    );
    for meter in [&first, &second] {
        assert!(bound_attempt(meter).is_ok());
        assert!(matches!(
            book.open_account(meter.port() + 100, meter.user_id()),
            Err(BookError::AlreadyActive)
        ));
    }
    book.retire_many(&[first, second]).unwrap();
    assert!(book.open_account(9101, 17).is_ok());
    assert!(book.open_account(9102, 18).is_ok());
}

#[test]
fn single_retirement_also_captures_other_active_accounts() {
    let mut book = TrafficBook::new(2).unwrap();
    let first = book.open_account(9001, 17).unwrap();
    let second = book.open_account(9002, 18).unwrap();
    write_success(&mut bound(&first), b"old", false);
    write_success(&mut bound(&second), b"active", false);
    assert_eq!(
        book.retire(&first).unwrap().data,
        vec![row(17, 3, 0), row(18, 6, 0)]
    );
    assert!(book.capture().unwrap().data.is_empty());
    write_success(&mut bound(&second), b"a", false);
    assert_eq!(book.capture().unwrap().data, vec![row(18, 1, 0)]);
}

#[test]
fn dropping_book_revokes_external_meters_and_wakes_waiters() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    let mut writer = bound(&meter);
    let wake = Arc::new(WakeCount::default());
    let waker = Waker::from(wake.clone());
    assert!(writer
        .poll(&mut Context::from_waker(&waker), b"pending", false, |_| {
            Poll::Pending
        })
        .is_pending());
    drop(book);
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    assert!(value(poll(&mut writer, b"new", false, |_| panic!(
        "dropped book allowed write"
    )))
    .is_err());
    assert!(bound_attempt(&meter).is_err());
}

fn bound_attempt(meter: &AccountMeter) -> io::Result<()> {
    UploadState::default().bind(&AuthenticatedAccount::after_authentication(meter)?)
}

#[test]
fn tcp_capacity_is_reserved_before_write_and_only_successful_prefix_is_counted() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    meter.seed_counters(i64::MAX as u64 - 2, 0);
    let mut writer = bound(&meter);
    let sent = value(poll(&mut writer, b"abcdef", false, |offered| {
        assert_eq!(offered, b"ab");
        Poll::Ready(Ok(2))
    }))
    .unwrap();
    assert_eq!(sent, 2);
    assert_eq!(meter.snapshot().unwrap().u, i64::MAX as u64);
    let error = value(poll(&mut writer, b"cdef", false, |_| {
        panic!("over-capacity socket poll")
    }))
    .unwrap_err();
    assert_eq!(error.to_string(), "relay_counter_exhausted");
}

#[test]
fn udp_oversized_packet_preserves_association_until_remaining_capacity_is_used() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    meter.seed_counters(i64::MAX as u64 - 2, 0);
    let mut writer = bound(&meter);
    let error = value(poll(&mut writer, b"abc", true, |_| {
        panic!("partial datagram reservation")
    }))
    .unwrap_err();
    assert_eq!(error.to_string(), "relay_datagram_capacity_insufficient");
    assert_eq!(meter.snapshot().unwrap().u, i64::MAX as u64 - 2);
    assert_eq!(write_success(&mut writer, b"ab", true), 2);
    assert_eq!(meter.snapshot().unwrap().u, i64::MAX as u64);
    let exhausted = value(poll(&mut writer, b"x", true, |_| {
        panic!("exhausted datagram touched socket")
    }))
    .unwrap_err();
    assert_eq!(exhausted.to_string(), "relay_counter_exhausted");
    let closed = value(poll(&mut writer, b"x", true, |_| {
        panic!("closed datagram touched socket")
    }))
    .unwrap_err();
    assert_eq!(closed.kind(), io::ErrorKind::BrokenPipe);
}

#[test]
fn udp_target_errors_affect_only_the_current_packet_without_automatic_replay() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    let mut writer = bound(&meter);
    // PermissionDenied and Other overlap local failure kinds, proving that
    // classification uses the typed source rather than ErrorKind or strings.
    for kind in [
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::InvalidInput,
        io::ErrorKind::Other,
        io::ErrorKind::WouldBlock,
        io::ErrorKind::Interrupted,
    ] {
        let mut calls = 0;
        let error = value(poll(&mut writer, b"failed packet", true, |_| {
            calls += 1;
            Poll::Ready(Err(io::Error::new(kind, "private target details")))
        }))
        .unwrap_err();
        assert_eq!(calls, 1);
        assert_eq!(error.kind(), kind);
        assert_eq!(error.to_string(), "relay_target_write_failed");
        assert_eq!(meter.snapshot().unwrap().u, 0);
    }
    assert_eq!(write_success(&mut writer, b"abc", true), 3);
    assert_eq!(book.capture().unwrap().data, vec![row(17, 3, 0)]);
}

#[test]
fn datagram_short_return_is_counted_once_and_never_replayed_as_remainder() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    let mut writer = bound(&meter);
    let mut calls = 0;
    let error = value(poll(&mut writer, b"0123456789", true, |_| {
        calls += 1;
        Poll::Ready(Ok(4))
    }))
    .unwrap_err();
    assert_eq!(error.to_string(), "relay_datagram_partial_write");
    assert_eq!(calls, 1);
    assert_eq!(meter.snapshot().unwrap().u, 4);
    assert!(value(poll(&mut writer, b"456789", true, |_| panic!(
        "UDP remainder resent"
    )))
    .is_err());
}

#[test]
fn zero_write_invalid_socket_count_and_datagram_error_do_not_invent_traffic() {
    for datagram in [false, true] {
        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let mut zero_writer = bound(&meter);
        let error = value(poll(&mut zero_writer, b"data", datagram, |_| {
            Poll::Ready(Ok(0))
        }))
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        assert!(value(poll(&mut zero_writer, b"next", datagram, |_| {
            panic!("zero-write failure did not close upload")
        }))
        .is_err());
        let mut invalid_writer = bound(&meter);
        let error = value(poll(&mut invalid_writer, b"data", datagram, |_| {
            Poll::Ready(Ok(5))
        }))
        .unwrap_err();
        assert_eq!(error.to_string(), "relay_socket_count_invalid");
        assert!(value(poll(&mut invalid_writer, b"next", datagram, |_| {
            panic!("invalid-count failure did not close upload")
        }))
        .is_err());
        let error = value(poll(&mut bound(&meter), b"data", datagram, |_| {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "private",
            )))
        }))
        .unwrap_err();
        assert_eq!(error.to_string(), "relay_target_write_failed");
        assert_eq!(meter.snapshot().unwrap().u, 0);
        let mut called = false;
        assert_eq!(
            value(poll(&mut bound(&meter), b"", datagram, |bytes| {
                assert!(datagram);
                assert!(bytes.is_empty());
                called = true;
                Poll::Ready(Ok(0))
            }))
            .unwrap(),
            0
        );
        assert_eq!(called, datagram);
        assert_eq!(meter.snapshot().unwrap().u, 0);
    }
}

#[test]
fn downstream_keeps_encoded_once_boundary_independent_of_upload_retries() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    let session = authenticated(&meter);
    session.record_encoded_download(31).unwrap();
    let mut writer = bound(&meter);
    write_success(&mut writer, b"1234", false);
    assert!(poll(&mut writer, b"567890", false, |_| Poll::Pending).is_pending());
    write_success(&mut writer, b"567890", false);
    assert_eq!(book.capture().unwrap().data, vec![row(17, 10, 31)]);
    meter.seed_counters(10, i64::MAX as u64 - 1);
    assert!(session.record_encoded_download(2).is_err());
    assert_eq!(meter.snapshot().unwrap().d, i64::MAX as u64 - 1);
    session.record_encoded_download(1).unwrap();
    assert_eq!(meter.snapshot().unwrap().d, i64::MAX as u64);
}

#[test]
fn ordinary_report_failure_does_not_replay_captured_upload_or_retirement_tail() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    let mut writer = bound(&meter);
    write_success(&mut writer, b"0123456789", false);
    let sent_once = book.capture().unwrap();
    assert_eq!(sent_once.data, vec![row(17, 10, 0)]);
    // Model a failed HTTP attempt: discard its already-captured request.
    drop(sent_once);
    assert!(book.capture().unwrap().data.is_empty());
    write_success(&mut writer, b"abc", false);
    let tail_once = book.retire(&meter).unwrap();
    assert_eq!(tail_once.data, vec![row(17, 3, 0)]);
    drop(tail_once);
    assert!(book.capture().unwrap().data.is_empty());
    assert_eq!(book.retire(&meter), Err(BookError::NotCurrent));
}

#[tokio::test]
async fn real_tcp_blocks_unauthenticated_and_revoked_writes_and_counts_received_bytes() {
    timeout(Duration::from_secs(5), async {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(address).await.unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut target, _) = listener.accept().await.unwrap();
            let (_read, write) = client.into_split();
            let mut upload = TcpUpload::unauthenticated(write);
            assert_eq!(
                upload.write_all(b"1234567").await.unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            let mut book = TrafficBook::new(1).unwrap();
            let meter = book.open_account(9001, 17).unwrap();
            upload.bind_authenticated(&authenticated(&meter)).unwrap();
            upload.write_all(b"abc").await.unwrap();
            let mut received = [0; 3];
            target.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"abc");
            assert_eq!(book.retire(&meter).unwrap().data, vec![row(17, 3, 0)]);
            assert!(upload.write_all(b"revoked").await.is_err());
            upload.shutdown().await.unwrap();
            let mut extra = Vec::new();
            target.read_to_end(&mut extra).await.unwrap();
            assert!(extra.is_empty());
        }
    })
    .await
    .expect("bounded real TCP fixture");
}

#[tokio::test]
async fn real_udp_binds_once_and_never_sends_unverified_or_retired_payload() {
    timeout(Duration::from_secs(5), async {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let target = UdpSocket::bind(address).await.unwrap();
            let socket = UdpSocket::bind(address).await.unwrap();
            let mut upload = UdpUpload::unauthenticated(socket);
            let destination = target.local_addr().unwrap();
            assert!(upload.send_to(b"unverified", destination).await.is_err());
            let mut book = TrafficBook::new(2).unwrap();
            let meter = book.open_account(9001, 17).unwrap();
            let other = book.open_account(9002, 18).unwrap();
            upload.bind_authenticated(&authenticated(&meter)).unwrap();
            assert!(upload.bind_authenticated(&authenticated(&other)).is_err());
            assert_eq!(upload.send_to(b"abc", destination).await.unwrap(), 3);
            let mut bytes = [0; 64];
            let (length, source) = target.recv_from(&mut bytes).await.unwrap();
            assert_eq!(&bytes[..length], b"abc");
            target.send_to(b"reply", source).await.unwrap();
            let (length, _) = upload.recv_from(&mut bytes).await.unwrap();
            assert_eq!(&bytes[..length], b"reply");
            assert_eq!(meter.snapshot().unwrap().d, 0);
            assert_eq!(book.retire(&meter).unwrap().data, vec![row(17, 3, 0)]);
            assert!(upload.send_to(b"revoked", destination).await.is_err());
            assert!(
                timeout(Duration::from_millis(100), target.recv_from(&mut bytes))
                    .await
                    .is_err()
            );
            assert_eq!(other.snapshot().unwrap().u, 0);
        }
    })
    .await
    .expect("bounded real UDP fixture");
}

#[tokio::test]
async fn real_udp_oversized_send_failure_allows_the_next_small_packet_on_same_association() {
    timeout(Duration::from_secs(5), async {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let target = UdpSocket::bind(address).await.unwrap();
            let mut upload = UdpUpload::unauthenticated(UdpSocket::bind(address).await.unwrap());
            let mut book = TrafficBook::new(1).unwrap();
            let meter = book.open_account(9001, 17).unwrap();
            upload.bind_authenticated(&authenticated(&meter)).unwrap();
            let destination = target.local_addr().unwrap();
            // Larger than a regular UDP datagram in either address family.
            let too_large = vec![b'x'; 65_536];
            let error = upload.send_to(&too_large, destination).await.unwrap_err();
            assert_eq!(error.to_string(), "relay_target_write_failed");
            assert_eq!(meter.snapshot().unwrap().u, 0);
            assert_eq!(upload.send_to(b"abc", destination).await.unwrap(), 3);
            let mut received = [0; 64];
            let (length, _) = target.recv_from(&mut received).await.unwrap();
            assert_eq!(&received[..length], b"abc");
            assert_eq!(book.capture().unwrap().data, vec![row(17, 3, 0)]);
            assert!(
                timeout(Duration::from_millis(100), target.recv_from(&mut received))
                    .await
                    .is_err()
            );
        }
    })
    .await
    .expect("bounded real UDP packet error fixture");
}

#[tokio::test]
async fn authenticated_session_precedes_target_connect_and_download_survives_tcp_half_close() {
    timeout(Duration::from_secs(5), async {
        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let session = authenticated(&meter);
        // Authentication/session creation is possible before target connection.
        // Handshake/auth/obfs/control replies never enter traffic accounting.
        assert!(book.capture().unwrap().data.is_empty());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut target, _) = listener.accept().await.unwrap();
        let (mut read, write) = socket.into_split();
        let mut upload = TcpUpload::unauthenticated(write);
        upload.bind_authenticated(&session).unwrap();
        upload.write_all(b"abc").await.unwrap();
        upload.shutdown().await.unwrap();
        let mut received = Vec::new();
        target.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"abc");
        target.write_all(b"target-data").await.unwrap();
        let mut response = [0; 11];
        read.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"target-data");
        session.record_encoded_download(response.len()).unwrap();
        assert_eq!(book.retire(&meter).unwrap().data, vec![row(17, 3, 11)]);
        assert!(session.record_encoded_download(1).is_err());
        assert!(AuthenticatedAccount::after_authentication(&meter).is_err());
    })
    .await
    .expect("bounded authenticated download fixture");
}

#[tokio::test]
async fn real_udp_receive_requires_authentication_and_retirement_wakes_pending_receive() {
    timeout(Duration::from_secs(5), async {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let target = UdpSocket::bind(address).await.unwrap();
            let socket = UdpSocket::bind(address).await.unwrap();
            let destination = socket.local_addr().unwrap();
            let mut upload = UdpUpload::unauthenticated(socket);
            let mut received = [0; 64];
            target.send_to(b"queued", destination).await.unwrap();
            assert_eq!(
                upload.recv_from(&mut received).await.unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            let mut book = TrafficBook::new(1).unwrap();
            let meter = book.open_account(9001, 17).unwrap();
            upload.bind_authenticated(&authenticated(&meter)).unwrap();
            let (length, _) = upload.recv_from(&mut received).await.unwrap();
            assert_eq!(&received[..length], b"queued");
            received.fill(0);
            let wake = Arc::new(WakeCount::default());
            let waker = Waker::from(wake.clone());
            let mut pending = Box::pin(upload.recv_from(&mut received));
            assert!(pending
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending());
            book.retire(&meter).unwrap();
            assert!(wake.0.load(Ordering::SeqCst) > 0);
            // A reply arrives after retirement, before the pending task resumes.
            target.send_to(b"late", destination).await.unwrap();
            assert_eq!(
                pending.await.unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(received, [0; 64]);
            assert!(upload.recv_from(&mut received).await.is_err());
            assert_eq!(meter.snapshot().unwrap().d, 0);
        }
    })
    .await
    .expect("bounded UDP receive authentication fixture");
}

#[tokio::test]
async fn client_download_counts_successful_prefix_and_stops_on_revocation() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let (_read, write) = server.into_split();
        let mut output = TcpDownload::handshake(write);
        output.write_all(b"hello").await.unwrap();
        let mut handshake = [0; 5];
        client.read_exact(&mut handshake).await.unwrap();
        assert_eq!(&handshake, b"hello");

        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let session = authenticated(&meter);
        output.bind_authenticated(&session).unwrap();
        assert!(output.bind_authenticated(&session).is_err());
        assert_eq!(meter.snapshot().unwrap().d, 0);
        // A later failure cannot count the unsent suffix of a TCP response.
        let mut offset = 0;
        while offset < 4 {
            offset += poll_fn(|cx| Pin::new(&mut output).poll_write_target(cx, &b"0123"[offset..]))
                .await
                .unwrap();
        }
        assert_eq!(book.retire(&meter).unwrap().data, vec![row(17, 0, 4)]);
        assert!(
            poll_fn(|cx| Pin::new(&mut output).poll_write_target(cx, b"456789"))
                .await
                .is_err()
        );
        output.shutdown().await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"0123");
        assert_eq!(meter.snapshot().unwrap().d, 4);
    })
    .await
    .expect("bounded client download revocation fixture");
}

#[tokio::test]
async fn revoked_connect_and_datagram_download_do_not_touch_new_peers() {
    timeout(Duration::from_secs(5), async {
        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let session = authenticated(&meter);
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = target.local_addr().unwrap();
        assert_eq!(
            session
                .send_encoded_datagram(&sender, b"encoded", destination)
                .await
                .unwrap(),
            7
        );
        let mut received = [0; 32];
        let (length, _) = target.recv_from(&mut received).await.unwrap();
        assert_eq!(&received[..length], b"encoded");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_socket = session
            .connect_tcp(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        drop((live_socket, accepted));
        book.retire(&meter).unwrap();
        session.revoked().await;
        assert!(session.ensure_active().is_err());
        assert!(session
            .connect_tcp(listener.local_addr().unwrap())
            .await
            .is_err());
        assert!(session
            .send_encoded_datagram(&sender, b"late", destination)
            .await
            .is_err());
        assert_eq!(meter.snapshot().unwrap().d, 7);
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());
        assert!(
            timeout(Duration::from_millis(100), target.recv_from(&mut received))
                .await
                .is_err()
        );
    })
    .await
    .expect("bounded connect and UDP downstream revocation fixture");
}

#[tokio::test]
async fn one_udp_association_can_receive_while_its_send_is_pending() {
    timeout(Duration::from_secs(5), async {
        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = target.local_addr().unwrap();
        let mut upload = UdpUpload::unauthenticated(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        upload.bind_authenticated(&authenticated(&meter)).unwrap();
        let exchange = async {
            let mut received = [0; 32];
            let (sent, reply) = tokio::join!(
                upload.send_to(b"request", destination),
                upload.recv_from(&mut received)
            );
            assert_eq!(sent.unwrap(), 7);
            let (length, peer) = reply.unwrap();
            assert_eq!(peer, destination);
            assert_eq!(&received[..length], b"response");
        };
        let echo = async {
            let mut received = [0; 32];
            let (length, peer) = target.recv_from(&mut received).await.unwrap();
            assert_eq!(&received[..length], b"request");
            target.send_to(b"response", peer).await.unwrap();
        };
        tokio::join!(exchange, echo);
        assert_eq!(book.capture().unwrap().data, vec![row(17, 7, 0)]);
    })
    .await
    .expect("bounded full duplex UDP fixture");
}

#[tokio::test]
async fn legacy_udp_carrier_download_retries_keep_old_count_boundary_and_stop_on_revocation() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let (_read, write) = server.into_split();
        let mut output = TcpDownload::handshake(write);
        output.write_all(b"hello").await.unwrap();
        let mut handshake = [0; 5];
        client.read_exact(&mut handshake).await.unwrap();
        assert_eq!(&handshake, b"hello");

        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let session = authenticated(&meter);
        output.bind_authenticated(&session).unwrap();
        assert!(output.bind_authenticated(&session).is_err());
        assert_eq!(meter.snapshot().unwrap().d, 0);
        // One full encoded target response is charged before its first write.
        session.record_encoded_download(10).unwrap();
        output.write_all(b"0123").await.unwrap();
        assert_eq!(book.retire(&meter).unwrap().data, vec![row(17, 0, 10)]);
        assert!(output.write_all(b"456789").await.is_err());
        output.shutdown().await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"0123");
        assert_eq!(meter.snapshot().unwrap().d, 10);
    })
    .await
    .expect("bounded client download revocation fixture");
}
