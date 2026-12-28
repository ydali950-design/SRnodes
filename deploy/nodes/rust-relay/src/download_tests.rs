use super::*;
use crate::{AccountMeter, TrafficBook};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Wake, Waker};

fn setup() -> (TrafficBook, AccountMeter, DownloadState) {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    let mut state = DownloadState::default();
    state
        .bind(&AuthenticatedAccount::after_authentication(&meter).unwrap())
        .unwrap();
    (book, meter, state)
}

fn poll(
    state: &mut DownloadState,
    bytes: &[u8],
    target: bool,
    write: impl FnOnce(&[u8]) -> Poll<io::Result<usize>>,
) -> Poll<io::Result<usize>> {
    state.poll(
        &mut Context::from_waker(Waker::noop()),
        bytes,
        target,
        write,
    )
}

fn ready(result: Poll<io::Result<usize>>) -> io::Result<usize> {
    match result {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("expected ready"),
    }
}

#[test]
fn successful_prefix_only_pending_repoll_and_errors_never_precharge() {
    let (_book, meter, mut state) = setup();
    for _ in 0..5 {
        assert!(poll(&mut state, b"0123456789", true, |_| Poll::Pending).is_pending());
        assert_eq!(meter.snapshot().unwrap().d, 0);
    }
    assert_eq!(
        ready(poll(&mut state, b"0123456789", true, |_| Poll::Ready(Ok(
            4
        ))))
        .unwrap(),
        4
    );
    for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::Interrupted] {
        let error = ready(poll(&mut state, b"456789", true, |_| {
            Poll::Ready(Err(kind.into()))
        }))
        .unwrap_err();
        assert_eq!(error.kind(), kind);
        assert_eq!(error.to_string(), "relay_client_write_failed");
        assert_eq!(meter.snapshot().unwrap().d, 4);
    }
    assert_eq!(
        ready(poll(&mut state, b"456789", true, |_| Poll::Ready(Ok(6)))).unwrap(),
        6
    );
    assert_eq!(meter.snapshot().unwrap().d, 10);
}

#[test]
fn errors_zero_and_invalid_counts_do_not_invent_bytes_or_reopen_writer() {
    for result in [
        Ok(0),
        Ok(11),
        Err(io::Error::from(io::ErrorKind::BrokenPipe)),
    ] {
        let (_book, meter, mut state) = setup();
        let error = ready(poll(&mut state, b"0123456789", true, |_| {
            Poll::Ready(result)
        }))
        .unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::WriteZero | io::ErrorKind::InvalidData | io::ErrorKind::BrokenPipe
        ));
        assert_eq!(meter.snapshot().unwrap().d, 0);
        assert!(ready(poll(&mut state, b"late", true, |_| panic!(
            "closed writer touched socket"
        )))
        .is_err());
    }
    let (_book, meter, mut state) = setup();
    ready(poll(&mut state, b"prefix", true, |_| Poll::Ready(Ok(3)))).unwrap();
    assert!(ready(poll(&mut state, b"fix", true, |_| Poll::Ready(Err(
        io::ErrorKind::BrokenPipe.into()
    ))))
    .is_err());
    assert_eq!(meter.snapshot().unwrap().d, 3);
}

#[test]
fn target_requires_binding_controls_remain_unbilled_and_cannot_rebind() {
    let mut state = DownloadState::default();
    assert!(ready(poll(&mut state, b"target", true, |_| panic!(
        "unbound target socket"
    )))
    .is_err());
    assert_eq!(
        ready(poll(&mut state, b"hello", false, |bytes| Poll::Ready(Ok(
            bytes.len()
        ))))
        .unwrap(),
        5
    );
    let (_book, meter, _) = setup();
    let account = AuthenticatedAccount::after_authentication(&meter).unwrap();
    state.bind(&account).unwrap();
    assert!(state.bind(&account).is_err());
    ready(poll(&mut state, b"control", false, |bytes| {
        Poll::Ready(Ok(bytes.len()))
    }))
    .unwrap();
    assert_eq!(
        (meter.snapshot().unwrap().u, meter.snapshot().unwrap().d),
        (0, 0)
    );
    assert_eq!(
        ready(poll(&mut state, b"", true, |_| panic!(
            "empty target socket"
        )))
        .unwrap(),
        0
    );
}

#[test]
fn capacity_is_checked_before_io_and_only_successful_prefix_consumes_it() {
    let (_book, meter, mut state) = setup();
    meter.seed_counters(0, i64::MAX as u64 - 2);
    assert!(poll(&mut state, b"abcdef", true, |bytes| {
        assert_eq!(bytes, b"ab");
        Poll::Pending
    })
    .is_pending());
    assert_eq!(meter.snapshot().unwrap().d, i64::MAX as u64 - 2);
    assert_eq!(
        ready(poll(&mut state, b"abcdef", true, |bytes| {
            assert_eq!(bytes, b"ab");
            Poll::Ready(Ok(1))
        }))
        .unwrap(),
        1
    );
    assert_eq!(
        ready(poll(&mut state, b"bcdef", true, |bytes| {
            assert_eq!(bytes, b"b");
            Poll::Ready(Ok(1))
        }))
        .unwrap(),
        1
    );
    assert_eq!(meter.snapshot().unwrap().d, i64::MAX as u64);
    assert_eq!(
        ready(poll(&mut state, b"cdef", true, |_| panic!(
            "exhausted socket"
        )))
        .unwrap_err()
        .to_string(),
        "relay_counter_exhausted"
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
fn pending_cancellation_keeps_prefix_wakes_and_never_bills_the_new_generation() {
    let (mut book, old, mut state) = setup();
    ready(poll(&mut state, b"0123456789", true, |_| {
        Poll::Ready(Ok(4))
    }))
    .unwrap();
    let wake = Arc::new(WakeCount::default());
    let waker = Waker::from(wake.clone());
    for _ in 0..3 {
        let mut attempt = Box::pin(poll_fn(|cx| {
            state.poll(cx, b"456789", true, |_| Poll::Pending)
        }));
        assert!(attempt
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending());
        drop(attempt);
    }
    let retired = book.retire(&old).unwrap();
    assert_eq!(retired.data[0].d, 4);
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    let current = book.open_account(9001, 17).unwrap();
    assert!(current.generation() > old.generation());
    assert!(ready(poll(&mut state, b"456789", true, |_| panic!(
        "retired socket"
    )))
    .is_err());
    assert!(state
        .bind(&AuthenticatedAccount::after_authentication(&current).unwrap())
        .is_err());
    assert_eq!(old.snapshot().unwrap().d, 4);
    assert_eq!(current.snapshot().unwrap().d, 0);
}

#[test]
fn vectored_download_capacity_pending_short_write_and_controls_use_exact_prefix() {
    let (_book, meter, mut state) = setup();
    let input = [
        io::IoSlice::new(b""),
        io::IoSlice::new(b"ab"),
        io::IoSlice::new(b"cdef"),
    ];
    let mut cx = Context::from_waker(Waker::noop());
    meter.seed_counters(0, i64::MAX as u64 - 3);
    for _ in 0..3 {
        assert!(state
            .poll_vectored(&mut cx, &input, true, |offered| {
                assert_eq!(offered.len(), 2);
                assert_eq!(&*offered[0], b"ab");
                assert_eq!(&*offered[1], b"c");
                Poll::Pending
            })
            .is_pending());
    }
    assert_eq!(meter.snapshot().unwrap().d, i64::MAX as u64 - 3);
    assert_eq!(
        ready(state.poll_vectored(&mut cx, &input, true, |_| Poll::Ready(Ok(3)))).unwrap(),
        3
    );
    assert_eq!(meter.snapshot().unwrap().d, i64::MAX as u64);
    // Unbilled control bytes still use the account gate, but no traffic capacity.
    assert_eq!(
        ready(state.poll_vectored(&mut cx, &input, false, |_| Poll::Ready(Ok(6)))).unwrap(),
        6
    );
    assert_eq!(meter.snapshot().unwrap().d, i64::MAX as u64);
    assert!(
        ready(state.poll_vectored(&mut cx, &input, true, |_| panic!("exhausted socket"))).is_err()
    );
}

#[test]
fn vectored_download_pending_waker_revocation_and_old_generation_are_preserved() {
    let (mut book, meter, mut state) = setup();
    let input = [io::IoSlice::new(b"ab"), io::IoSlice::new(b"cdef")];
    let wake = Arc::new(WakeCount::default());
    let waker = Waker::from(wake.clone());
    let mut cx = Context::from_waker(&waker);
    assert_eq!(
        ready(state.poll_vectored(&mut cx, &input, true, |_| Poll::Ready(Ok(3)))).unwrap(),
        3
    );
    assert!(state
        .poll_vectored(&mut cx, &input, true, |_| Poll::Pending)
        .is_pending());
    assert_eq!(book.retire(&meter).unwrap().data[0].d, 3);
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    let current = book.open_account(9001, 17).unwrap();
    assert!(
        ready(state.poll_vectored(&mut cx, &input, true, |_| panic!("revoked socket"))).is_err()
    );
    assert_eq!(meter.snapshot().unwrap().d, 3);
    assert_eq!(current.snapshot().unwrap().d, 0);
}

#[test]
fn vectored_download_error_zero_invalid_and_unbound_never_bill() {
    let input = [io::IoSlice::new(b"ab"), io::IoSlice::new(b"cdef")];
    let mut cx = Context::from_waker(Waker::noop());
    assert!(ready(
        DownloadState::default().poll_vectored(&mut cx, &input, true, |_| panic!("unbound socket"))
    )
    .is_err());
    for result in [Ok(0), Ok(7), Err(io::ErrorKind::BrokenPipe.into())] {
        let (_book, meter, mut state) = setup();
        assert!(
            ready(state.poll_vectored(&mut cx, &input, true, |_| Poll::Ready(result))).is_err()
        );
        assert_eq!(meter.snapshot().unwrap().d, 0);
        assert!(
            ready(state.poll_vectored(&mut cx, &input, true, |_| panic!("closed socket"))).is_err()
        );
    }
}
