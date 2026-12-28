use super::*;
use std::sync::{mpsc, TryLockError};
use std::thread;
use std::time::Duration;

#[test]
fn successful_download_and_retirement_share_one_atomic_capture_boundary() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    let writer_meter = meter.clone();
    let retire_meter = meter.clone();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (started_tx, started_rx) = mpsc::channel();
    let limit = Duration::from_secs(5);
    let writer = thread::spawn(move || {
        writer_meter.poll_download(b"response", |_| {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(limit).unwrap();
            Poll::Ready(Ok(4))
        })
    });
    entered_rx.recv_timeout(limit).unwrap();
    let retire = thread::spawn(move || {
        assert!(matches!(
            retire_meter.inner.counters.try_lock(),
            Err(TryLockError::WouldBlock)
        ));
        started_tx.send(()).unwrap();
        let tail = book.retire(&retire_meter).unwrap();
        assert!(book.capture().unwrap().data.is_empty());
        tail
    });
    started_rx.recv_timeout(limit).unwrap();
    release_tx.send(()).unwrap();
    assert!(matches!(writer.join().unwrap(), Poll::Ready(Ok(4))));
    let tail = retire.join().unwrap();
    assert_eq!(tail.data.len(), 1);
    assert_eq!((tail.data[0].u, tail.data[0].d), (0, 4));
    assert!(matches!(
        meter.poll_download(b"late", |_| panic!("retired socket")),
        Poll::Ready(Err(_))
    ));
}

#[test]
fn concurrent_downloads_share_capacity_without_post_write_overflow() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    meter.seed_counters(0, MAX_COUNTER - 5);
    let barrier = Arc::new(std::sync::Barrier::new(3));
    let workers: Vec<_> = (0..2)
        .map(|_| {
            let meter = meter.clone();
            let barrier = barrier.clone();
            thread::spawn(move || {
                barrier.wait();
                meter.poll_download(b"abcd", |bytes| Poll::Ready(Ok(bytes.len())))
            })
        })
        .collect();
    barrier.wait();
    let mut counts: Vec<_> = workers
        .into_iter()
        .map(|worker| match worker.join().unwrap() {
            Poll::Ready(Ok(n)) => n,
            _ => panic!("both nonempty prefixes should fit"),
        })
        .collect();
    counts.sort_unstable();
    assert_eq!(counts, [1, 4]);
    assert_eq!(meter.snapshot().unwrap().d, MAX_COUNTER);
}

#[test]
fn vectored_short_write_or_pending_and_retirement_share_one_capture_in_both_directions() {
    for download in [false, true] {
        for pending in [false, true] {
            let mut book = TrafficBook::new(1).unwrap();
            let meter = book.open_account(9001, 17).unwrap();
            meter.seed_counters(7, 11);
            let baseline = book.capture().unwrap();
            assert_eq!((baseline.data[0].u, baseline.data[0].d), (7, 11));
            let writer_meter = meter.clone();
            let retire_meter = meter.clone();
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let (started_tx, started_rx) = mpsc::channel();
            let limit = Duration::from_secs(5);
            let writer = thread::spawn(move || {
                let slices = [io::IoSlice::new(b"ab"), io::IoSlice::new(b"cdef")];
                writer_meter.poll_tcp_vectored(&slices, download, |offered| {
                    assert_eq!(offered.len(), 2);
                    assert_eq!(&*offered[0], b"ab");
                    assert_eq!(&*offered[1], b"cdef");
                    entered_tx.send(()).unwrap();
                    // Hold exactly the production vectored accounting lock
                    // until the retire thread proves it observed that lock.
                    release_rx.recv_timeout(limit).unwrap();
                    if pending {
                        Poll::Pending
                    } else {
                        Poll::Ready(Ok(3))
                    }
                })
            });
            entered_rx.recv_timeout(limit).unwrap();
            let retire = thread::spawn(move || {
                assert!(matches!(
                    retire_meter.inner.counters.try_lock(),
                    Err(TryLockError::WouldBlock)
                ));
                started_tx.send(()).unwrap();
                let tail = book.retire(&retire_meter).unwrap();
                assert!(book.capture().unwrap().data.is_empty());
                assert_eq!(book.retire(&retire_meter), Err(BookError::NotCurrent));
                assert!(book.capture().unwrap().data.is_empty());
                tail
            });
            started_rx.recv_timeout(limit).unwrap();
            release_tx.send(()).unwrap();
            let result = writer.join().unwrap();
            if pending {
                assert!(result.is_pending());
            } else {
                assert!(matches!(result, Poll::Ready(Ok(3))));
            }
            let tail = retire.join().unwrap();
            let increment = if pending {
                (0, 0)
            } else if download {
                (0, 3)
            } else {
                (3, 0)
            };
            if pending {
                assert!(tail.data.is_empty());
            } else {
                assert_eq!(tail.data.len(), 1);
                assert_eq!((tail.data[0].u, tail.data[0].d), increment);
            }
            let snapshot = meter.snapshot().unwrap();
            assert_eq!(
                (snapshot.u, snapshot.d),
                (7 + increment.0, 11 + increment.1)
            );
            let suffix = [io::IoSlice::new(b"d"), io::IoSlice::new(b"ef")];
            assert!(matches!(
                meter.poll_tcp_vectored(&suffix, download, |_| panic!(
                    "retired vectored socket poll"
                )),
                Poll::Ready(Err(UploadFailure::Revoked))
            ));
            let after = meter.snapshot().unwrap();
            assert_eq!((after.u, after.d), (snapshot.u, snapshot.d));
        }
    }
}
