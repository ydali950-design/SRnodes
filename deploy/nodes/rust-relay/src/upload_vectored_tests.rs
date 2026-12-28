use super::*;
use crate::{TcpDownload, TrafficBook};
use std::task::Waker;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Duration};

fn ready(result: Poll<io::Result<usize>>) -> io::Result<usize> {
    match result {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("expected ready"),
    }
}

#[test]
fn vectored_upload_clips_capacity_and_counts_only_successful_prefix() {
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    let mut state = UploadState::default();
    let input = [io::IoSlice::new(b"ab"), io::IoSlice::new(b"cdef")];
    let mut cx = Context::from_waker(Waker::noop());
    assert!(ready(state.poll_vectored(&mut cx, &input, |_| panic!("unbound socket"))).is_err());
    state
        .bind(&AuthenticatedAccount::after_authentication(&meter).unwrap())
        .unwrap();
    meter.seed_counters(i64::MAX as u64 - 3, 0);
    for _ in 0..3 {
        assert!(state
            .poll_vectored(&mut cx, &input, |offered| {
                assert_eq!(offered.len(), 2);
                assert_eq!(&*offered[0], b"ab");
                assert_eq!(&*offered[1], b"c");
                Poll::Pending
            })
            .is_pending());
    }
    assert_eq!(meter.snapshot().unwrap().u, i64::MAX as u64 - 3);
    assert_eq!(
        ready(state.poll_vectored(&mut cx, &input, |_| Poll::Ready(Ok(3)))).unwrap(),
        3
    );
    assert_eq!(meter.snapshot().unwrap().u, i64::MAX as u64);
    assert!(ready(state.poll_vectored(&mut cx, &input, |_| panic!("exhausted socket"))).is_err());
}

#[test]
fn vectored_upload_failure_invalid_count_and_retirement_never_add_unsent_bytes() {
    for result in [Ok(0), Ok(7), Err(io::ErrorKind::BrokenPipe.into())] {
        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let mut state = UploadState::default();
        state
            .bind(&AuthenticatedAccount::after_authentication(&meter).unwrap())
            .unwrap();
        let input = [io::IoSlice::new(b"ab"), io::IoSlice::new(b"cdef")];
        let mut cx = Context::from_waker(Waker::noop());
        assert!(ready(state.poll_vectored(&mut cx, &input, |_| Poll::Ready(result))).is_err());
        assert_eq!(meter.snapshot().unwrap().u, 0);
        assert!(ready(state.poll_vectored(&mut cx, &input, |_| panic!("closed socket"))).is_err());
    }
    let mut book = TrafficBook::new(1).unwrap();
    let meter = book.open_account(9001, 17).unwrap();
    let mut state = UploadState::default();
    state
        .bind(&AuthenticatedAccount::after_authentication(&meter).unwrap())
        .unwrap();
    let input = [io::IoSlice::new(b"ab"), io::IoSlice::new(b"cdef")];
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(
        ready(state.poll_vectored(&mut cx, &input, |_| Poll::Ready(Ok(3)))).unwrap(),
        3
    );
    book.retire(&meter).unwrap();
    assert!(ready(state.poll_vectored(&mut cx, &input, |_| panic!("retired socket"))).is_err());
    assert_eq!(meter.snapshot().unwrap().u, 3);
}

#[tokio::test]
async fn real_socket_wrappers_preserve_vectored_capability_and_successful_counts() {
    timeout(Duration::from_secs(5), async {
        for ipv6 in [false, true] {
            let listener = TcpListener::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" })
                .await
                .unwrap();
            let connected = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let (_, half) = connected.into_split();
            let mut upload = TcpUpload::unauthenticated(half);
            assert!(upload.is_write_vectored());
            let mut book = TrafficBook::new(1).unwrap();
            let meter = book.open_account(9001, 17).unwrap();
            let account = AuthenticatedAccount::after_authentication(&meter).unwrap();
            upload.bind_authenticated(&account).unwrap();
            let slices = [io::IoSlice::new(b"ab"), io::IoSlice::new(b"cdef")];
            let size = upload.write_vectored(&slices).await.unwrap();
            assert!((1..=6).contains(&size));
            let mut received = vec![0; size];
            peer.read_exact(&mut received).await.unwrap();
            assert_eq!(received, b"abcdef"[..size]);
            assert_eq!(meter.snapshot().unwrap().u, size as u64);
            upload.shutdown().await.unwrap();
            let (mut peer_read, peer_write) = peer.into_split();
            assert_eq!(peer_read.read(&mut [0; 1]).await.unwrap(), 0);
            let mut download = TcpDownload::handshake(peer_write);
            download.bind_authenticated(&account).unwrap();
            assert!(download.is_write_vectored());
            // The actual metered target vectored call is also exercised by the
            // runtime FIFO integration test; retirement must block this socket.
            book.retire(&meter).unwrap();
            assert!(std::future::poll_fn(
                |cx| Pin::new(&mut download).poll_write_target_vectored(cx, &slices)
            )
            .await
            .is_err());
            assert_eq!(meter.snapshot().unwrap().d, 0);
        }
    })
    .await
    .expect("bounded vectored socket fixture");
}
