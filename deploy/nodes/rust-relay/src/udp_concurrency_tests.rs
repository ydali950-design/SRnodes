use super::*;
use std::collections::BTreeSet;
use std::future::poll_fn;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Wake, Waker};
use std::time::Duration;

use tokio::io::Interest;
use tokio::sync::{mpsc, Barrier};
use tokio::time::timeout;

use crate::TrafficBook;

const LIMIT: Duration = Duration::from_secs(5);

fn authenticated(meter: &AccountMeter) -> AuthenticatedAccount {
    AuthenticatedAccount::after_authentication(meter).unwrap()
}

async fn association(meter: &AccountMeter) -> (Arc<UdpUpload>, SocketAddr) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let mut upload = UdpUpload::unauthenticated(socket);
    upload.bind_authenticated(&authenticated(meter)).unwrap();
    (Arc::new(upload), address)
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

/// Test-only false WouldBlock on a real Tokio socket makes the next readiness
/// registration deterministically pending. Do not await between this helper,
/// polling the operations and retiring the account on the current-thread test
/// runtime. This verifies cancellation under injected pressure, not kernel load.
async fn clear_writable_for_cancellation_fixture(socket: &UdpSocket) {
    socket.writable().await.unwrap();
    let result: io::Result<()> = socket.try_io(Interest::WRITABLE, || {
        Err(io::Error::from(io::ErrorKind::WouldBlock))
    });
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
}

#[tokio::test]
async fn all_shared_upload_senders_wake_on_retirement_without_billing() {
    timeout(LIMIT, async {
        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let (upload, _) = association(&meter).await;
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = target.local_addr().unwrap();
        clear_writable_for_cancellation_fixture(&upload.socket).await;
        let wakes: Vec<_> = (0..8).map(|_| Arc::new(WakeCount::default())).collect();
        let mut sends: Vec<_> = (0..8)
            .map(|_| Box::pin(upload.send_to(b"payload", destination)))
            .collect();
        for (send, wake) in sends.iter_mut().zip(&wakes) {
            assert!(send
                .as_mut()
                .poll(&mut Context::from_waker(&Waker::from(wake.clone())))
                .is_pending());
        }
        assert!(book.retire(&meter).unwrap().data.is_empty());
        for wake in &wakes {
            assert!(
                wake.0.load(Ordering::SeqCst) > 0,
                "every sender must have its own cancellation waiter"
            );
        }
        for send in sends {
            assert_eq!(
                send.await.unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        assert_eq!(meter.snapshot().unwrap().u, 0);
        let mut buffer = [0; 32];
        assert!(
            timeout(Duration::from_millis(50), target.recv_from(&mut buffer))
                .await
                .is_err()
        );
    })
    .await
    .expect("bounded shared sender cancellation fixture");
}

#[tokio::test]
async fn all_listener_download_senders_wake_and_charge_encoded_packet_once() {
    timeout(LIMIT, async {
        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let session = authenticated(&meter);
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = target.local_addr().unwrap();
        clear_writable_for_cancellation_fixture(&sender).await;
        let wakes: Vec<_> = (0..8).map(|_| Arc::new(WakeCount::default())).collect();
        let mut sends: Vec<_> = (0..8)
            .map(|_| Box::pin(session.send_encoded_datagram(&sender, b"encoded", destination)))
            .collect();
        for (send, wake) in sends.iter_mut().zip(&wakes) {
            assert!(send
                .as_mut()
                .poll(&mut Context::from_waker(&Waker::from(wake.clone())))
                .is_pending());
        }
        assert_eq!(meter.snapshot().unwrap().d, 56);
        book.retire(&meter).unwrap();
        for wake in &wakes {
            assert!(wake.0.load(Ordering::SeqCst) > 0);
        }
        for send in sends {
            assert_eq!(
                send.await.unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        assert_eq!(meter.snapshot().unwrap().d, 56);
        let mut buffer = [0; 32];
        assert!(
            timeout(Duration::from_millis(50), target.recv_from(&mut buffer))
                .await
                .is_err()
        );
    })
    .await
    .expect("bounded shared download cancellation fixture");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_shared_upload_senders_deliver_every_packet_and_count_exact_bytes() {
    timeout(LIMIT, async {
        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let (upload, source) = association(&meter).await;
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = target.local_addr().unwrap();
        let barrier = Arc::new(Barrier::new(33));
        let mut senders = Vec::new();
        for id in 0..32u8 {
            let upload = upload.clone();
            let barrier = barrier.clone();
            senders.push(tokio::spawn(async move {
                barrier.wait().await;
                upload.send_to(&[id; 31], destination).await.unwrap()
            }));
        }
        barrier.wait().await;
        let mut seen = BTreeSet::new();
        for _ in 0..32 {
            let mut buffer = [0; 64];
            let (length, peer) = target.recv_from(&mut buffer).await.unwrap();
            assert_eq!(peer, source);
            assert_eq!(length, 31);
            assert!(buffer[..length].iter().all(|byte| *byte == buffer[0]));
            assert!(seen.insert(buffer[0]));
        }
        for sender in senders {
            assert_eq!(sender.await.unwrap(), 31);
        }
        assert_eq!(seen, (0..32u8).collect());
        assert_eq!(meter.snapshot().unwrap().u, 32 * 31);
        assert_eq!(meter.snapshot().unwrap().d, 0);
    })
    .await
    .expect("bounded real shared upload competition");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_shared_listener_downloads_keep_accounts_and_encoded_counts_separate() {
    timeout(LIMIT, async {
        let mut book = TrafficBook::new(2).unwrap();
        let first = book.open_account(9001, 17).unwrap();
        let second = book.open_account(9002, 18).unwrap();
        let listener = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let source = listener.local_addr().unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = target.local_addr().unwrap();
        let barrier = Arc::new(Barrier::new(33));
        let mut senders = Vec::new();
        for id in 0..32u8 {
            let session = authenticated(if id % 2 == 0 { &first } else { &second });
            let listener = listener.clone();
            let barrier = barrier.clone();
            senders.push(tokio::spawn(async move {
                barrier.wait().await;
                session
                    .send_encoded_datagram(&listener, &[id; 8], destination)
                    .await
                    .unwrap()
            }));
        }
        barrier.wait().await;
        let mut seen = BTreeSet::new();
        for _ in 0..32 {
            let mut buffer = [0; 32];
            let (length, peer) = target.recv_from(&mut buffer).await.unwrap();
            assert_eq!((length, peer), (8, source));
            assert!(buffer[..length].iter().all(|byte| *byte == buffer[0]));
            assert!(seen.insert(buffer[0]));
        }
        for sender in senders {
            assert_eq!(sender.await.unwrap(), 8);
        }
        assert_eq!(seen, (0..32u8).collect());
        assert_eq!(first.snapshot().unwrap().d, 128);
        assert_eq!(second.snapshot().unwrap().d, 128);
    })
    .await
    .expect("bounded real shared download competition");
}

type ReceivedPacket = (io::Result<(usize, SocketAddr)>, [u8; 32]);

fn spawn_receiver(
    upload: Arc<UdpUpload>,
    entered: mpsc::UnboundedSender<()>,
) -> tokio::task::JoinHandle<ReceivedPacket> {
    tokio::spawn(async move {
        let mut buffer = [0; 32];
        let result = {
            let mut receiving = Box::pin(upload.recv_from(&mut buffer));
            let mut entered = Some(entered);
            poll_fn(|cx| {
                let result = receiving.as_mut().poll(cx);
                if result.is_pending() {
                    if let Some(entered) = entered.take() {
                        entered.send(()).unwrap();
                    }
                }
                result
            })
            .await
        };
        (result, buffer)
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_pending_receiver_wakes_while_same_association_sends() {
    timeout(LIMIT, async {
        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let (upload, source) = association(&meter).await;
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = target.local_addr().unwrap();
        let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
        let mut receivers = Vec::new();
        for _ in 0..8 {
            receivers.push(spawn_receiver(upload.clone(), entered_tx.clone()));
        }
        for _ in 0..8 {
            entered_rx.recv().await.unwrap();
        }
        let mut senders = Vec::new();
        for id in 0..8u8 {
            let upload = upload.clone();
            senders.push(tokio::spawn(async move {
                upload.send_to(&[id; 8], destination).await.unwrap()
            }));
        }
        for _ in 0..8 {
            let mut buffer = [0; 32];
            let (length, peer) = target.recv_from(&mut buffer).await.unwrap();
            assert_eq!((length, peer), (8, source));
            target.send_to(&buffer[..length], source).await.unwrap();
        }
        let mut seen = BTreeSet::new();
        for receiver in receivers {
            let (result, buffer) = receiver.await.unwrap();
            assert_eq!(result.unwrap(), (8, destination));
            assert!(seen.insert(buffer[0]));
        }
        for sender in senders {
            assert_eq!(sender.await.unwrap(), 8);
        }
        assert_eq!(seen, (0..8u8).collect());
        assert_eq!(meter.snapshot().unwrap().u, 64);
    })
    .await
    .expect("bounded multiple receiver full duplex fixture");
}

#[tokio::test]
async fn retirement_wakes_all_receivers_and_rejects_late_packets() {
    timeout(LIMIT, async {
        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let (upload, source) = association(&meter).await;
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
        let mut receivers = Vec::new();
        for _ in 0..8 {
            receivers.push(spawn_receiver(upload.clone(), entered_tx.clone()));
        }
        for _ in 0..8 {
            entered_rx.recv().await.unwrap();
        }
        book.retire(&meter).unwrap();
        target.send_to(b"late", source).await.unwrap();
        for receiver in receivers {
            let (result, buffer) = receiver.await.unwrap();
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(buffer, [0; 32]);
        }
        assert_eq!(meter.snapshot().unwrap().u, 0);
        assert_eq!(meter.snapshot().unwrap().d, 0);
    })
    .await
    .expect("bounded multiple receive cancellation fixture");
}

#[tokio::test]
async fn cancelling_latest_receiver_preserves_earlier_readiness_waiter() {
    timeout(LIMIT, async {
        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let (upload, source) = association(&meter).await;
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
        let survivor = spawn_receiver(upload.clone(), entered_tx.clone());
        entered_rx.recv().await.unwrap();
        let cancelled = spawn_receiver(upload, entered_tx);
        entered_rx.recv().await.unwrap();
        cancelled.abort();
        assert!(cancelled.await.unwrap_err().is_cancelled());
        target.send_to(b"survivor", source).await.unwrap();
        let (result, buffer) = survivor.await.unwrap();
        assert_eq!(result.unwrap().0, 8);
        assert_eq!(&buffer[..8], b"survivor");
    })
    .await
    .expect("bounded dropped receiver registration fixture");
}
