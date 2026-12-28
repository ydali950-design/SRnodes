use super::*;
use crate::queue::{self, Queue};
use std::future::{poll_fn, Future};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jz_runtime_transport::TcpDiagnostics;

#[derive(Default)]
struct Gate {
    ready: bool,
    fail: bool,
    calls: usize,
    vectored_calls: usize,
}

struct PartialWriter(Arc<Mutex<Gate>>);

impl AsyncWrite for PartialWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut gate = self.0.lock().unwrap();
        gate.calls += 1;
        if !gate.ready {
            Poll::Pending
        } else if gate.fail {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        } else {
            Poll::Ready(Ok(bytes.len().min(3)))
        }
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut gate = self.0.lock().unwrap();
        gate.calls += 1;
        gate.vectored_calls += 1;
        if !gate.ready {
            Poll::Pending
        } else if gate.fail {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        } else {
            Poll::Ready(Ok(bytes
                .iter()
                .map(|bytes| bytes.len())
                .sum::<usize>()
                .min(3)))
        }
    }
    fn is_write_vectored(&self) -> bool {
        true
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn value(lines: &[String], key: &str) -> u64 {
    lines
        .iter()
        .find(|line| line.starts_with("event=tcp_session "))
        .unwrap()
        .split_ascii_whitespace()
        .find_map(|part| {
            let (name, value) = part.split_once('=')?;
            (name == key).then(|| value.parse().unwrap())
        })
        .unwrap()
}

async fn poll_pending_then_cancel(future: impl Future) {
    let mut future = Box::pin(future);
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    // A select losing branch is dropped at exactly this boundary.
}

#[tokio::test(start_paused = true)]
async fn pending_time_survives_cancelled_advance_and_partial_write_preserves_remaining_bytes() {
    let diagnostics = TcpDiagnostics::default();
    diagnostics.start();
    let trace = diagnostics.begin();
    let probe = trace.probe();
    let gate = Arc::new(Mutex::new(Gate::default()));
    let mut writer = Writer::new(
        PartialWriter(gate.clone()),
        probe.clone(),
        TcpWriteSide::Target,
    );
    let mut queue = Queue::default();
    queue.push(vec![7; 10], false).unwrap();
    probe.flow(queue.remaining(), 0, false, false);
    poll_pending_then_cancel(queue::advance(&mut queue, &mut writer, None, false)).await;
    tokio::time::advance(Duration::from_millis(250)).await;
    assert_eq!(value(&diagnostics.take(), "target_write_pending_ms"), 250);
    poll_pending_then_cancel(queue::advance(&mut queue, &mut writer, None, false)).await;
    tokio::time::advance(Duration::from_millis(150)).await;
    gate.lock().unwrap().ready = true;
    assert_eq!(
        queue::advance(&mut queue, &mut writer, None, false)
            .await
            .unwrap(),
        Some(3)
    );
    assert_eq!(queue.remaining(), 7);
    probe.flow(queue.remaining(), 0, false, false);
    let lines = diagnostics.take();
    assert_eq!(value(&lines, "target_write_pending_ms"), 400);
    assert_eq!(value(&lines, "target_write_bytes"), 3);
    assert_eq!(value(&lines, "upload_queue_peak_bytes"), 10);
    for remaining in [4, 1, 0] {
        queue::advance(&mut queue, &mut writer, None, false)
            .await
            .unwrap();
        assert_eq!(queue.remaining(), remaining);
    }
    let calls = gate.lock().unwrap().calls;
    poll_pending_then_cancel(queue::advance(&mut queue, &mut writer, None, false)).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(gate.lock().unwrap().calls, calls); // Empty queue never polled the writer.
    trace.finish(&Ok(()));
    let lines = diagnostics.take();
    assert_eq!(value(&lines, "target_write_pending_ms"), 400);
    assert_eq!(value(&lines, "target_write_bytes"), 10);
}

#[tokio::test(start_paused = true)]
async fn failed_write_closes_pending_span_without_counting_bytes_or_moving_queue() {
    let diagnostics = TcpDiagnostics::default();
    diagnostics.start();
    let trace = diagnostics.begin();
    let gate = Arc::new(Mutex::new(Gate::default()));
    let mut writer = Writer::new(
        PartialWriter(gate.clone()),
        trace.probe(),
        TcpWriteSide::Client,
    );
    let mut queue = Queue::default();
    queue.push(vec![1; 9], false).unwrap();
    poll_pending_then_cancel(queue::advance(&mut queue, &mut writer, None, false)).await;
    tokio::time::advance(Duration::from_millis(125)).await;
    {
        let mut gate = gate.lock().unwrap();
        gate.ready = true;
        gate.fail = true;
    }
    assert!(queue::advance(&mut queue, &mut writer, None, false)
        .await
        .is_err());
    assert_eq!(queue.remaining(), 9);
    tokio::time::advance(Duration::from_secs(1)).await;
    trace.finish(&Err(jz_runtime_transport::TransportError::Io(
        io::ErrorKind::BrokenPipe,
    )));
    let lines = diagnostics.take();
    assert_eq!(value(&lines, "client_write_pending_ms"), 125);
    assert_eq!(value(&lines, "client_write_bytes"), 0);
}

#[tokio::test(start_paused = true)]
async fn rate_future_first_ready_has_no_pending_time_and_cancel_does_not_recreate_future() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let diagnostics = TcpDiagnostics::default();
    diagnostics.start();
    let trace = diagnostics.begin();
    let probe = trace.probe();
    let mut immediate: Option<BlockFuture> = Some(Box::pin(async { Ok(vec![1]) }));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(rate(&mut immediate, &probe, true).await.unwrap(), vec![1]);
    assert_eq!(value(&diagnostics.take(), "upload_rate_pending_ms"), 0);

    let ready = Arc::new(AtomicBool::new(false));
    let polled = Arc::new(AtomicUsize::new(0));
    let (future_ready, future_polled) = (ready.clone(), polled.clone());
    let mut pending: Option<BlockFuture> = Some(Box::pin(poll_fn(move |_| {
        future_polled.fetch_add(1, Ordering::SeqCst);
        if future_ready.load(Ordering::SeqCst) {
            Poll::Ready(Ok(vec![2]))
        } else {
            Poll::Pending
        }
    })));
    poll_pending_then_cancel(rate(&mut pending, &probe, false)).await;
    tokio::time::advance(Duration::from_millis(125)).await;
    poll_pending_then_cancel(rate(&mut pending, &probe, false)).await;
    // This interval also represents a queue gate suspending the rate branch.
    probe.flow(0, 10, false, true);
    tokio::time::advance(Duration::from_millis(200)).await;
    ready.store(true, Ordering::SeqCst);
    assert_eq!(rate(&mut pending, &probe, false).await.unwrap(), vec![2]);
    probe.flow(0, 0, false, false);
    assert_eq!(polled.load(Ordering::SeqCst), 3);
    trace.finish(&Ok(()));
    let lines = diagnostics.take();
    assert_eq!(value(&lines, "download_rate_pending_ms"), 325);
    assert_eq!(value(&lines, "download_gate_ms"), 200);
}

impl crate::queue::TargetWrite for PartialWriter {
    fn poll_write_target(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write(cx, bytes)
    }
    fn poll_write_target_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, bytes)
    }
    fn is_target_write_vectored(&self) -> bool {
        true
    }
}

#[tokio::test(start_paused = true)]
async fn target_download_diagnostics_survive_cancel_and_record_only_success() {
    let diagnostics = TcpDiagnostics::default();
    diagnostics.start();
    let trace = diagnostics.begin();
    let gate = Arc::new(Mutex::new(Gate::default()));
    let mut writer = Writer::new(
        PartialWriter(gate.clone()),
        trace.probe(),
        TcpWriteSide::Client,
    );
    let mut queue = Queue::default();
    queue.push(vec![1; 9], true).unwrap();
    poll_pending_then_cancel(queue::advance_download(&mut queue, &mut writer, false)).await;
    tokio::time::advance(Duration::from_millis(125)).await;
    poll_pending_then_cancel(queue::advance_download(&mut queue, &mut writer, false)).await;
    gate.lock().unwrap().ready = true;
    assert_eq!(queue.write_download(&mut writer).await.unwrap(), 3);
    gate.lock().unwrap().fail = true;
    assert!(queue.write_download(&mut writer).await.is_err());
    assert_eq!(queue.remaining(), 6);
    trace.finish(&Ok(()));
    let lines = diagnostics.take();
    assert_eq!(value(&lines, "client_write_pending_ms"), 125);
    assert_eq!(value(&lines, "client_write_bytes"), 3);
}

#[tokio::test(start_paused = true)]
async fn vectored_diagnostics_preserve_pending_across_cancellation_and_cross_block_short_writes() {
    for target in [false, true] {
        let diagnostics = TcpDiagnostics::default();
        diagnostics.start();
        let trace = diagnostics.begin();
        let gate = Arc::new(Mutex::new(Gate::default()));
        let side = if target {
            TcpWriteSide::Client
        } else {
            TcpWriteSide::Target
        };
        let mut writer = Writer::new(PartialWriter(gate.clone()), trace.probe(), side);
        assert!(writer.is_write_vectored());
        let mut queue = Queue::default();
        for bytes in [b"ab".as_slice(), b"cde", b"f"] {
            queue.push(bytes.to_vec(), target).unwrap();
        }
        if target {
            poll_pending_then_cancel(queue::advance_download(&mut queue, &mut writer, false)).await;
        } else {
            poll_pending_then_cancel(queue::advance(&mut queue, &mut writer, None, false)).await;
        }
        tokio::time::advance(Duration::from_millis(125)).await;
        if target {
            poll_pending_then_cancel(queue::advance_download(&mut queue, &mut writer, false)).await;
        } else {
            poll_pending_then_cancel(queue::advance(&mut queue, &mut writer, None, false)).await;
        }
        gate.lock().unwrap().ready = true;
        for remaining in [3, 0] {
            if target {
                assert_eq!(
                    queue::advance_download(&mut queue, &mut writer, false)
                        .await
                        .unwrap(),
                    Some(3)
                );
            } else {
                assert_eq!(
                    queue::advance(&mut queue, &mut writer, None, false)
                        .await
                        .unwrap(),
                    Some(3)
                );
            }
            assert_eq!(queue.remaining(), remaining);
        }
        assert_eq!(gate.lock().unwrap().vectored_calls, 4);
        trace.finish(&Ok(()));
        let lines = diagnostics.take();
        assert_eq!(
            value(
                &lines,
                if target {
                    "client_write_pending_ms"
                } else {
                    "target_write_pending_ms"
                }
            ),
            125
        );
        assert_eq!(
            value(
                &lines,
                if target {
                    "client_write_bytes"
                } else {
                    "target_write_bytes"
                }
            ),
            6
        );
    }
}
