//! Poll a persistent, inline throttle without owning or copying its read block.
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::task::Poll;

use jz_runtime_transport::TcpProbe;

pub(crate) async fn wait<F: Future>(
    mut future: Pin<&mut Option<F>>,
    probe: &TcpProbe,
    upload: bool,
) -> F::Output {
    poll_fn(|cx| {
        let Some(future) = future.as_mut().as_pin_mut() else {
            return Poll::Pending;
        };
        // A losing select branch drops only this wrapper. The original future
        // stays pinned with its listener/user reservation progress intact.
        let result = future.poll(cx);
        probe.rate_pending(upload, result.is_pending());
        result
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use jz_runtime_transport::TcpDiagnostics;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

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

    async fn pending_once(future: impl Future) {
        tokio::pin!(future);
        poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn inline_future_survives_cancelled_waits_and_records_only_actual_pending() {
        let diagnostics = TcpDiagnostics::default();
        diagnostics.start();
        let trace = diagnostics.begin();
        let probe = trace.probe();
        let immediate = Some(std::future::ready(7));
        tokio::pin!(immediate);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(wait(immediate.as_mut(), &probe, true).await, 7);
        immediate.set(None);
        assert_eq!(value(&diagnostics.take(), "upload_rate_pending_ms"), 0);

        let entered = AtomicUsize::new(0);
        let ready = AtomicBool::new(false);
        let operation = Some(async {
            entered.fetch_add(1, Ordering::SeqCst);
            poll_fn(|_| {
                if ready.load(Ordering::SeqCst) {
                    Poll::Ready(11)
                } else {
                    Poll::Pending
                }
            })
            .await
        });
        tokio::pin!(operation);
        for _ in 0..20 {
            pending_once(wait(operation.as_mut(), &probe, false)).await;
        }
        assert_eq!(entered.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_millis(125)).await;
        pending_once(wait(operation.as_mut(), &probe, false)).await;
        // A queue gate may suspend polling, but cannot discard this operation.
        probe.flow(0, 10, false, true);
        tokio::time::advance(Duration::from_millis(200)).await;
        ready.store(true, Ordering::SeqCst);
        assert_eq!(wait(operation.as_mut(), &probe, false).await, 11);
        operation.set(None);
        probe.flow(0, 0, false, false);
        tokio::time::advance(Duration::from_secs(1)).await;
        trace.finish(&Ok(()));
        let lines = diagnostics.take();
        assert_eq!(value(&lines, "download_rate_pending_ms"), 325);
        assert_eq!(value(&lines, "download_gate_ms"), 200);
        assert_eq!(entered.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn empty_slot_does_not_poll_or_start_a_wait_span() {
        let diagnostics = TcpDiagnostics::default();
        diagnostics.start();
        let trace = diagnostics.begin();
        let empty: Option<std::future::Ready<()>> = None;
        tokio::pin!(empty);
        pending_once(wait(empty.as_mut(), &trace.probe(), true)).await;
        tokio::time::advance(Duration::from_secs(1)).await;
        trace.finish(&Ok(()));
        assert_eq!(value(&diagnostics.take(), "upload_rate_pending_ms"), 0);
    }
}
