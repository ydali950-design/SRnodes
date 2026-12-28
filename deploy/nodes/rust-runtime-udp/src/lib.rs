//! Bounded authenticated UDP runtime. No private value implements Debug.
mod factory;
mod native;

pub use factory::UdpFactory;
pub use native::run_listener;

use std::future::Future;

use jz_runtime_transport::{SessionContext, TransportError, UdpOutcome, UdpReason, UdpStage};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

async fn guarded<T>(
    session: &SessionContext,
    cancel: &CancellationToken,
    operation: impl Future<Output = Result<T, TransportError>>,
) -> Result<T, TransportError> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(TransportError::Cancelled),
        result = session.guard(operation) => result,
    }
}

fn record(
    session: &SessionContext,
    stage: UdpStage,
    outcome: UdpOutcome,
    reason: UdpReason,
    packets: u64,
    bytes: usize,
) {
    session
        .services
        .udp_diagnostics
        .record(stage, outcome, reason, packets, bytes as u64);
}

// Close rejects new reservations, but a previously acquired Permit can still
// send after close. Count only datagrams observed by this immediate try_recv
// drain; do not wait for outstanding permits or replay late arrivals. This is
// not a complete count of all datagrams discarded during cancellation. It also
// excludes a failed packet already removed, or one sent before cancellation.
fn discard_queue<T>(
    session: &SessionContext,
    queue: &mut mpsc::Receiver<T>,
    stage: UdpStage,
    reason: UdpReason,
    size: impl Fn(&T) -> usize,
) {
    queue.close();
    let (mut packets, mut bytes) = (0, 0);
    while let Ok(packet) = queue.try_recv() {
        packets += 1;
        bytes += size(&packet);
    }
    if packets > 0 {
        record(session, stage, reason.discarded(), reason, packets, bytes);
    }
}

#[cfg(test)]
mod tests;
