use std::sync::{Arc, Mutex};
use std::time::Duration;

use jz_node_config::header::MAX_DECODE_BUFFER;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::RuntimeNetError;

/// One direction's legacy read-byte throttle. Never use its debt for billing.
/// Clones share debt; upload and download require separate instances.
#[derive(Clone)]
pub struct TcpRateLimiter {
    rate: f64,
    state: Arc<Mutex<State>>,
}

struct State {
    debt: f64,
    last: Instant,
}

impl TcpRateLimiter {
    pub fn new(bytes_per_second: f64) -> Result<Self, RuntimeNetError> {
        if !bytes_per_second.is_finite() || bytes_per_second < 0.0 {
            return Err(RuntimeNetError::RateInvalid);
        }
        Ok(Self {
            rate: bytes_per_second,
            state: Arc::new(Mutex::new(State {
                debt: 0.0,
                last: Instant::now(),
            })),
        })
    }

    /// Immutable configuration only; this does not authorize any I/O or bypass
    /// the caller's cancellation and input-size checks.
    pub fn is_unlimited(&self) -> bool {
        self.rate == 0.0
    }

    /// Call once for each already-read block before forwarding it. As in the
    /// old isExceed()+add(), the prior debt gates admission, then this block is
    /// added. The first block can burst beyond the one-second threshold.
    pub async fn wait_for(
        &self,
        bytes: usize,
        cancel: &CancellationToken,
    ) -> Result<(), RuntimeNetError> {
        if bytes > MAX_DECODE_BUFFER {
            return Err(RuntimeNetError::Limit);
        }
        loop {
            if cancel.is_cancelled() {
                return Err(RuntimeNetError::Cancelled);
            }
            if self.rate == 0.0 || bytes == 0 {
                return Ok(());
            }
            let delay = {
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| RuntimeNetError::RateInvalid)?;
                let now = Instant::now();
                let elapsed = now.duration_since(state.last).as_secs_f64();
                state.debt = (state.debt - elapsed * self.rate).max(0.0);
                state.last = now;
                if state.debt < self.rate {
                    if cancel.is_cancelled() {
                        return Err(RuntimeNetError::Cancelled);
                    }
                    state.debt += bytes as f64;
                    return Ok(());
                }
                // Extreme low rates may produce infinity here. Clamp BEFORE
                // Duration conversion; never hold the mutex across a wait.
                let seconds = ((state.debt - self.rate) / self.rate).clamp(0.001, 1.0);
                Duration::from_secs_f64(seconds)
            };
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(RuntimeNetError::Cancelled),
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }
}

#[cfg(test)]
#[path = "rate_tests.rs"]
mod tests;
