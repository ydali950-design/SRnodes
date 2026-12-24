//! Bounded authenticated UDP runtime. No private value implements Debug.
mod factory;
mod native;

pub use factory::UdpFactory;
pub use native::run_listener;

use std::future::Future;

use jz_runtime_transport::{SessionContext, TransportError};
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

#[cfg(test)]
mod tests;
