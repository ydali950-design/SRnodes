use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Deserializer, Serialize};
use tokio_util::sync::CancellationToken;

use crate::HostError;

pub const MAX_HEALTH_BYTES: usize = 4096;

/// Only aggregate operational state is exposed. No identity, path or configuration.
#[derive(Clone, Copy, Default, Debug, Eq, PartialEq, Serialize)]
pub struct HealthSnapshot {
    pub ready: bool,
    pub listeners: usize,
    pub users: usize,
    pub config_revision: u64,
    pub last_sync_age_seconds: u64,
    pub active_connections: usize,
    pub shutting_down: bool,
}

impl<'de> Deserialize<'de> for HealthSnapshot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            ready: bool,
            listeners: usize,
            users: usize,
            config_revision: u64,
            last_sync_age_seconds: u64,
            active_connections: usize,
            shutting_down: bool,
        }
        let fields: Fields = crate::object::object_only(deserializer)?;
        Ok(Self {
            ready: fields.ready,
            listeners: fields.listeners,
            users: fields.users,
            config_revision: fields.config_revision,
            last_sync_age_seconds: fields.last_sync_age_seconds,
            active_connections: fields.active_connections,
            shutting_down: fields.shutting_down,
        })
    }
}

#[derive(Clone, Default)]
pub struct HealthState(Arc<Mutex<HealthSnapshot>>);

impl HealthState {
    pub fn new(snapshot: HealthSnapshot) -> Self {
        Self(Arc::new(Mutex::new(snapshot)))
    }
    pub fn update(&self, snapshot: HealthSnapshot) -> Result<(), HostError> {
        *self.0.lock().map_err(|_| HostError::StateUnavailable)? = snapshot;
        Ok(())
    }
    pub fn snapshot(&self) -> Result<HealthSnapshot, HostError> {
        Ok(*self.0.lock().map_err(|_| HostError::StateUnavailable)?)
    }
}

/// Sends a bounded snapshot and closes. No command parser or TCP control port.
pub async fn serve_health(
    path: impl AsRef<Path>,
    state: HealthState,
    cancel: CancellationToken,
) -> Result<(), HostError> {
    #[cfg(unix)]
    {
        crate::unix::serve(path.as_ref(), state, cancel).await
    }
    #[cfg(not(unix))]
    {
        let _ = (path, state, cancel);
        Err(HostError::Unsupported)
    }
}

/// The caller evaluates ready && !shutting_down; connecting alone is not health.
pub async fn health_check(path: impl AsRef<Path>) -> Result<HealthSnapshot, HostError> {
    #[cfg(unix)]
    {
        crate::unix::check(path.as_ref()).await
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(HostError::Unsupported)
    }
}

#[cfg(test)]
mod tests;
