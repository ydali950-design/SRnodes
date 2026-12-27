//! Bounded local runtime configuration and a read-only Unix health endpoint.
//! This crate does not parse command-line secrets, bind proxy listeners, or log.

mod config;
mod dns;
mod health;
mod object;
#[cfg(unix)]
mod unix;

pub use config::{OutboundPreference, ProxyProtocolMode, RuntimeConfig, MAX_CONFIG_BYTES};
pub use dns::{DnsConfig, DNS_FILE_NAME, MAX_DNS_CONFIG_BYTES};
pub use health::{health_check, serve_health, HealthSnapshot, HealthState, MAX_HEALTH_BYTES};

use jz_node_control::ConfigError;
use thiserror::Error;

/// Fixed categories only; never carries paths, JSON text, IO errors or secrets.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum HostError {
    #[error("runtime_host_unsupported")]
    Unsupported,
    #[error("runtime_config_io_failed")]
    ConfigIo,
    #[error("runtime_config_too_large")]
    ConfigTooLarge,
    #[error("runtime_config_json_invalid")]
    ConfigJson,
    #[error("runtime_config_limits_invalid")]
    ConfigLimits,
    #[error("runtime_dns_config_io_failed")]
    DnsConfigIo,
    #[error("runtime_dns_config_too_large")]
    DnsConfigTooLarge,
    #[error("runtime_dns_config_invalid")]
    DnsConfigInvalid,
    #[error(transparent)]
    Core(#[from] ConfigError),
    #[error("runtime_host_path_invalid")]
    InvalidPath,
    #[error("runtime_host_file_invalid")]
    InvalidFile,
    #[error("runtime_host_permissions_invalid")]
    InvalidPermissions,
    #[error("runtime_health_already_running")]
    AlreadyRunning,
    #[error("runtime_health_path_conflict")]
    PathConflict,
    #[error("runtime_health_io_failed")]
    HealthIo,
    #[error("runtime_health_timeout")]
    HealthTimeout,
    #[error("runtime_health_response_invalid")]
    HealthResponse,
    #[error("runtime_health_state_unavailable")]
    StateUnavailable,
}
