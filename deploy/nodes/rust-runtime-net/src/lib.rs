//! Bounded network helpers. No billing, proxy listeners, or raw diagnostic data.

use thiserror::Error;

mod audit;
mod dns;
pub mod proxy_protocol;
mod rate;

pub use audit::AuditMatcher;
pub use dns::{DnsResolver, TcpLookup};
pub use rate::TcpRateLimiter;

/// Fixed categories only: never stores names, addresses, patterns or payloads.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum RuntimeNetError {
    #[error("runtime_operation_cancelled")]
    Cancelled,
    #[error("runtime_operation_timeout")]
    Timeout,
    #[error("runtime_dns_initialization_failed")]
    DnsInitialization,
    #[error("runtime_dns_target_invalid")]
    DnsInvalid,
    #[error("runtime_dns_lookup_failed")]
    DnsFailed,
    #[error("runtime_audit_expression_unsupported")]
    AuditUnsupported,
    #[error("runtime_audit_compile_failed")]
    AuditCompile,
    #[error("runtime_audit_execution_failed")]
    AuditExecution,
    #[error("runtime_resource_limit_exceeded")]
    Limit,
    #[error("runtime_rate_invalid")]
    RateInvalid,
    #[error("runtime_proxy_header_invalid")]
    ProxyInvalid,
    #[error("runtime_proxy_header_too_large")]
    ProxyTooLarge,
    #[error("runtime_proxy_header_unsupported")]
    ProxyUnsupported,
    #[error("runtime_proxy_header_io_failed")]
    ProxyIo,
}
