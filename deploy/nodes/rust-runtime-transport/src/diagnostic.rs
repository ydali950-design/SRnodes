//! Bounded diagnostic categories; no endpoint, account or protocol input data.
use std::time::Duration;

use jz_runtime_net::RuntimeNetError;

use crate::TransportError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConnectionStage {
    TcpAccept,
    TcpCapacity,
    TcpSession,
    TcpSetup,
    ProxyHeader,
    Handshake,
    Audit,
    TargetDns,
    TargetConnect,
    TcpRelay,
    TcpIdle,
    UdpRelay,
    UdpIdle,
    Diagnostics,
}

impl ConnectionStage {
    pub const fn code(self) -> &'static str {
        match self {
            Self::TcpAccept => "tcp_accept",
            Self::TcpCapacity => "tcp_capacity",
            Self::TcpSession => "tcp_session",
            Self::TcpSetup => "tcp_setup",
            Self::ProxyHeader => "proxy_header",
            Self::Handshake => "handshake",
            Self::Audit => "audit",
            Self::TargetDns => "target_dns",
            Self::TargetConnect => "target_connect",
            Self::TcpRelay => "tcp_relay",
            Self::TcpIdle => "tcp_idle",
            Self::UdpRelay => "udp_relay",
            Self::UdpIdle => "udp_idle",
            Self::Diagnostics => "diagnostics",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConnectionOutcome {
    Failure,
    Closed,
    Cancelled,
}

impl ConnectionOutcome {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Failure => "failure",
            Self::Closed => "closed",
            Self::Cancelled => "cancelled",
        }
    }
}

impl TransportError {
    /// Annotate at the failing operation. Outer scopes keep the more precise
    /// existing location and never replace its duration with whole-session time.
    pub fn at(self, stage: ConnectionStage, elapsed: Duration) -> Self {
        if matches!(self, Self::Located { .. }) {
            return self;
        }
        Self::Located {
            stage,
            elapsed_ms: elapsed.as_millis().min(u128::from(u64::MAX)) as u64,
            source: Box::new(self),
        }
    }

    pub fn location(&self) -> Option<(ConnectionStage, u64)> {
        match self {
            Self::Located {
                stage, elapsed_ms, ..
            } => Some((*stage, *elapsed_ms)),
            _ => None,
        }
    }

    pub fn root_cause(&self) -> &Self {
        match self {
            Self::Located { source, .. } => source.root_cause(),
            other => other,
        }
    }

    pub fn outcome(&self) -> ConnectionOutcome {
        match self.root_cause() {
            Self::EmptyInput => ConnectionOutcome::Closed,
            Self::Cancelled | Self::Network(RuntimeNetError::Cancelled) => {
                ConnectionOutcome::Cancelled
            }
            _ => ConnectionOutcome::Failure,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outer_scope_preserves_precise_reason_and_operation_duration() {
        let error = TransportError::Timeout
            .at(ConnectionStage::TargetConnect, Duration::from_millis(25))
            .at(ConnectionStage::TcpSession, Duration::from_secs(100));
        assert_eq!(error.location(), Some((ConnectionStage::TargetConnect, 25)));
        assert_eq!(error.to_string(), "transport_timed_out");
        assert!(matches!(error.root_cause(), TransportError::Timeout));
        assert_eq!(error.outcome(), ConnectionOutcome::Failure);
    }

    #[test]
    fn empty_close_and_cancellation_are_not_protocol_failures() {
        assert_eq!(
            TransportError::EmptyInput.outcome(),
            ConnectionOutcome::Closed
        );
        for error in [
            TransportError::Cancelled,
            TransportError::Network(RuntimeNetError::Cancelled),
        ] {
            assert_eq!(
                error
                    .at(ConnectionStage::Handshake, Duration::ZERO)
                    .outcome(),
                ConnectionOutcome::Cancelled
            );
        }
        assert_eq!(TransportError::Header.outcome(), ConnectionOutcome::Failure);
        assert_eq!(
            TransportError::Io(std::io::ErrorKind::PermissionDenied).outcome(),
            ConnectionOutcome::Failure
        );
        assert_eq!(TransportError::Header.location(), None);
    }
}
