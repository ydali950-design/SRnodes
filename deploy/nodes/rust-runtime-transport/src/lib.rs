//! Shared transport capabilities. Account-bearing values never implement Debug.
use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use jz_node_config::header::{TargetHeader, UdpDatagram};
use jz_node_config::{ListenerConfig, MultiUserMode};
use jz_node_relay::AuthenticatedAccount;
use jz_runtime_core::{AccountAdmissionError, AccountMap, EventBook, LiveAccount};
use jz_runtime_net::{AuditMatcher, DnsResolver, RuntimeNetError, TcpRateLimiter};
use jz_runtime_session::{AuthTime, ListenerSecurity, SessionError};
use thiserror::Error;
use tokio::sync::{mpsc, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

mod address_memory;
mod connect_diagnostic;
mod diagnostic;
mod tcp_diagnostic;
mod udp_diagnostic;
pub use address_memory::TcpAddressHistory;
pub use connect_diagnostic::{ConnectAttemptOutcome, ConnectAttemptSummary, ConnectDiagnostics};
pub use diagnostic::{ConnectionOutcome, ConnectionStage};
pub use tcp_diagnostic::{TcpDiagnostics, TcpProbe, TcpTrace, TcpWriteSide};
pub use udp_diagnostic::{UdpDiagnostics, UdpOutcome, UdpReason, UdpStage, UdpSummary};

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const DATAGRAM_QUEUE: usize = 32;
pub const STREAM_BUFFER: usize = 32_768;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("transport_cancelled")]
    Cancelled,
    #[error("transport_timed_out")]
    Timeout,
    #[error("transport_identity_invalid")]
    Identity,
    #[error("transport_policy_denied")]
    Policy,
    #[error("transport_audit_denied")]
    AuditDenied,
    #[error("transport_limit_exceeded")]
    Limit,
    #[error("transport_header_invalid")]
    Header,
    #[error("transport_state_invalid")]
    State,
    #[error("transport_empty_input")]
    EmptyInput,
    #[error("transport_io_{0:?}")]
    Io(std::io::ErrorKind),
    #[error("{0}")]
    Network(#[from] RuntimeNetError),
    #[error("{0}")]
    Codec(#[from] SessionError),
    /// Fixed operation metadata only. Display preserves the original reason.
    #[error("{source}")]
    Located {
        stage: ConnectionStage,
        elapsed_ms: u64,
        #[source]
        source: Box<TransportError>,
    },
}

impl From<std::io::Error> for TransportError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind())
    }
}

impl From<AccountAdmissionError> for TransportError {
    fn from(error: AccountAdmissionError) -> Self {
        match error {
            AccountAdmissionError::Identity => Self::Identity,
            AccountAdmissionError::Revoked => Self::Cancelled,
            AccountAdmissionError::Io(kind) => Self::Io(kind),
        }
    }
}

pub struct RuntimeClock(Instant);
impl Default for RuntimeClock {
    fn default() -> Self {
        Self(Instant::now())
    }
}
impl RuntimeClock {
    pub fn now(&self) -> Result<AuthTime, TransportError> {
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| TransportError::State)?;
        Ok(AuthTime {
            unix_seconds: unix.as_secs() as u32,
            monotonic_seconds: self.0.elapsed().as_secs(),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyProtocolMode {
    Off,
    Auto,
    Required,
}

pub struct Services {
    tcp_address_memory: address_memory::TcpAddressMemory,
    pub connect_diagnostics: ConnectDiagnostics,
    pub udp_diagnostics: UdpDiagnostics,
    pub tcp_diagnostics: TcpDiagnostics,
    /// Unauthenticated forwarding metadata; the daemon applies the node mode.
    pub proxy_protocol: ProxyProtocolMode,
    pub resolver: DnsResolver,
    pub events: EventBook,
    pub clock: RuntimeClock,
    pub tcp_slots: Arc<Semaphore>,
    /// Bounds unfinished target sockets across all accepted TCP sessions.
    pub tcp_dial_slots: Arc<Semaphore>,
    pub udp_slots: Arc<Semaphore>,
    pub udp_session_slots: Arc<Semaphore>,
    pub tasks: TaskTracker,
}
impl Services {
    pub fn new(
        resolver: DnsResolver,
        max_tcp: usize,
        max_udp: usize,
    ) -> Result<Self, TransportError> {
        if !(1..=65_535).contains(&max_tcp) || !(1..=65_535).contains(&max_udp) {
            return Err(TransportError::Limit);
        }
        Ok(Self {
            tcp_address_memory: address_memory::TcpAddressMemory::default(),
            connect_diagnostics: ConnectDiagnostics::default(),
            udp_diagnostics: UdpDiagnostics::default(),
            tcp_diagnostics: TcpDiagnostics::default(),
            proxy_protocol: ProxyProtocolMode::Off,
            resolver,
            events: EventBook::default(),
            clock: RuntimeClock::default(),
            tcp_slots: Arc::new(Semaphore::new(max_tcp)),
            tcp_dial_slots: Arc::new(Semaphore::new(max_tcp)),
            udp_slots: Arc::new(Semaphore::new(max_udp)),
            udp_session_slots: Arc::new(Semaphore::new(max_udp)),
            tasks: TaskTracker::new(),
        })
    }
    pub fn with_proxy_protocol(mut self, enabled: bool) -> Self {
        self.proxy_protocol = if enabled {
            ProxyProtocolMode::Required
        } else {
            ProxyProtocolMode::Off
        };
        self
    }
    pub fn with_proxy_protocol_mode(mut self, mode: ProxyProtocolMode) -> Self {
        self.proxy_protocol = mode;
        self
    }
}

#[derive(Clone)]
pub struct DirectionRates {
    pub upload: TcpRateLimiter,
    pub download: TcpRateLimiter,
}
impl DirectionRates {
    fn new(rate: f64) -> Result<Self, TransportError> {
        Ok(Self {
            upload: TcpRateLimiter::new(rate)?,
            download: TcpRateLimiter::new(rate)?,
        })
    }
}

/// A watch publication replaces this immutable view. A listener replacement
/// must cancel the old token independently of logical-account retirement.
pub struct ListenerView {
    pub config: Arc<ListenerConfig>,
    pub security: ListenerSecurity,
    pub accounts: Arc<AccountMap>,
    pub audit: AuditMatcher,
    pub cancel: CancellationToken,
    pub tasks: TaskTracker,
    pub listener_rates: DirectionRates,
    pub user_rates: BTreeMap<u32, DirectionRates>,
}
impl ListenerView {
    pub fn new(
        config: ListenerConfig,
        security: ListenerSecurity,
        accounts: Arc<AccountMap>,
        audit: AuditMatcher,
        cancel: CancellationToken,
    ) -> Result<Self, TransportError> {
        let listener_rates = DirectionRates::new(config.bytes_per_second)?;
        let mut user_rates = BTreeMap::new();
        if config.mode != MultiUserMode::Ordinary {
            for (&id, account) in accounts.iter() {
                user_rates.insert(id, DirectionRates::new(account.config.bytes_per_second)?);
            }
        }
        Ok(Self {
            config: Arc::new(config),
            security,
            accounts,
            audit,
            cancel,
            tasks: TaskTracker::new(),
            listener_rates,
            user_rates,
        })
    }

    /// Valid only for the same physical listener configuration and generation.
    /// Unchanged accounts retain rate debt as well as their revocation meter.
    pub fn refresh(
        &self,
        security: ListenerSecurity,
        accounts: Arc<AccountMap>,
        audit: AuditMatcher,
    ) -> Result<Self, TransportError> {
        if security.generation() != self.security.generation() {
            return Err(TransportError::State);
        }
        let mut user_rates = BTreeMap::new();
        if self.config.mode != MultiUserMode::Ordinary {
            for (&id, account) in accounts.iter() {
                let previous = self
                    .accounts
                    .get(&id)
                    .filter(|old| old.meter.generation() == account.meter.generation());
                let rates = if previous.is_some() {
                    self.user_rates
                        .get(&id)
                        .cloned()
                        .ok_or(TransportError::State)?
                } else {
                    DirectionRates::new(account.config.bytes_per_second)?
                };
                user_rates.insert(id, rates);
            }
        }
        Ok(Self {
            config: self.config.clone(),
            security,
            accounts,
            audit,
            cancel: self.cancel.clone(),
            tasks: self.tasks.clone(),
            listener_rates: self.listener_rates.clone(),
            user_rates,
        })
    }
}

#[derive(Clone)]
pub struct SessionContext {
    pub view: Arc<ListenerView>,
    pub services: Arc<Services>,
    pub user: LiveAccount,
    pub account: AuthenticatedAccount,
    pub peer: SocketAddr,
}
impl SessionContext {
    /// Same account generation and exact domain/port only. This returns an
    /// ordering hint; DNS membership and both ACLs remain the caller's gate.
    pub fn tcp_address_history(
        &self,
        header: &TargetHeader,
    ) -> Result<Option<TcpAddressHistory<'_>>, TransportError> {
        self.ensure_active()?;
        Ok(self.services.tcp_address_memory.begin(self, header))
    }

    /// Caller must supply only the UID returned by verified SessionCodec/UDP decode.
    pub fn authenticated(
        view: Arc<ListenerView>,
        services: Arc<Services>,
        user_id: u32,
        peer: SocketAddr,
    ) -> Result<Self, TransportError> {
        if view.cancel.is_cancelled() {
            return Err(TransportError::Cancelled);
        }
        let user = view
            .accounts
            .get(&user_id)
            .cloned()
            .ok_or(TransportError::Identity)?;
        let account = user.after_authentication()?;
        Ok(Self {
            view,
            services,
            user,
            account,
            peer,
        })
    }
    pub fn ensure_active(&self) -> Result<(), TransportError> {
        if self.view.cancel.is_cancelled() {
            return Err(TransportError::Cancelled);
        }
        // This method's PermissionDenied comes only from account retirement;
        // do not apply the mapping to general socket or policy I/O errors.
        self.account.ensure_active().map_err(|error| {
            if error.kind() == std::io::ErrorKind::PermissionDenied {
                TransportError::Cancelled
            } else {
                TransportError::from(error)
            }
        })?;
        Ok(())
    }
    pub async fn guard<T>(
        &self,
        operation: impl Future<Output = Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        self.ensure_active()?;
        tokio::select! {
            biased;
            _ = self.view.cancel.cancelled() => Err(TransportError::Cancelled),
            _ = self.account.revoked() => Err(TransportError::Cancelled),
            result = operation => { self.ensure_active()?; result }
        }
    }
    pub fn record_alive(&self) -> Result<(), TransportError> {
        self.ensure_active()?;
        self.services
            .events
            .record_alive(self.user.config.id, self.peer.ip())
            .map_err(|_| TransportError::State)
    }
    pub async fn audit(&self, plaintext_with_header: &[u8]) -> Result<(), TransportError> {
        self.guard(async {
            if let Some(rule_id) = self
                .view
                .audit
                .check(plaintext_with_header, &self.view.cancel)
                .await?
            {
                self.ensure_active()?;
                self.services
                    .events
                    .record_detected(self.user.config.id, rule_id)
                    .map_err(|_| TransportError::State)?;
                return Err(TransportError::AuditDenied);
            }
            Ok(())
        })
        .await
    }
    pub async fn targets(
        &self,
        header: &TargetHeader,
        udp: bool,
    ) -> Result<Vec<SocketAddr>, TransportError> {
        self.guard(async {
            let addresses = self
                .services
                .resolver
                .resolve(&header.address, header.port, &self.view.cancel)
                .await?;
            let addresses: Vec<_> = addresses
                .into_iter()
                .filter(|target| {
                    if udp {
                        self.view.config.policy.allows_udp(*target)
                            && self.user.config.policy.allows_udp(*target)
                    } else {
                        self.view.config.policy.allows_tcp(self.peer.ip(), *target)
                            && self.user.config.policy.allows_tcp(self.peer.ip(), *target)
                    }
                })
                .collect();
            if addresses.is_empty() {
                Err(TransportError::Policy)
            } else {
                Ok(addresses)
            }
        })
        .await
    }
    /// Every TCP address, including late DNS results, is checked immediately
    /// before its authenticated socket operation is admitted.
    pub fn allow_tcp_target(&self, target: SocketAddr) -> Result<bool, TransportError> {
        self.ensure_active()?;
        Ok(self.view.config.policy.allows_tcp(self.peer.ip(), target)
            && self.user.config.policy.allows_tcp(self.peer.ip(), target))
    }
    /// Revalidate the fixed UDP target before every authenticated send, including
    /// first-packet fallback attempts. DNS selection never bypasses either ACL.
    pub fn allow_udp_target(&self, target: SocketAddr) -> Result<bool, TransportError> {
        self.ensure_active()?;
        Ok(
            self.view.config.policy.allows_udp(target)
                && self.user.config.policy.allows_udp(target),
        )
    }
    /// The listener view and its applicable user rates are immutable for this
    /// session. Callers may cache this choice, but must still check account and
    /// listener cancellation at every processing and socket boundary.
    pub fn throttle_is_unlimited(&self, upload: bool) -> Result<bool, TransportError> {
        let listener = if upload {
            &self.view.listener_rates.upload
        } else {
            &self.view.listener_rates.download
        };
        if self.view.config.mode == MultiUserMode::Ordinary {
            return Ok(listener.is_unlimited());
        }
        let rates = self
            .view
            .user_rates
            .get(&self.user.config.id)
            .ok_or(TransportError::Identity)?;
        let user = if upload {
            &rates.upload
        } else {
            &rates.download
        };
        Ok(listener.is_unlimited() && user.is_unlimited())
    }
    /// Upload throttles actual client wire reads; download throttles target reads.
    /// These debts never become accounting counters.
    pub async fn throttle(&self, bytes: usize, upload: bool) -> Result<(), TransportError> {
        self.guard(async {
            let listener = if upload {
                &self.view.listener_rates.upload
            } else {
                &self.view.listener_rates.download
            };
            listener.wait_for(bytes, &self.view.cancel).await?;
            if self.view.config.mode != MultiUserMode::Ordinary {
                let rates = self
                    .view
                    .user_rates
                    .get(&self.user.config.id)
                    .ok_or(TransportError::Identity)?;
                let user = if upload {
                    &rates.upload
                } else {
                    &rates.download
                };
                user.wait_for(bytes, &self.view.cancel).await?;
            }
            Ok(())
        })
        .await
    }
}

pub struct DatagramResponse {
    pub source: SocketAddr,
    pub payload: Vec<u8>,
}
pub struct DatagramChannel {
    pub requests: mpsc::Sender<UdpDatagram>,
    pub responses: mpsc::Receiver<Result<DatagramResponse, TransportError>>,
    pub cancel: CancellationToken,
}
impl Drop for DatagramChannel {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
/// Runtime UDP engine implements this for both native UDP and UDP-over-TCP.
pub trait DatagramFactory: Send + Sync {
    fn open(&self, session: SessionContext) -> Result<DatagramChannel, TransportError>;
}

#[cfg(test)]
mod tests;
