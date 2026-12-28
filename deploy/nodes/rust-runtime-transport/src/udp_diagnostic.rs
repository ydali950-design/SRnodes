//! Node-scoped observations, independent of billing and remote delivery.
//! Stages are separate boundaries: their packet/byte counts must not be added
//! together to derive a loss rate. Errors with no owned datagram use packets=0.
use std::collections::BTreeMap;
use std::fmt;
use std::io::ErrorKind;
use std::sync::Mutex;
use std::time::Instant;

use jz_runtime_net::RuntimeNetError;

use crate::TransportError;

const MAX_CATEGORIES: usize = 256;

macro_rules! codes {
    ($name:ident { $($variant:ident => $code:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub enum $name { $($variant),+ }
        impl $name {
            pub const fn code(self) -> &'static str {
                match self { $(Self::$variant => $code),+ }
            }
        }
    };
}

codes!(UdpStage {
    NativeReceive => "native_receive", NativeProxy => "native_proxy",
    NativeDecode => "native_decode", Authenticated => "authenticated",
    NativeIngress => "native_ingress", NativeAudit => "native_audit",
    SessionAdmission => "session_admission", SessionQueue => "session_queue",
    TargetQueue => "target_queue", TargetAdmission => "target_admission",
    TargetSelect => "target_select", TargetAttempt => "target_attempt",
    TargetLookup => "target_lookup", TargetBind => "target_bind",
    TargetReadiness => "target_readiness", TargetWriteResult => "target_write_result",
    TargetAccount => "target_account",
    TargetSend => "target_send", TargetReceive => "target_receive",
    TargetSource => "target_source", ResponseQueue => "response_queue",
    NativeEncode => "native_encode", NativeSend => "native_send",
    CarrierEncode => "carrier_encode", CarrierWrite => "carrier_write",
    AssociationEnd => "association_end", SessionEnd => "session_end",
    NativePeerEnd => "native_peer_end", Diagnostics => "diagnostics",
});

impl UdpStage {
    pub const fn bytes_kind(self) -> &'static str {
        match self {
            Self::NativeReceive | Self::NativeProxy => "listener_datagram",
            Self::NativeDecode | Self::NativeSend => "encoded_datagram",
            Self::CarrierWrite => "encoded_stream",
            Self::SessionAdmission
            | Self::TargetAttempt
            | Self::TargetLookup
            | Self::TargetBind
            | Self::TargetReadiness
            | Self::TargetWriteResult
            | Self::TargetAccount
            | Self::AssociationEnd
            | Self::SessionEnd
            | Self::NativePeerEnd => "none",
            Self::Diagnostics => "mixed",
            _ => "payload",
        }
    }
}

codes!(UdpOutcome {
    Observed => "observed", Accepted => "accepted", Dropped => "dropped",
    Cancelled => "cancelled", Error => "error", Closed => "closed",
});

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UdpReason {
    None,
    QueueFull,
    QueueClosed,
    Capacity,
    Cancelled,
    Idle,
    SourceMismatch,
    ProxyInvalid,
    Decode,
    Header,
    Policy,
    Audit,
    Identity,
    State,
    Timeout,
    DnsInitialization,
    DnsInvalid,
    DnsFailed,
    Network,
    Encode,
    FrameTooLarge,
    Io(ErrorKind),
    Overflow,
}

impl UdpReason {
    pub fn from_error(error: &TransportError) -> Self {
        match error.root_cause() {
            TransportError::Cancelled => Self::Cancelled,
            TransportError::Timeout => Self::Timeout,
            TransportError::Identity => Self::Identity,
            TransportError::Policy => Self::Policy,
            TransportError::AuditDenied => Self::Audit,
            TransportError::Limit => Self::Capacity,
            TransportError::Header | TransportError::EmptyInput => Self::Header,
            TransportError::State => Self::State,
            TransportError::Io(kind) => Self::Io(*kind),
            TransportError::Codec(_) => Self::Decode,
            TransportError::Network(error) => match error {
                RuntimeNetError::Cancelled => Self::Cancelled,
                RuntimeNetError::Timeout => Self::Timeout,
                RuntimeNetError::DnsInitialization => Self::DnsInitialization,
                RuntimeNetError::DnsInvalid => Self::DnsInvalid,
                RuntimeNetError::DnsFailed => Self::DnsFailed,
                RuntimeNetError::Limit => Self::Capacity,
                _ => Self::Network,
            },
            TransportError::Located { .. } => Self::State,
        }
    }

    pub const fn discarded(self) -> UdpOutcome {
        if matches!(self, Self::Cancelled) {
            UdpOutcome::Cancelled
        } else {
            UdpOutcome::Dropped
        }
    }

    pub const fn failed(self) -> UdpOutcome {
        if matches!(self, Self::Cancelled) {
            UdpOutcome::Cancelled
        } else {
            UdpOutcome::Error
        }
    }

    pub const fn ended(self) -> UdpOutcome {
        match self {
            Self::Cancelled => UdpOutcome::Cancelled,
            Self::QueueClosed | Self::Idle => UdpOutcome::Closed,
            _ => UdpOutcome::Error,
        }
    }
}

impl fmt::Display for UdpReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = match self {
            Self::None => "none",
            Self::QueueFull => "queue_full",
            Self::QueueClosed => "queue_closed",
            Self::Capacity => "capacity",
            Self::Cancelled => "cancelled",
            Self::Idle => "idle",
            Self::SourceMismatch => "source_mismatch",
            Self::ProxyInvalid => "proxy_invalid",
            Self::Decode => "decode",
            Self::Header => "header",
            Self::Policy => "policy",
            Self::Audit => "audit",
            Self::Identity => "identity",
            Self::State => "state",
            Self::Timeout => "timeout",
            Self::DnsInitialization => "dns_initialization",
            Self::DnsInvalid => "dns_invalid",
            Self::DnsFailed => "dns_failed",
            Self::Network => "network",
            Self::Encode => "encode",
            Self::FrameTooLarge => "frame_too_large",
            Self::Overflow => "overflow",
            Self::Io(kind) => return write!(f, "io_{kind:?}"),
        };
        f.write_str(code)
    }
}

#[derive(Clone, Copy, Default)]
struct Counters {
    events: u64,
    packets: u128,
    bytes: u128,
    saturated: bool,
}
impl Counters {
    fn record(&mut self, packets: u64, bytes: u64) {
        let Some(events) = self.events.checked_add(1) else {
            self.saturated = true;
            return;
        };
        self.events = events;
        // At most u64::MAX events, each containing at most u64::MAX units.
        self.packets += u128::from(packets);
        self.bytes += u128::from(bytes);
    }
}

type Category = (UdpStage, UdpOutcome, UdpReason);
struct State {
    started: Instant,
    categories: BTreeMap<Category, Counters>,
    overflow: Counters,
}
pub struct UdpDiagnostics {
    origin: Instant,
    state: Mutex<State>,
}
impl Default for UdpDiagnostics {
    fn default() -> Self {
        let origin = Instant::now();
        Self {
            origin,
            state: Mutex::new(State {
                started: origin,
                categories: BTreeMap::new(),
                overflow: Counters::default(),
            }),
        }
    }
}

pub struct UdpSummary {
    category: Category,
    counters: Counters,
    start_ns: u128,
    end_ns: u128,
}
impl fmt::Display for UdpSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (stage, outcome, reason) = self.category;
        write!(f, "event=udp_summary scope=node window_start_ns={} window_end_ns={} stage={} outcome={} reason={} events={} packets={} bytes={} bytes_kind={} saturated={}",
            self.start_ns, self.end_ns, stage.code(), outcome.code(), reason,
            self.counters.events, self.counters.packets, self.counters.bytes, stage.bytes_kind(), self.counters.saturated)
    }
}

impl UdpDiagnostics {
    pub fn record(
        &self,
        stage: UdpStage,
        outcome: UdpOutcome,
        reason: UdpReason,
        packets: u64,
        bytes: u64,
    ) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let key = (stage, outcome, reason);
        if let Some(counters) = state.categories.get_mut(&key) {
            counters.record(packets, bytes);
        } else if state.categories.len() < MAX_CATEGORIES - 1 {
            state
                .categories
                .entry(key)
                .or_default()
                .record(packets, bytes);
        } else {
            state.overflow.record(packets, bytes);
        }
    }

    /// Both boundaries are measured while holding the same recording lock.
    /// Empty flushes also advance the window. No formatting or I/O holds it.
    pub fn take(&self) -> Vec<UdpSummary> {
        let (old, end) = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let end = Instant::now();
            let next = State {
                started: end,
                categories: BTreeMap::new(),
                overflow: Counters::default(),
            };
            (std::mem::replace(&mut *state, next), end)
        };
        let start_ns = old.started.duration_since(self.origin).as_nanos();
        let end_ns = end.duration_since(self.origin).as_nanos();
        let mut rows: Vec<_> = old
            .categories
            .into_iter()
            .map(|(category, counters)| UdpSummary {
                category,
                counters,
                start_ns,
                end_ns,
            })
            .collect();
        if old.overflow.events > 0 {
            rows.push(UdpSummary {
                category: (
                    UdpStage::Diagnostics,
                    UdpOutcome::Error,
                    UdpReason::Overflow,
                ),
                counters: old.overflow,
                start_ns,
                end_ns,
            });
        }
        rows
    }
}

#[cfg(test)]
#[path = "udp_diagnostic_tests.rs"]
mod tests;
