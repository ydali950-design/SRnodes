//! Bounded TCP ordering hints, never a source of target addresses or authority.
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;

use jz_node_config::header::{TargetAddress, TargetHeader};
use tokio::time::Instant;

use crate::{SessionContext, TransportError};

const CAPACITY: usize = 1_024;
const WINDOW: Duration = Duration::from_secs(30);
const MAX_DOMAIN_BYTES: usize = 255;

// No Debug or serialization: these values contain authenticated identities and
// private destination names/addresses. The original domain is not normalized.
#[derive(Clone, Eq, Hash, PartialEq)]
struct Key {
    account_port: u16,
    user_id: u64,
    account_generation: u64,
    domain: String,
    target_port: u16,
}

struct Entry {
    latest: u64,
    preferred: Option<SocketAddr>,
    window_end: Option<Instant>,
}

#[derive(Default)]
struct State {
    // One Services-wide sequence also protects an evicted-and-reinserted key.
    sequence: u64,
    entries: HashMap<Key, Entry>,
    // Exactly one queue key per live entry. Existing-key begins, expiration,
    // success and failure never append; there are no deferred expiry records.
    fifo: VecDeque<Key>,
}

#[derive(Default)]
pub(crate) struct TcpAddressMemory(Mutex<State>);

/// Opaque, per-connection authority to update its exact ordering hint. Dropping
/// a lease (cancellation or a losing connection race) never changes history.
pub struct TcpAddressHistory<'a> {
    memory: &'a TcpAddressMemory,
    context: &'a SessionContext,
    key: Key,
    sequence: u64,
    preferred: Option<(SocketAddr, Instant)>,
}

impl TcpAddressMemory {
    pub(crate) fn begin<'a>(
        &'a self,
        context: &'a SessionContext,
        header: &TargetHeader,
    ) -> Option<TcpAddressHistory<'a>> {
        self.begin_at(context, header, Instant::now())
    }

    fn begin_at<'a>(
        &'a self,
        context: &'a SessionContext,
        header: &TargetHeader,
        now: Instant,
    ) -> Option<TcpAddressHistory<'a>> {
        let TargetAddress::Domain(domain) = &header.address else {
            return None;
        };
        if domain.is_empty()
            || domain.len() > MAX_DOMAIN_BYTES
            || header.port == 0
            || domain.parse::<IpAddr>().is_ok()
        {
            return None;
        }
        let key = Key {
            account_port: context.user.meter.port(),
            user_id: context.user.meter.user_id(),
            account_generation: context.user.meter.generation(),
            domain: domain.clone(),
            target_port: header.port,
        };
        // Poisoning or sequence exhaustion disables only this optimization.
        let mut state = self.0.lock().ok()?;
        let sequence = state.sequence.checked_add(1)?;
        state.sequence = sequence;
        if !state.entries.contains_key(&key) {
            if state.entries.len() == CAPACITY {
                let oldest = state.fifo.pop_front()?;
                state.entries.remove(&oldest);
            }
            state.fifo.push_back(key.clone());
            state.entries.insert(
                key.clone(),
                Entry {
                    latest: sequence,
                    preferred: None,
                    window_end: None,
                },
            );
        }
        let entry = state.entries.get_mut(&key)?;
        entry.latest = sequence;
        if entry.window_end.is_some_and(|end| now >= end) {
            // At least one subsequent connection must use the original order.
            // A successful connection creates the next fixed window.
            entry.preferred = None;
            entry.window_end = None;
        }
        let preferred = entry.preferred.zip(entry.window_end);
        Some(TcpAddressHistory {
            memory: self,
            context,
            key,
            sequence,
            preferred,
        })
    }
}

impl TcpAddressHistory<'_> {
    /// The scheduler may consult this once, for its first already-available
    /// ACL-approved queue. No lock is taken on socket polling paths.
    pub fn preferred(&self) -> Option<SocketAddr> {
        self.preferred_at(Instant::now())
    }

    fn preferred_at(&self, now: Instant) -> Option<SocketAddr> {
        self.preferred
            .filter(|(_, end)| now < *end)
            .map(|(address, _)| address)
    }

    /// Only confirmed target failure/rotation/ACL denial calls this. Admission
    /// queueing, race losers and cancellation are not address failures.
    pub fn failed(&self, address: SocketAddr) {
        if self.preferred.map(|(preferred, _)| preferred) != Some(address) {
            return;
        }
        let Ok(mut state) = self.memory.0.lock() else {
            return;
        };
        if let Some(entry) = state.entries.get_mut(&self.key) {
            if entry.latest == self.sequence && entry.preferred == Some(address) {
                entry.preferred = None;
                // Keep the fixed window even if a different address succeeds.
            }
        }
    }

    /// Called only after TCP connect and TCP_NODELAY succeed, before any payload.
    pub fn succeeded(&self, address: SocketAddr) -> Result<(), TransportError> {
        self.succeeded_at(address, Instant::now())
    }

    fn succeeded_at(&self, address: SocketAddr, now: Instant) -> Result<(), TransportError> {
        self.context.ensure_active()?;
        let Ok(mut state) = self.memory.0.lock() else {
            return Ok(());
        };
        self.context.ensure_active()?;
        let Some(entry) = state.entries.get_mut(&self.key) else {
            return Ok(());
        };
        if entry.latest != self.sequence || entry.window_end.is_some_and(|end| now >= end) {
            // A late result cannot renew an expired window, replace a newer
            // connection's history, or recreate an evicted entry.
            return Ok(());
        }
        entry.preferred = Some(address);
        entry.window_end.get_or_insert(now + WINDOW);
        Ok(())
    }
}

#[cfg(test)]
#[path = "address_memory_tests.rs"]
mod tests;
