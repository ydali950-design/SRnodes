use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::Instant;

use hickory_resolver::lookup::Lookup;
use hickory_resolver::proto::op::Query;

use super::MAX_RESULTS;

pub(super) const MAX_HOT_CACHE_ENTRIES: usize = 1_024;

/// A small successful-address cache in front of DNS admission. Hickory still
/// owns negative caching, upstream query coalescing and DNS response validation.
/// Each entry keeps the resolver's absolute deadline, never a restarted TTL.
#[derive(Default)]
pub(super) struct HotCache {
    entries: Mutex<Entries>,
}

#[derive(Default)]
struct Entries {
    by_query: HashMap<Query, Entry>,
    insertion_order: VecDeque<Query>,
}

struct Entry {
    ips: Vec<IpAddr>,
    valid_until: Instant,
}

impl HotCache {
    pub(super) fn get(&self, query: &Query, port: u16, now: Instant) -> Option<Vec<SocketAddr>> {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let entry = entries.by_query.get(query)?;
        // A thread may be descheduled while waiting for the short cache lock.
        // Recheck the clock after acquisition before returning an address.
        let now = now.max(Instant::now());
        if now >= entry.valid_until {
            return None;
        }
        Some(
            entry
                .ips
                .iter()
                .map(|ip| SocketAddr::new(*ip, port))
                .collect(),
        )
    }

    pub(super) fn remember(&self, query: Query, response: &Lookup, addresses: &[SocketAddr]) {
        let now = Instant::now();
        let valid_until = response.valid_until();
        if addresses.is_empty() || now >= valid_until {
            return;
        }
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let now = Instant::now();
        if now >= valid_until {
            return;
        }
        let mut entry = Entry {
            ips: addresses
                .iter()
                .take(MAX_RESULTS)
                .map(SocketAddr::ip)
                .collect(),
            valid_until,
        };
        if let Some(existing) = entries.by_query.get_mut(&query) {
            // Concurrent lookups may finish after another result is inserted.
            // Re-reading Hickory's cache must not extend a live entry's lifetime.
            if now < existing.valid_until {
                entry.valid_until = entry.valid_until.min(existing.valid_until);
            }
            *existing = entry;
            return;
        }
        // FIFO replacement keeps insertion bounded and constant-time. Expired
        // entries may remain until replaced, but are never returned or refreshed
        // by reads, and neither structure can exceed the configured limit.
        if entries.by_query.len() == MAX_HOT_CACHE_ENTRIES {
            if let Some(oldest) = entries.insertion_order.pop_front() {
                entries.by_query.remove(&oldest);
            }
        }
        entries.insertion_order.push_back(query.clone());
        entries.by_query.insert(query, entry);
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.lock().unwrap().by_query.len()
    }
}
