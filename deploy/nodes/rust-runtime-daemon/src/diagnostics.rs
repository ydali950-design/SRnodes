//! Per-daemon, bounded connection summaries. Socket tasks only accumulate;
//! the daemon's existing loop drains and emits outside the statistics lock.
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;
use std::time::Duration;

use jz_runtime_transport::{ConnectionOutcome, ConnectionStage, TransportError};

const INTERVAL: Duration = Duration::from_secs(5);
// Includes one reserved overflow summary. Input-derived labels are not accepted.
const MAX_CATEGORIES: usize = 256;
const OVERFLOW_REASON: &str = "connection_diagnostics_overflow";

pub(crate) fn interval() -> tokio::time::Interval {
    let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + INTERVAL, INTERVAL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticks
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Category {
    stage: ConnectionStage,
    outcome: ConnectionOutcome,
    reason: String,
}

#[derive(Default)]
struct Counters {
    count: u64,
    timed_count: u64,
    elapsed_ms_total: u128,
    elapsed_ms_max: u64,
}

impl Counters {
    fn record(&mut self, elapsed_ms: Option<u64>) {
        let Some(next) = self.count.checked_add(1) else {
            // All fields describe the same representable set of events. Do
            // not keep extending duration after the event count saturates.
            return;
        };
        self.count = next;
        if let Some(elapsed) = elapsed_ms {
            self.timed_count += 1;
            // At most u64::MAX events of at most u64::MAX milliseconds fit u128.
            self.elapsed_ms_total += u128::from(elapsed);
            self.elapsed_ms_max = self.elapsed_ms_max.max(elapsed);
        }
    }
}

#[derive(Default)]
struct State {
    categories: BTreeMap<Category, Counters>,
    overflow: Counters,
}

#[derive(Default)]
pub(crate) struct ConnectionDiagnostics(Mutex<State>);

pub(crate) struct Summary {
    category: Category,
    counters: Counters,
}

impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "event=connection_summary stage={} outcome={} count={} timed_count={} elapsed_ms_total={} elapsed_ms_max={} reason={}",
            self.category.stage.code(),
            self.category.outcome.code(),
            self.counters.count,
            self.counters.timed_count,
            self.counters.elapsed_ms_total,
            self.counters.elapsed_ms_max,
            self.category.reason,
        )
    }
}

impl ConnectionDiagnostics {
    pub(crate) fn record(&self, fallback: ConnectionStage, error: &TransportError) {
        let location = error.location();
        let category = Category {
            stage: location.map_or(fallback, |(stage, _)| stage),
            outcome: error.outcome(),
            // TransportError and its nested errors contain fixed enums only.
            // In particular Io retains ErrorKind, never the OS error message.
            reason: error.root_cause().to_string(),
        };
        self.record_category(category, location.map(|(_, elapsed)| elapsed));
    }

    fn record_category(&self, category: Category, elapsed_ms: Option<u64>) {
        let mut state = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        if let Some(counters) = state.categories.get_mut(&category) {
            counters.record(elapsed_ms);
        } else if state.categories.len() < MAX_CATEGORIES - 1 {
            state
                .categories
                .entry(category)
                .or_default()
                .record(elapsed_ms);
        } else {
            // A lost category must not acquire another category's reason or
            // timing. The overflow line states only how many events overflowed.
            state.overflow.record(None);
        }
    }

    pub(crate) fn take(&self) -> Vec<Summary> {
        let captured = {
            let mut state = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
            std::mem::take(&mut *state)
        };
        let mut summaries: Vec<_> = captured
            .categories
            .into_iter()
            .map(|(category, counters)| Summary { category, counters })
            .collect();
        if captured.overflow.count > 0 {
            summaries.push(Summary {
                category: Category {
                    stage: ConnectionStage::Diagnostics,
                    outcome: ConnectionOutcome::Failure,
                    reason: OVERFLOW_REASON.to_owned(),
                },
                counters: captured.overflow,
            });
        }
        summaries
    }

    pub(crate) fn flush(&self) {
        // Neither formatting nor stderr I/O can hold up a connection's lock.
        for summary in self.take() {
            eprintln!("{summary}");
        }
    }
}

#[cfg(test)]
mod tests;
