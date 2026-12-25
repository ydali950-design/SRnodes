//! Bounded aggregate dialing evidence. Never retains endpoints or account IDs.
use std::collections::BTreeMap;
use std::fmt;
use std::io::ErrorKind;
use std::sync::Mutex;
use std::time::Duration;

const MAX_CATEGORIES: usize = 128;

pub enum ConnectAttemptOutcome {
    Connected,
    TimedOut,
    Io(ErrorKind),
    Abandoned,
}

#[derive(Default)]
struct Counters {
    count: u64,
    elapsed_ms_total: u128,
    elapsed_ms_max: u64,
}
impl Counters {
    fn record(&mut self, elapsed: Duration) {
        let Some(count) = self.count.checked_add(1) else {
            return;
        };
        let ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
        self.count = count;
        self.elapsed_ms_total += u128::from(ms);
        self.elapsed_ms_max = self.elapsed_ms_max.max(ms);
    }
}

#[derive(Default)]
struct State {
    categories: BTreeMap<(bool, String), Counters>,
    overflow: Counters,
}

#[derive(Default)]
pub struct ConnectDiagnostics(Mutex<State>);

pub struct ConnectAttemptSummary {
    family: &'static str,
    outcome: String,
    counters: Counters,
}

impl fmt::Display for ConnectAttemptSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "event=target_connect_attempt_summary family={} outcome={} count={} elapsed_ms_total={} elapsed_ms_max={}", self.family, self.outcome, self.counters.count, self.counters.elapsed_ms_total, self.counters.elapsed_ms_max)
    }
}

impl ConnectDiagnostics {
    pub fn record(&self, ipv6: bool, outcome: ConnectAttemptOutcome, elapsed: Duration) {
        let outcome = match outcome {
            ConnectAttemptOutcome::Connected => "connected".to_owned(),
            ConnectAttemptOutcome::TimedOut => "timed_out".to_owned(),
            ConnectAttemptOutcome::Abandoned => "abandoned".to_owned(),
            ConnectAttemptOutcome::Io(kind) => format!("io_{kind:?}"),
        };
        let mut state = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        let key = (ipv6, outcome);
        if let Some(counters) = state.categories.get_mut(&key) {
            counters.record(elapsed);
        } else if state.categories.len() < MAX_CATEGORIES - 1 {
            state.categories.entry(key).or_default().record(elapsed);
        } else {
            state.overflow.record(elapsed);
        }
    }

    /// The daemon's existing periodic flush emits these after releasing the lock.
    pub fn take(&self) -> Vec<ConnectAttemptSummary> {
        let state = {
            let mut state = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
            std::mem::take(&mut *state)
        };
        let mut summaries: Vec<_> = state
            .categories
            .into_iter()
            .map(|((ipv6, outcome), counters)| ConnectAttemptSummary {
                family: if ipv6 { "ipv6" } else { "ipv4" },
                outcome,
                counters,
            })
            .collect();
        if state.overflow.count > 0 {
            summaries.push(ConnectAttemptSummary {
                family: "unspecified",
                outcome: "overflow".to_owned(),
                counters: state.overflow,
            });
        }
        summaries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_only_contains_fixed_family_outcome_and_totals() {
        let diagnostics = ConnectDiagnostics::default();
        diagnostics.record(
            false,
            ConnectAttemptOutcome::Io(ErrorKind::ConnectionRefused),
            Duration::from_millis(7),
        );
        diagnostics.record(
            false,
            ConnectAttemptOutcome::Io(ErrorKind::ConnectionRefused),
            Duration::from_millis(13),
        );
        let rows = diagnostics.take();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].to_string(), "event=target_connect_attempt_summary family=ipv4 outcome=io_ConnectionRefused count=2 elapsed_ms_total=20 elapsed_ms_max=13");
        assert!(diagnostics.take().is_empty());
    }
}
