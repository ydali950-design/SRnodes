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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum OutcomeKey {
    Connected,
    TimedOut,
    Io(ErrorKind),
    Abandoned,
}

impl From<ConnectAttemptOutcome> for OutcomeKey {
    fn from(outcome: ConnectAttemptOutcome) -> Self {
        match outcome {
            ConnectAttemptOutcome::Connected => Self::Connected,
            ConnectAttemptOutcome::TimedOut => Self::TimedOut,
            ConnectAttemptOutcome::Io(kind) => Self::Io(kind),
            ConnectAttemptOutcome::Abandoned => Self::Abandoned,
        }
    }
}

impl fmt::Display for OutcomeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connected => f.write_str("connected"),
            Self::TimedOut => f.write_str("timed_out"),
            Self::Io(kind) => write!(f, "io_{kind:?}"),
            Self::Abandoned => f.write_str("abandoned"),
        }
    }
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
    categories: BTreeMap<(bool, OutcomeKey), Counters>,
    overflow: Counters,
}

impl State {
    fn record<const LIMIT: usize>(&mut self, key: (bool, OutcomeKey), elapsed: Duration) {
        if let Some(counters) = self.categories.get_mut(&key) {
            counters.record(elapsed);
        } else if self.categories.len() < LIMIT - 1 {
            self.categories.entry(key).or_default().record(elapsed);
        } else {
            self.overflow.record(elapsed);
        }
    }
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
        let mut state = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        let key = (ipv6, OutcomeKey::from(outcome));
        state.record::<MAX_CATEGORIES>(key, elapsed);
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
                outcome: outcome.to_string(),
                counters,
            })
            .collect();
        // Enum/ErrorKind ordering is not the lexical order of the old String
        // keys. Restore the public log order after releasing the record lock.
        summaries.sort_unstable_by(|left, right| {
            (left.family, &left.outcome).cmp(&(right.family, &right.outcome))
        });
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

    #[test]
    fn take_preserves_family_and_lexical_outcome_order() {
        let diagnostics = ConnectDiagnostics::default();
        for ipv6 in [true, false] {
            for outcome in [
                ConnectAttemptOutcome::TimedOut,
                ConnectAttemptOutcome::Io(ErrorKind::NotFound),
                ConnectAttemptOutcome::Connected,
                ConnectAttemptOutcome::Io(ErrorKind::ConnectionRefused),
                ConnectAttemptOutcome::Abandoned,
            ] {
                diagnostics.record(ipv6, outcome, Duration::from_millis(1));
            }
        }
        let rows: Vec<_> = diagnostics
            .take()
            .into_iter()
            .map(|row| row.to_string())
            .collect();
        let expected: Vec<_> = ["ipv4", "ipv6"]
            .into_iter()
            .flat_map(|family| {
                [
                    "abandoned",
                    "connected",
                    "io_ConnectionRefused",
                    "io_NotFound",
                    "timed_out",
                ]
                .into_iter()
                .map(move |outcome| format!("event=target_connect_attempt_summary family={family} outcome={outcome} count=1 elapsed_ms_total=1 elapsed_ms_max=1"))
            })
            .collect();
        assert_eq!(rows, expected);
    }

    #[test]
    fn saturated_count_stops_all_counter_updates() {
        let mut counters = Counters {
            count: u64::MAX - 1,
            elapsed_ms_total: 5,
            elapsed_ms_max: 3,
        };
        counters.record(Duration::from_millis(7));
        counters.record(Duration::MAX);
        assert_eq!(counters.count, u64::MAX);
        assert_eq!(counters.elapsed_ms_total, 12);
        assert_eq!(counters.elapsed_ms_max, 7);
    }

    #[test]
    fn full_category_set_keeps_existing_totals_and_appends_overflow_last() {
        assert_eq!(MAX_CATEGORIES, 128);
        let mut state = State::default();
        // Use the same bounded insertion with a smaller limit: ErrorKind is
        // non-exhaustive and cannot safely be fabricated to fill 127 keys.
        for (ipv6, outcome, milliseconds) in [
            (false, OutcomeKey::Connected, 1),
            (true, OutcomeKey::Connected, 2),
            (false, OutcomeKey::TimedOut, 3),
            (false, OutcomeKey::Connected, 4),
            (true, OutcomeKey::Io(ErrorKind::NotFound), 5),
        ] {
            state.record::<3>((ipv6, outcome), Duration::from_millis(milliseconds));
        }
        let diagnostics = ConnectDiagnostics(Mutex::new(state));
        let rows: Vec<_> = diagnostics
            .take()
            .into_iter()
            .map(|row| row.to_string())
            .collect();
        assert_eq!(rows, [
            "event=target_connect_attempt_summary family=ipv4 outcome=connected count=2 elapsed_ms_total=5 elapsed_ms_max=4",
            "event=target_connect_attempt_summary family=ipv6 outcome=connected count=1 elapsed_ms_total=2 elapsed_ms_max=2",
            "event=target_connect_attempt_summary family=unspecified outcome=overflow count=2 elapsed_ms_total=8 elapsed_ms_max=5",
        ]);
        assert!(diagnostics.take().is_empty());
    }

    #[test]
    fn duration_is_clamped_per_record_but_total_remains_u128() {
        let diagnostics = ConnectDiagnostics::default();
        diagnostics.record(false, ConnectAttemptOutcome::Connected, Duration::MAX);
        diagnostics.record(
            false,
            ConnectAttemptOutcome::Connected,
            Duration::from_millis(1),
        );
        let rows = diagnostics.take();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].counters.count, 2);
        assert_eq!(rows[0].counters.elapsed_ms_total, u128::from(u64::MAX) + 1);
        assert_eq!(rows[0].counters.elapsed_ms_max, u64::MAX);
    }

    #[test]
    fn concurrent_record_and_take_preserve_every_counter() {
        use std::sync::Barrier;
        use std::thread;

        const WRITERS: usize = 4;
        const ROUNDS: usize = 64;
        const PER_ROUND: usize = 64;
        let diagnostics = ConnectDiagnostics::default();
        let barrier = Barrier::new(WRITERS + 1);
        let rows = thread::scope(|scope| {
            for writer in 0..WRITERS {
                let diagnostics = &diagnostics;
                let barrier = &barrier;
                scope.spawn(move || {
                    for _ in 0..ROUNDS {
                        barrier.wait();
                        for _ in 0..PER_ROUND {
                            let outcome = if writer < 2 {
                                ConnectAttemptOutcome::Connected
                            } else {
                                ConnectAttemptOutcome::Io(ErrorKind::NotFound)
                            };
                            diagnostics.record(
                                writer >= 2,
                                outcome,
                                Duration::from_millis(writer as u64 + 1),
                            );
                        }
                        barrier.wait();
                    }
                });
            }
            let mut rows = Vec::new();
            for _ in 0..ROUNDS {
                barrier.wait();
                rows.extend(diagnostics.take());
                thread::yield_now();
                barrier.wait();
            }
            rows.extend(diagnostics.take());
            rows
        });
        let mut totals = BTreeMap::<_, Counters>::new();
        for row in rows {
            let counters = totals.entry((row.family, row.outcome)).or_default();
            counters.count += row.counters.count;
            counters.elapsed_ms_total += row.counters.elapsed_ms_total;
            counters.elapsed_ms_max = counters.elapsed_ms_max.max(row.counters.elapsed_ms_max);
        }
        assert_eq!(totals.len(), 2);
        for (family, outcome, total_per_round, maximum) in [
            ("ipv4", "connected", 3_u128, 2),
            ("ipv6", "io_NotFound", 7_u128, 4),
        ] {
            let counters = &totals[&(family, outcome.to_owned())];
            assert_eq!(counters.count, (ROUNDS * PER_ROUND * 2) as u64);
            assert_eq!(
                counters.elapsed_ms_total,
                (ROUNDS * PER_ROUND) as u128 * total_per_round
            );
            assert_eq!(counters.elapsed_ms_max, maximum);
        }
        assert!(diagnostics.take().is_empty());
    }
}
