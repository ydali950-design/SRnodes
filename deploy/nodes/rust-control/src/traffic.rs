use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::protocol::{MAX_COUNTER, MAX_USER_ID};
use crate::{TrafficRequest, TrafficRow};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CounterSnapshot {
    pub port: u16,
    pub user_id: u64,
    pub u: u64,
    pub d: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Baseline {
    user_id: u64,
    u: u64,
    d: u64,
}

#[derive(Error, Debug, Eq, PartialEq)]
pub enum SnapshotError {
    #[error("traffic_duplicate_port")]
    DuplicatePort,
    #[error("traffic_port_invalid")]
    InvalidPort,
    #[error("traffic_user_port_binding_changed")]
    BindingChanged,
    #[error("traffic_counter_overflow")]
    CounterOverflow,
    #[error("traffic_counter_invalid")]
    InvalidCounter,
    #[error("traffic_user_id_invalid")]
    InvalidUserId,
}

#[derive(Error, Debug, Eq, PartialEq)]
pub enum ReportError {
    #[error(transparent)]
    Snapshot(#[from] SnapshotError),
    #[error("traffic_submit_failed_not_replayed")]
    SubmitFailed,
}

/// One instance belongs to one data-plane process and one stable port mapping.
/// It has no database or pending queue. Its caller must serialize capture and
/// port lifecycle changes, exactly as a single forwarding event loop would.
#[derive(Default)]
pub struct PlainTraffic {
    baselines: BTreeMap<u16, Baseline>,
}

impl PlainTraffic {
    pub fn new() -> Self {
        Self::default()
    }

    /// Capture reproduces the original push_db_all_user arithmetic, including
    /// its reset behavior, without mutating any baseline on invalid input.
    /// A successful capture advances baselines BEFORE HTTP is attempted; the
    /// caller must send the returned body once and discard it after failure.
    pub fn capture(
        &mut self,
        snapshot: &[CounterSnapshot],
    ) -> Result<TrafficRequest, SnapshotError> {
        let mut seen = BTreeSet::new();
        // Validate the entire input before even staging baseline changes.
        for current in snapshot {
            if current.port == 0 {
                return Err(SnapshotError::InvalidPort);
            }
            if !seen.insert(current.port) {
                return Err(SnapshotError::DuplicatePort);
            }
            if current.u > MAX_COUNTER || current.d > MAX_COUNTER {
                return Err(SnapshotError::InvalidCounter);
            }
            if current.user_id == 0 || current.user_id > MAX_USER_ID {
                return Err(SnapshotError::InvalidUserId);
            }
            let old = self.baselines.get(&current.port);
            if old.is_some_and(|old| old.user_id != current.user_id) {
                return Err(SnapshotError::BindingChanged);
            }
        }

        let mut updated = self.baselines.clone();
        let mut data = Vec::new();
        for current in snapshot {
            let old = self.baselines.get(&current.port);
            // Remember ownership even before the first nonzero sample.
            updated.entry(current.port).or_insert(Baseline {
                user_id: current.user_id,
                u: 0,
                d: 0,
            });
            let total = u128::from(current.u) + u128::from(current.d);
            let (u, d) = match old {
                Some(old) => {
                    if total <= u128::from(old.u) + u128::from(old.d) {
                        continue;
                    }
                    if current.u >= old.u && current.d >= old.d {
                        (current.u - old.u, current.d - old.d)
                    } else {
                        (current.u, current.d)
                    }
                }
                None => {
                    if total == 0 {
                        continue;
                    }
                    (current.u, current.d)
                }
            };
            let previous = old.copied().unwrap_or(Baseline {
                user_id: current.user_id,
                u: 0,
                d: 0,
            });
            updated.insert(
                current.port,
                Baseline {
                    user_id: current.user_id,
                    u: previous
                        .u
                        .checked_add(u)
                        .ok_or(SnapshotError::CounterOverflow)?,
                    d: previous
                        .d
                        .checked_add(d)
                        .ok_or(SnapshotError::CounterOverflow)?,
                },
            );
            data.push(TrafficRow {
                u,
                d,
                user_id: current.user_id,
            });
        }
        self.baselines = updated;
        Ok(TrafficRequest { data })
    }

    /// The closure is invoked once, including for an empty data array as in the
    /// original loop. Transport errors cannot roll back the sampling baseline.
    pub fn report_once<E>(
        &mut self,
        snapshot: &[CounterSnapshot],
        send: impl FnOnce(&TrafficRequest) -> Result<(), E>,
    ) -> Result<(), ReportError> {
        let request = self.capture(snapshot)?;
        send(&request).map_err(|_| ReportError::SubmitFailed)
    }

    /// Only call after the data plane has stopped this exact port and its final
    /// snapshot has been captured. This permits a new owner or new relay
    /// generation to start with zero counters, without silently rebinding old
    /// accumulated traffic to a different user.
    pub fn forget_stopped_port(&mut self, port: u16, user_id: u64) -> Result<(), SnapshotError> {
        if let Some(previous) = self.baselines.get(&port) {
            if previous.user_id != user_id {
                return Err(SnapshotError::BindingChanged);
            }
            self.baselines.remove(&port);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(port: u16, user_id: u64, u: u64, d: u64) -> CounterSnapshot {
        CounterSnapshot {
            port,
            user_id,
            u,
            d,
        }
    }

    #[test]
    fn failure_is_sent_once_and_not_replayed_on_next_capture() {
        let mut traffic = PlainTraffic::new();
        let mut calls = 0;
        assert_eq!(
            traffic.report_once(&[sample(9001, 17, 100, 200)], |request| {
                calls += 1;
                assert_eq!(
                    request.data,
                    vec![TrafficRow {
                        u: 100,
                        d: 200,
                        user_id: 17
                    }]
                );
                Err("synthetic transport detail")
            }),
            Err(ReportError::SubmitFailed)
        );
        assert_eq!(calls, 1);
        assert!(traffic
            .capture(&[sample(9001, 17, 100, 200)])
            .unwrap()
            .data
            .is_empty());
        assert_eq!(
            traffic.capture(&[sample(9001, 17, 110, 202)]).unwrap().data,
            vec![TrafficRow {
                u: 10,
                d: 2,
                user_id: 17
            }]
        );
    }

    #[test]
    fn invalid_snapshot_does_not_partially_advance_baselines() {
        let mut traffic = PlainTraffic::new();
        traffic.capture(&[sample(9001, 17, 10, 20)]).unwrap();
        assert_eq!(
            traffic.capture(&[sample(9001, 17, 20, 30), sample(9001, 17, 20, 30)]),
            Err(SnapshotError::DuplicatePort)
        );
        assert_eq!(
            traffic.capture(&[sample(9001, 17, 20, 30)]).unwrap().data,
            vec![TrafficRow {
                u: 10,
                d: 10,
                user_id: 17
            }]
        );
    }

    #[test]
    fn ownership_changes_are_rejected_until_exact_port_is_stopped() {
        let mut traffic = PlainTraffic::new();
        traffic.capture(&[sample(9001, 17, 0, 0)]).unwrap();
        assert_eq!(
            traffic.capture(&[sample(9001, 18, 20, 30)]),
            Err(SnapshotError::BindingChanged)
        );
        assert_eq!(
            traffic.forget_stopped_port(9001, 18),
            Err(SnapshotError::BindingChanged)
        );
        traffic.forget_stopped_port(9001, 17).unwrap();
        assert_eq!(
            traffic.capture(&[sample(9001, 18, 20, 30)]).unwrap().data,
            vec![TrafficRow {
                u: 20,
                d: 30,
                user_id: 18
            }]
        );
    }

    #[test]
    fn preserves_input_order_duplicate_users_and_ordinary_reset_semantics() {
        let mut traffic = PlainTraffic::new();
        let request = traffic
            .capture(&[sample(9002, 17, 1, 2), sample(9001, 17, 10, 20)])
            .unwrap();
        assert_eq!(
            request.data,
            vec![
                TrafficRow {
                    u: 1,
                    d: 2,
                    user_id: 17
                },
                TrafficRow {
                    u: 10,
                    d: 20,
                    user_id: 17
                }
            ]
        );
        // Upstream skips a lower total; it does not silently treat it as a new relay.
        assert!(traffic
            .capture(&[sample(9001, 17, 1, 2)])
            .unwrap()
            .data
            .is_empty());
        // If one direction regresses but total increases, upstream adds the full sample.
        assert_eq!(
            traffic.capture(&[sample(9001, 17, 5, 40)]).unwrap().data,
            vec![TrafficRow {
                u: 5,
                d: 40,
                user_id: 17
            }]
        );
        assert!(traffic
            .capture(&[sample(9001, 17, 15, 60)])
            .unwrap()
            .data
            .is_empty());
    }

    #[test]
    fn checked_accumulation_fails_before_any_state_commit() {
        let mut traffic = PlainTraffic::new();
        traffic
            .capture(&[sample(9001, 17, 6_000_000_000_000_000_000, 0)])
            .unwrap();
        // Each raw direction fits BIGINT. Upstream reset arithmetic can still
        // accumulate an internal baseline larger than one raw direction.
        traffic
            .capture(&[sample(
                9001,
                17,
                5_000_000_000_000_000_000,
                2_000_000_000_000_000_000,
            )])
            .unwrap();
        let before = traffic.baselines.clone();
        // A later invalid row is rejected before the earlier row reaches the
        // checked-add path; validation precedes all baseline arithmetic.
        assert_eq!(
            traffic.capture(&[
                sample(
                    9001,
                    17,
                    9_000_000_000_000_000_000,
                    5_000_000_000_000_000_000
                ),
                sample(9003, 19, MAX_COUNTER + 1, 0),
            ]),
            Err(SnapshotError::InvalidCounter)
        );
        assert_eq!(traffic.baselines, before);
        assert_eq!(
            traffic.capture(&[
                sample(9002, 18, 1, 2),
                sample(
                    9001,
                    17,
                    9_000_000_000_000_000_000,
                    5_000_000_000_000_000_000
                ),
            ]),
            Err(SnapshotError::CounterOverflow)
        );
        assert_eq!(traffic.baselines, before);
    }

    #[test]
    fn capture_accepts_database_numeric_boundaries() {
        let mut traffic = PlainTraffic::new();
        let request = traffic
            .capture(&[
                sample(9001, 1, 0, 0),
                sample(9002, MAX_USER_ID, MAX_COUNTER, MAX_COUNTER),
            ])
            .unwrap();
        assert_eq!(
            request.data,
            vec![TrafficRow {
                u: MAX_COUNTER,
                d: MAX_COUNTER,
                user_id: MAX_USER_ID,
            }]
        );
        assert!(request.to_json().is_ok());
        assert_eq!(traffic.baselines.get(&9001).unwrap().user_id, 1);
    }

    #[test]
    fn numeric_validation_is_atomic_and_prevents_submission() {
        for (invalid, expected) in [
            (
                sample(9003, 19, MAX_COUNTER + 1, 0),
                SnapshotError::InvalidCounter,
            ),
            (
                sample(9003, 19, 0, MAX_COUNTER + 1),
                SnapshotError::InvalidCounter,
            ),
            (sample(9003, 0, 0, 0), SnapshotError::InvalidUserId),
            (
                sample(9003, MAX_USER_ID + 1, 0, 0),
                SnapshotError::InvalidUserId,
            ),
        ] {
            let mut traffic = PlainTraffic::new();
            traffic.capture(&[sample(9001, 17, 10, 20)]).unwrap();
            let before = traffic.baselines.clone();
            let mut calls = 0;
            let result = traffic.report_once(
                &[sample(9001, 17, 20, 30), sample(9002, 18, 0, 0), invalid],
                |_| {
                    calls += 1;
                    Ok::<(), ()>(())
                },
            );
            assert_eq!(result, Err(ReportError::Snapshot(expected)));
            assert_eq!(calls, 0);
            assert_eq!(traffic.baselines, before);
            assert_eq!(
                traffic.capture(&[sample(9001, 17, 20, 30)]).unwrap().data,
                vec![TrafficRow {
                    u: 10,
                    d: 10,
                    user_id: 17
                }]
            );
        }
    }
}
