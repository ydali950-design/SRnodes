use super::*;
use jz_runtime_net::RuntimeNetError;

#[test]
fn reasons_locations_and_outcomes_keep_independent_counts() {
    let diagnostics = ConnectionDiagnostics::default();
    for elapsed in [2, 7] {
        diagnostics.record(
            ConnectionStage::TcpSession,
            &TransportError::Timeout.at(
                ConnectionStage::TargetConnect,
                Duration::from_millis(elapsed),
            ),
        );
    }
    diagnostics.record(ConnectionStage::TcpSession, &TransportError::Timeout);
    diagnostics.record(ConnectionStage::TcpCapacity, &TransportError::Limit);
    diagnostics.record(
        ConnectionStage::TcpSession,
        &TransportError::EmptyInput.at(ConnectionStage::Handshake, Duration::ZERO),
    );
    diagnostics.record(ConnectionStage::TcpSession, &TransportError::Cancelled);
    diagnostics.record(
        ConnectionStage::TcpSession,
        &TransportError::Network(RuntimeNetError::Cancelled)
            .at(ConnectionStage::ProxyHeader, Duration::from_millis(3)),
    );
    let summaries: Vec<_> = diagnostics.take().iter().map(ToString::to_string).collect();
    assert_eq!(summaries.len(), 6);
    for expected in [
        "event=connection_summary stage=target_connect outcome=failure count=2 timed_count=2 elapsed_ms_total=9 elapsed_ms_max=7 reason=transport_timed_out",
        "event=connection_summary stage=tcp_session outcome=failure count=1 timed_count=0 elapsed_ms_total=0 elapsed_ms_max=0 reason=transport_timed_out",
        "event=connection_summary stage=tcp_capacity outcome=failure count=1 timed_count=0 elapsed_ms_total=0 elapsed_ms_max=0 reason=transport_limit_exceeded",
        "event=connection_summary stage=handshake outcome=closed count=1 timed_count=1 elapsed_ms_total=0 elapsed_ms_max=0 reason=transport_empty_input",
        "event=connection_summary stage=tcp_session outcome=cancelled count=1 timed_count=0 elapsed_ms_total=0 elapsed_ms_max=0 reason=transport_cancelled",
        "event=connection_summary stage=proxy_header outcome=cancelled count=1 timed_count=1 elapsed_ms_total=3 elapsed_ms_max=3 reason=runtime_operation_cancelled",
    ] {
        assert!(summaries.iter().any(|line| line == expected));
    }
    assert!(diagnostics.take().is_empty());
}

#[test]
fn bounded_categories_keep_existing_counts_and_reserve_one_overflow_line() {
    let diagnostics = ConnectionDiagnostics::default();
    for index in 0..MAX_CATEGORIES + 2 {
        // Synthetic fixed fixture labels exercise the capacity independently
        // of how many production error enum variants exist in this version.
        diagnostics.record_category(
            Category {
                stage: ConnectionStage::TcpSession,
                outcome: ConnectionOutcome::Failure,
                reason: format!("fixture_reason_{index}"),
            },
            Some(10),
        );
    }
    diagnostics.record_category(
        Category {
            stage: ConnectionStage::TcpSession,
            outcome: ConnectionOutcome::Failure,
            reason: "fixture_reason_0".into(),
        },
        Some(3),
    );
    let summaries = diagnostics.take();
    assert_eq!(summaries.len(), MAX_CATEGORIES);
    assert_eq!(summaries[0].counters.count, 2);
    assert_eq!(summaries[0].counters.elapsed_ms_total, 13);
    let overflow = summaries.last().unwrap();
    assert_eq!(overflow.to_string(), "event=connection_summary stage=diagnostics outcome=failure count=3 timed_count=0 elapsed_ms_total=0 elapsed_ms_max=0 reason=connection_diagnostics_overflow");
    assert!(diagnostics.take().is_empty());
    diagnostics.record(ConnectionStage::TcpCapacity, &TransportError::Limit);
    assert_eq!(diagnostics.take().len(), 1);
}

#[test]
fn saturation_stops_all_fields_at_the_same_event_boundary() {
    let before = u64::MAX - 1;
    let mut counters = Counters {
        count: before,
        timed_count: before,
        elapsed_ms_total: u128::from(before) * u128::from(u64::MAX),
        elapsed_ms_max: u64::MAX,
    };
    counters.record(Some(u64::MAX));
    counters.record(Some(1));
    counters.record(None);
    assert_eq!(counters.count, u64::MAX);
    assert_eq!(counters.timed_count, u64::MAX);
    assert_eq!(counters.elapsed_ms_total, u128::from(u64::MAX).pow(2));
    assert_eq!(counters.elapsed_ms_max, u64::MAX);
}

#[test]
fn instances_and_fixed_io_reasons_do_not_share_data_or_input_text() {
    let first = ConnectionDiagnostics::default();
    let second = ConnectionDiagnostics::default();
    let error = TransportError::from(std::io::Error::new(
        std::io::ErrorKind::ConnectionReset,
        "fixture-private-marker 192.0.2.44 secret.fixture.invalid",
    ));
    first.record(ConnectionStage::TcpSession, &error);
    assert!(second.take().is_empty());
    let lines: Vec<_> = first.take().iter().map(ToString::to_string).collect();
    assert_eq!(lines, ["event=connection_summary stage=tcp_session outcome=failure count=1 timed_count=0 elapsed_ms_total=0 elapsed_ms_max=0 reason=transport_io_ConnectionReset"]);
}

#[test]
fn concurrent_records_are_not_lost_or_repeated_across_snapshots() {
    let diagnostics = ConnectionDiagnostics::default();
    let start = std::sync::Barrier::new(5);
    let mut counted = 0;
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                start.wait();
                for _ in 0..1000 {
                    diagnostics.record(ConnectionStage::TcpSession, &TransportError::EmptyInput);
                }
            });
        }
        start.wait();
        for _ in 0..200 {
            counted += diagnostics
                .take()
                .iter()
                .map(|row| row.counters.count)
                .sum::<u64>();
            std::thread::yield_now();
        }
    });
    counted += diagnostics
        .take()
        .iter()
        .map(|row| row.counters.count)
        .sum::<u64>();
    assert_eq!(counted, 4000);
    assert!(diagnostics.take().is_empty());
}

#[tokio::test(start_paused = true)]
async fn periodic_tick_drains_without_a_second_connection_and_tail_is_independent() {
    let diagnostics = ConnectionDiagnostics::default();
    let mut ticks = interval();
    diagnostics.record(ConnectionStage::TcpSession, &TransportError::EmptyInput);
    let started = tokio::time::Instant::now();
    ticks.tick().await;
    assert_eq!(started.elapsed(), INTERVAL);
    assert_eq!(diagnostics.take().len(), 1);
    ticks.tick().await;
    assert_eq!(started.elapsed(), INTERVAL * 2);
    assert!(diagnostics.take().is_empty());
    // Final shutdown drain does not wait for the next five-second tick.
    diagnostics.record(ConnectionStage::TcpSession, &TransportError::Cancelled);
    assert_eq!(diagnostics.take().len(), 1);
    assert_eq!(started.elapsed(), INTERVAL * 2);
}
