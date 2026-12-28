use super::*;

#[test]
fn windows_are_monotonic_atomic_and_empty_flushes_advance_the_boundary() {
    let diagnostics = UdpDiagnostics::default();
    diagnostics.record(
        UdpStage::TargetSend,
        UdpOutcome::Accepted,
        UdpReason::None,
        1,
        0,
    );
    diagnostics.record(
        UdpStage::TargetSend,
        UdpOutcome::Accepted,
        UdpReason::None,
        1,
        9,
    );
    let first = diagnostics.take();
    assert_eq!(first.len(), 1);
    assert_eq!(
        (
            first[0].counters.events,
            first[0].counters.packets,
            first[0].counters.bytes
        ),
        (2, 2, 9)
    );
    assert_eq!(first[0].start_ns, 0);
    assert!(first[0].end_ns >= first[0].start_ns);
    assert!(diagnostics.take().is_empty());
    let empty_end = diagnostics
        .state
        .lock()
        .unwrap()
        .started
        .duration_since(diagnostics.origin)
        .as_nanos();
    diagnostics.record(
        UdpStage::NativeReceive,
        UdpOutcome::Observed,
        UdpReason::None,
        1,
        12,
    );
    let second = diagnostics.take();
    assert_eq!(second[0].start_ns, empty_end);
    assert!(second[0].start_ns >= first[0].end_ns);
    assert!(second[0].end_ns >= second[0].start_ns);
}

#[test]
fn counter_saturation_does_not_keep_extending_packets_or_bytes() {
    let mut counters = Counters {
        events: u64::MAX - 1,
        ..Counters::default()
    };
    counters.record(u64::MAX, u64::MAX);
    counters.record(3, 4);
    assert_eq!(counters.events, u64::MAX);
    assert_eq!(counters.packets, u128::from(u64::MAX));
    assert_eq!(counters.bytes, u128::from(u64::MAX));
    assert!(counters.saturated);
}

#[test]
fn categories_are_bounded_and_overflow_is_never_labelled_as_a_specific_drop() {
    let diagnostics = UdpDiagnostics::default();
    let stages = [
        UdpStage::NativeReceive,
        UdpStage::NativeProxy,
        UdpStage::NativeDecode,
        UdpStage::NativeIngress,
        UdpStage::TargetSend,
        UdpStage::TargetReceive,
        UdpStage::ResponseQueue,
        UdpStage::NativeSend,
    ];
    let outcomes = [
        UdpOutcome::Observed,
        UdpOutcome::Accepted,
        UdpOutcome::Dropped,
        UdpOutcome::Cancelled,
        UdpOutcome::Error,
        UdpOutcome::Closed,
    ];
    let reasons = [
        UdpReason::None,
        UdpReason::QueueFull,
        UdpReason::QueueClosed,
        UdpReason::Capacity,
        UdpReason::Cancelled,
        UdpReason::Io(ErrorKind::Other),
    ];
    for stage in stages {
        for outcome in outcomes {
            for reason in reasons {
                diagnostics.record(stage, outcome, reason, 1, 7);
            }
        }
    }
    let rows = diagnostics.take();
    assert_eq!(rows.len(), MAX_CATEGORIES);
    let overflow = rows.last().unwrap();
    assert_eq!(
        overflow.category,
        (
            UdpStage::Diagnostics,
            UdpOutcome::Error,
            UdpReason::Overflow
        )
    );
    assert_eq!(
        rows.iter().map(|row| row.counters.packets).sum::<u128>(),
        288
    );
    assert_eq!(
        rows.iter().map(|row| row.counters.bytes).sum::<u128>(),
        288 * 7
    );
    assert!(overflow.to_string().contains("bytes_kind=mixed"));
}

#[test]
fn fixed_labels_do_not_expose_original_errors_or_claim_delivery() {
    let error = TransportError::from(std::io::Error::new(
        ErrorKind::Other,
        "private-fixture-token-and-endpoint",
    ));
    let diagnostics = UdpDiagnostics::default();
    diagnostics.record(
        UdpStage::TargetSend,
        UdpOutcome::Dropped,
        UdpReason::from_error(&error),
        1,
        8,
    );
    let line = diagnostics.take()[0].to_string();
    assert!(line.contains("scope=node"));
    assert!(line.contains("reason=io_Other"));
    assert!(line.contains("packets=1 bytes=8 bytes_kind=payload"));
    assert!(!line.contains("private-fixture"));
    assert!(!line.contains("delivered"));
    assert_eq!(
        UdpReason::from_error(&TransportError::Network(RuntimeNetError::Cancelled)).discarded(),
        UdpOutcome::Cancelled
    );
    assert_eq!(
        UdpReason::from_error(&TransportError::Network(RuntimeNetError::DnsFailed)),
        UdpReason::DnsFailed
    );
    assert_eq!(
        UdpReason::from_error(&TransportError::Io(ErrorKind::PermissionDenied)),
        UdpReason::Io(ErrorKind::PermissionDenied)
    );
    assert_eq!(UdpReason::Io(ErrorKind::Other).ended(), UdpOutcome::Error);
    assert_eq!(UdpReason::Idle.ended(), UdpOutcome::Closed);
}

#[test]
fn concurrent_recording_and_flushing_preserve_exact_totals() {
    let diagnostics = UdpDiagnostics::default();
    let mut packets = 0;
    let mut bytes = 0;
    std::thread::scope(|scope| {
        let writers: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    for _ in 0..1000 {
                        diagnostics.record(
                            UdpStage::TargetSend,
                            UdpOutcome::Accepted,
                            UdpReason::None,
                            1,
                            3,
                        );
                    }
                })
            })
            .collect();
        while writers.iter().any(|writer| !writer.is_finished()) {
            for row in diagnostics.take() {
                packets += row.counters.packets;
                bytes += row.counters.bytes;
            }
            std::thread::yield_now();
        }
        for writer in writers {
            writer.join().unwrap();
        }
    });
    for row in diagnostics.take() {
        packets += row.counters.packets;
        bytes += row.counters.bytes;
    }
    assert_eq!((packets, bytes), (4000, 12000));
}
