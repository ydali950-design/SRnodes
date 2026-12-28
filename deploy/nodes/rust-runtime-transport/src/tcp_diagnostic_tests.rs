use super::*;

fn value(line: &str, key: &str) -> u64 {
    line.split_ascii_whitespace()
        .find_map(|part| {
            let (name, value) = part.split_once('=')?;
            (name == key).then(|| value.parse().unwrap())
        })
        .unwrap()
}

fn session(lines: &[String]) -> &str {
    lines
        .iter()
        .find(|line| line.starts_with("event=tcp_session "))
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn default_off_fixed_deadline_and_repeated_start_does_not_extend() {
    let diagnostics = TcpDiagnostics::default();
    let off = diagnostics.begin();
    off.probe().client_read(19);
    assert!(diagnostics.take().is_empty());
    diagnostics.start();
    let trace = diagnostics.begin();
    trace.probe().client_read(7);
    assert!(diagnostics
        .take()
        .iter()
        .any(|line| line.contains("action=started ")));
    tokio::time::advance(Duration::from_secs(590)).await;
    diagnostics.start();
    assert!(diagnostics
        .take()
        .iter()
        .any(|line| line.contains("action=unchanged ")));
    tokio::time::advance(Duration::from_secs(10)).await;
    trace.probe().client_read(99); // The deadline applies before daemon polling.
    let lines = diagnostics.take();
    let line = session(&lines);
    assert_eq!(value(line, "client_read_bytes"), 7);
    assert_eq!(value(line, "elapsed_ms"), 600_000);
    assert!(line.contains("phase=end reason=window_expired "));
    assert!(lines.iter().any(|line| line.contains("action=expired ")));
    assert!(diagnostics.begin().0.is_none());
    assert!(diagnostics.take().is_empty());
}

#[tokio::test(start_paused = true)]
async fn stop_freezes_spans_and_old_generation_cannot_contaminate_restart() {
    let diagnostics = TcpDiagnostics::default();
    diagnostics.start();
    let old = diagnostics.begin();
    let old_weak = old.0.as_ref().unwrap().clone();
    old.probe().write_pending(TcpWriteSide::Client);
    tokio::time::advance(Duration::from_millis(15)).await;
    diagnostics.stop();
    tokio::time::advance(Duration::from_secs(3)).await;
    old.probe().write_ready(TcpWriteSide::Client, 9);
    let lines = diagnostics.take();
    assert_eq!(value(session(&lines), "client_write_pending_ms"), 15);
    assert_eq!(value(session(&lines), "client_write_bytes"), 0);
    assert_eq!(old_weak.strong_count(), 0);
    assert!(old_weak.upgrade().is_none());
    diagnostics.start();
    let new = diagnostics.begin();
    old.probe().target_read(90);
    old.finish(&Ok(()));
    new.probe().target_read(11);
    let lines = diagnostics.take();
    assert_eq!(value(session(&lines), "generation"), 2);
    assert_eq!(value(session(&lines), "target_read_bytes"), 11);
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("event=tcp_session "))
            .count(),
        1
    );
}

#[tokio::test(start_paused = true)]
async fn spans_are_cumulative_not_restarted_by_samples_and_freeze_at_end() {
    let diagnostics = TcpDiagnostics::default();
    diagnostics.start();
    let trace = diagnostics.begin();
    let probe = trace.probe();
    probe.flow(100, 200, true, true);
    probe.rate_pending(true, true);
    probe.rate_pending(false, true);
    probe.write_pending(TcpWriteSide::Target);
    tokio::time::advance(Duration::from_millis(400)).await;
    let lines = diagnostics.take();
    assert_eq!(value(session(&lines), "upload_gate_ms"), 400);
    probe.flow(30, 80, true, false);
    probe.rate_pending(true, false);
    probe.write_pending(TcpWriteSide::Target); // Re-poll must not restart timing.
    tokio::time::advance(Duration::from_millis(250)).await;
    probe.write_ready(TcpWriteSide::Target, 30);
    probe.client_read(0);
    probe.target_read(0);
    trace.finish(&Err(TransportError::Cancelled));
    tokio::time::advance(Duration::from_secs(10)).await;
    let lines = diagnostics.take();
    let line = session(&lines);
    assert_eq!(value(line, "upload_queue_peak_bytes"), 100);
    assert_eq!(value(line, "download_queue_peak_bytes"), 200);
    assert_eq!(value(line, "upload_gate_ms"), 650);
    assert_eq!(value(line, "download_gate_ms"), 400);
    assert_eq!(value(line, "upload_rate_pending_ms"), 400);
    assert_eq!(value(line, "download_rate_pending_ms"), 650);
    assert_eq!(value(line, "target_write_pending_ms"), 650);
    assert_eq!(value(line, "target_write_bytes"), 30);
    assert_eq!(value(line, "client_eof"), 1);
    assert_eq!(value(line, "target_eof"), 1);
    assert!(line.contains("phase=end reason=cancelled "));
    assert!(diagnostics.take().is_empty());
}

#[tokio::test]
async fn retained_and_total_limits_reject_new_samples_without_stopping_existing() {
    let diagnostics = TcpDiagnostics::default();
    diagnostics.start();
    let traces: Vec<_> = (0..MAX_RETAINED).map(|_| diagnostics.begin()).collect();
    assert!(traces.iter().all(|trace| trace.0.is_some()));
    for _ in 0..3 {
        assert!(diagnostics.begin().0.is_none());
    }
    traces[0].probe().target_read(17);
    let lines = diagnostics.take();
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("reason=retained_limit "))
            .count(),
        1
    );
    assert_eq!(value(session(&lines), "target_read_bytes"), 17);
    assert!(diagnostics.begin().0.is_none());
    assert!(!diagnostics
        .take()
        .iter()
        .any(|line| line.contains("reason=retained_limit ")));
    drop(traces);
    let lines = diagnostics.take();
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("phase=end "))
            .count(),
        MAX_RETAINED
    );
    for _ in MAX_RETAINED as u64..MAX_SESSIONS {
        let trace = diagnostics.begin();
        assert!(trace.0.is_some());
        trace.finish(&Ok(()));
        diagnostics.take();
    }
    assert!(diagnostics.begin().0.is_none());
    let lines = diagnostics.take();
    let control = lines
        .iter()
        .find(|line| line.contains("reason=session_limit "))
        .unwrap();
    assert_eq!(value(control, "admitted"), MAX_SESSIONS);
    assert_eq!(value(control, "admission_omitted"), 5);
    assert!(diagnostics
        .0
        .lock()
        .unwrap()
        .window
        .as_ref()
        .unwrap()
        .switch
        .enabled
        .load(Ordering::Relaxed));
}

#[tokio::test]
async fn exact_byte_budget_reserves_terminal_line_and_counts_controls() {
    let diagnostics = TcpDiagnostics::default();
    diagnostics.start();
    let trace = diagnostics.begin();
    let first = diagnostics.take();
    let actual = first.iter().map(|line| line.len() + 1).sum::<usize>();
    assert_eq!(
        diagnostics
            .0
            .lock()
            .unwrap()
            .window
            .as_ref()
            .unwrap()
            .emitted,
        actual
    );
    let before = MAX_OUTPUT - CONTROL_RESERVE - 1;
    diagnostics
        .0
        .lock()
        .unwrap()
        .window
        .as_mut()
        .unwrap()
        .emitted = before;
    trace.probe().client_read(1);
    let lines = diagnostics.take();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("action=limit "));
    assert!(lines[0].contains("reason=output_limit "));
    assert_eq!(value(&lines[0], "output_truncated_sessions"), 1);
    assert_eq!(value(&lines[0], "admission_omitted"), 0);
    assert_eq!(value(&lines[0], "output_bytes_before"), before as u64);
    assert!(before + lines[0].len() < MAX_OUTPUT);
    assert!(diagnostics.begin().0.is_none());
    assert!(diagnostics.take().is_empty());
}

#[tokio::test]
async fn output_uses_only_fixed_labels_and_numeric_values() {
    let diagnostics = TcpDiagnostics::default();
    diagnostics.start();
    let trace = diagnostics.begin();
    trace.finish(&Err(TransportError::Io(
        std::io::ErrorKind::PermissionDenied,
    )));
    diagnostics.stop();
    let text = diagnostics.take().join("\n");
    assert!(text.contains("phase=end reason=io "));
    assert!(!text.contains("PermissionDenied"));
    assert!(!text.contains("127.0.0.1"));
    assert!(text.bytes().all(|byte| byte.is_ascii_lowercase()
        || byte.is_ascii_digit()
        || b"_= \n".contains(&byte)));
}

#[test]
fn contended_sample_uses_the_same_boundary_for_elapsed_time_and_metrics() {
    let diagnostics = Arc::new(TcpDiagnostics::default());
    diagnostics.start();
    let trace = diagnostics.begin();
    trace.probe().flow(10, 0, true, false);
    let record = trace.0.as_ref().unwrap().upgrade().unwrap();
    let mut metrics = record.metrics.lock().unwrap();
    let sampler = {
        let diagnostics = diagnostics.clone();
        std::thread::spawn(move || diagnostics.take())
    };
    // Two strong owners exist before take: the registry and this test. Its
    // third owner is cloned only after take has captured the registry time.
    // Holding the metrics lock keeps that sampler blocked at this boundary.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while Arc::strong_count(&record) < 3 {
        assert!(
            std::time::Instant::now() < deadline,
            "sampler did not reach the session lock"
        );
        std::thread::yield_now();
    }
    std::thread::sleep(Duration::from_millis(20));
    let updated_at = Instant::now();
    metrics.upload_gate.set(false, updated_at);
    metrics.client_read = 17;
    metrics.changed = true;
    let gate_ms = metrics.upload_gate.milliseconds(updated_at);
    let updated_elapsed_ms = updated_at.duration_since(record.started).as_millis() as u64;
    drop(metrics);
    let lines = sampler.join().unwrap();
    let line = session(&lines);
    assert!(line.contains("phase=progress reason=none "));
    assert_eq!(value(line, "client_read_bytes"), 17);
    assert_eq!(value(line, "upload_gate_ms"), gate_ms);
    assert!(value(line, "elapsed_ms") >= updated_elapsed_ms);
    assert!(value(line, "upload_gate_ms") <= value(line, "elapsed_ms"));
}
