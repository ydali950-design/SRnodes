//! Opt-in, bounded relay evidence. No address, account, codec or payload is held.
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use jz_runtime_net::RuntimeNetError;
use tokio::time::Instant;

use crate::TransportError;

const WINDOW: Duration = Duration::from_secs(600);
const MAX_RETAINED: usize = 256;
const MAX_SESSIONS: u64 = 4096;
const MAX_OUTPUT: usize = 16 * 1024 * 1024;
// A terminal control record is emitted even when ordinary output is exhausted.
const CONTROL_RESERVE: usize = 1024;

#[derive(Default)]
pub struct TcpDiagnostics(Mutex<State>);

#[derive(Default)]
struct State {
    generation: u64,
    window: Option<Window>,
}

struct Switch {
    enabled: AtomicBool,
    deadline: Instant,
}

struct Window {
    generation: u64,
    switch: Arc<Switch>,
    sessions: BTreeMap<u64, Arc<Session>>,
    admitted: u64,
    admission_omitted: u64,
    output_truncated_sessions: usize,
    emitted: usize,
    started: bool,
    unchanged: bool,
    retained_notice: bool,
    session_notice: bool,
    retained_reported: bool,
    session_reported: bool,
    stopped: Option<(&'static str, &'static str, Instant)>,
}

struct Session {
    switch: Arc<Switch>,
    started: Instant,
    // Old long-lived connections retain only Weak control blocks after a
    // window closes. The statistics allocation is freed with the registry.
    metrics: Mutex<Box<Metrics>>,
}

#[derive(Clone, Default)]
struct Span {
    since: Option<Instant>,
    total: Duration,
}

impl Span {
    fn set(&mut self, active: bool, now: Instant) {
        match (active, self.since) {
            (true, None) => self.since = Some(now),
            (false, Some(since)) => {
                self.total = self
                    .total
                    .saturating_add(now.saturating_duration_since(since));
                self.since = None;
            }
            _ => {}
        }
    }
    fn milliseconds(&self, now: Instant) -> u64 {
        let value = self.total.saturating_add(
            self.since
                .map_or(Duration::ZERO, |since| now.saturating_duration_since(since)),
        );
        value.as_millis().min(u128::from(u64::MAX)) as u64
    }
}

#[derive(Clone, Default)]
struct Metrics {
    client_read: u64,
    target_write: u64,
    target_read: u64,
    client_write: u64,
    upload_peak: usize,
    download_peak: usize,
    upload_gate: Span,
    download_gate: Span,
    upload_rate: Span,
    download_rate: Span,
    target_pending: Span,
    client_pending: Span,
    client_eof: bool,
    target_eof: bool,
    ended: Option<(&'static str, Instant)>,
    changed: bool,
}

impl Metrics {
    fn pending(&self) -> bool {
        [
            &self.upload_gate,
            &self.download_gate,
            &self.upload_rate,
            &self.download_rate,
            &self.target_pending,
            &self.client_pending,
        ]
        .iter()
        .any(|span| span.since.is_some())
    }
    fn finish(&mut self, reason: &'static str, now: Instant) {
        if self.ended.is_none() {
            for span in [
                &mut self.upload_gate,
                &mut self.download_gate,
                &mut self.upload_rate,
                &mut self.download_rate,
                &mut self.target_pending,
                &mut self.client_pending,
            ] {
                span.set(false, now);
            }
            self.ended = Some((reason, now));
            self.changed = true;
        }
    }
}

/// One owner lives outside the cancellation guard. Dropping the relay future
/// cannot lose its final cancellation result or leave an unbounded registry.
#[derive(Default)]
pub struct TcpTrace(Option<Weak<Session>>);

#[derive(Clone, Default)]
pub struct TcpProbe(Option<Weak<Session>>);

#[derive(Clone, Copy)]
pub enum TcpWriteSide {
    Client,
    Target,
}

impl TcpTrace {
    pub fn probe(&self) -> TcpProbe {
        TcpProbe(self.0.clone())
    }
    pub fn finish(&self, result: &Result<(), TransportError>) {
        self.probe().finish(match result {
            Ok(()) => "completed",
            Err(error) => match error.root_cause() {
                TransportError::Cancelled | TransportError::Network(RuntimeNetError::Cancelled) => {
                    "cancelled"
                }
                TransportError::Timeout | TransportError::Network(RuntimeNetError::Timeout) => {
                    "timeout"
                }
                TransportError::Io(_) => "io",
                TransportError::Network(_) => "network",
                TransportError::Codec(_) => "codec",
                TransportError::Identity => "identity",
                TransportError::Policy => "policy",
                TransportError::AuditDenied => "audit",
                TransportError::Limit => "limit",
                TransportError::Header => "header",
                TransportError::State => "state",
                TransportError::EmptyInput => "empty",
                TransportError::Located { .. } => unreachable!("root cause is not located"),
            },
        });
    }
}

impl Drop for TcpTrace {
    fn drop(&mut self) {
        self.probe().finish("dropped");
    }
}

impl TcpProbe {
    fn update(&self, operation: impl FnOnce(&mut Metrics, Instant)) {
        let Some(session) = self.0.as_ref().and_then(Weak::upgrade) else {
            return;
        };
        if !session.switch.enabled.load(Ordering::Relaxed) {
            return;
        }
        let Ok(mut metrics) = session.metrics.lock() else {
            return;
        };
        let now = Instant::now();
        if now < session.switch.deadline
            && metrics.ended.is_none()
            && session.switch.enabled.load(Ordering::Relaxed)
        {
            operation(&mut metrics, now);
        }
    }
    fn finish(&self, reason: &'static str) {
        self.update(|metrics, now| metrics.finish(reason, now));
    }
    pub fn client_read(&self, size: usize) {
        self.update(|metrics, _| {
            metrics.client_read = metrics.client_read.saturating_add(size as u64);
            metrics.client_eof |= size == 0;
            metrics.changed = true;
        });
    }
    pub fn target_read(&self, size: usize) {
        self.update(|metrics, _| {
            metrics.target_read = metrics.target_read.saturating_add(size as u64);
            metrics.target_eof |= size == 0;
            metrics.changed = true;
        });
    }
    pub fn write_pending(&self, side: TcpWriteSide) {
        self.update(|metrics, now| {
            match side {
                TcpWriteSide::Client => &mut metrics.client_pending,
                TcpWriteSide::Target => &mut metrics.target_pending,
            }
            .set(true, now);
        });
    }
    pub fn write_ready(&self, side: TcpWriteSide, size: usize) {
        self.update(|metrics, now| {
            let (pending, bytes) = match side {
                TcpWriteSide::Client => (&mut metrics.client_pending, &mut metrics.client_write),
                TcpWriteSide::Target => (&mut metrics.target_pending, &mut metrics.target_write),
            };
            pending.set(false, now);
            *bytes = bytes.saturating_add(size as u64);
            metrics.changed = true;
        });
    }
    /// Starts only when the original rate future actually returns Pending.
    /// A download gate can suspend subsequent polling; its time overlaps this
    /// span and must not be added to it as a total blocking duration.
    pub fn rate_pending(&self, upload: bool, pending: bool) {
        self.update(|metrics, now| {
            let span = if upload {
                &mut metrics.upload_rate
            } else {
                &mut metrics.download_rate
            };
            metrics.changed |= span.since.is_some() != pending;
            span.set(pending, now);
        });
    }
    /// Queue sizes are remaining bytes, including a partially written front.
    pub fn flow(&self, upload: usize, download: usize, upload_gate: bool, download_gate: bool) {
        self.update(|metrics, now| {
            let previous = (metrics.upload_peak, metrics.download_peak);
            metrics.upload_peak = metrics.upload_peak.max(upload);
            metrics.download_peak = metrics.download_peak.max(download);
            metrics.changed |= previous != (metrics.upload_peak, metrics.download_peak);
            for (span, active) in [
                (&mut metrics.upload_gate, upload_gate),
                (&mut metrics.download_gate, download_gate),
            ] {
                metrics.changed |= span.since.is_some() != active;
                span.set(active, now);
            }
        });
    }
}

impl Window {
    fn stop(&mut self, action: &'static str, reason: &'static str, now: Instant) {
        if self.stopped.is_none() {
            self.stopped = Some((action, reason, now.min(self.switch.deadline)));
            self.switch.enabled.store(false, Ordering::Relaxed);
        }
    }
    fn expire(&mut self, now: Instant) {
        if now >= self.switch.deadline {
            self.stop("expired", "timeout", self.switch.deadline);
        }
    }
    fn exhaust(&mut self, now: Instant) {
        let at = self
            .stopped
            .map_or(now, |(_, _, at)| at)
            .min(self.switch.deadline);
        self.stopped = Some(("limit", "output_limit", at));
        self.switch.enabled.store(false, Ordering::Relaxed);
    }
    fn control(&self, action: &str, reason: &str) -> String {
        format!("event=tcp_diagnostic action={action} generation={} reason={reason} window_seconds=600 admitted={} admission_omitted={} output_truncated_sessions={} output_bytes_before={}",
            self.generation, self.admitted, self.admission_omitted, self.output_truncated_sessions, self.emitted)
    }
    fn emit(&mut self, line: String, result: &mut Vec<String>, reserved: bool) -> bool {
        let limit = if reserved {
            MAX_OUTPUT
        } else {
            MAX_OUTPUT - CONTROL_RESERVE
        };
        let bytes = line.len().saturating_add(1); // Exact newline written by daemon.
        if bytes > limit.saturating_sub(self.emitted) {
            return false;
        }
        self.emitted += bytes;
        result.push(line);
        true
    }
}

impl TcpDiagnostics {
    pub fn start(&self) {
        let Ok(mut state) = self.0.lock() else { return };
        // The daemon always drains after start/stop. Do not discard a previous
        // window's final records if a caller has not drained them yet.
        if let Some(window) = &mut state.window {
            window.expire(Instant::now());
            window.unchanged = true;
            return;
        }
        let Some(generation) = state.generation.checked_add(1) else {
            return;
        };
        state.generation = generation;
        state.window = Some(Window {
            generation,
            switch: Arc::new(Switch {
                enabled: AtomicBool::new(true),
                deadline: Instant::now() + WINDOW,
            }),
            sessions: BTreeMap::new(),
            admitted: 0,
            admission_omitted: 0,
            output_truncated_sessions: 0,
            emitted: 0,
            started: true,
            unchanged: false,
            retained_notice: false,
            session_notice: false,
            retained_reported: false,
            session_reported: false,
            stopped: None,
        });
    }
    pub fn stop(&self) {
        self.end("signal");
    }
    pub fn shutdown(&self) {
        self.end("shutdown");
    }
    fn end(&self, reason: &'static str) {
        if let Ok(mut state) = self.0.lock() {
            if let Some(window) = &mut state.window {
                window.expire(Instant::now());
                window.stop("stopped", reason, Instant::now());
            }
        }
    }
    pub fn begin(&self) -> TcpTrace {
        let Ok(mut state) = self.0.lock() else {
            return TcpTrace::default();
        };
        let Some(window) = &mut state.window else {
            return TcpTrace::default();
        };
        let now = Instant::now();
        window.expire(now);
        if window.stopped.is_some() {
            return TcpTrace::default();
        }
        if window.admitted >= MAX_SESSIONS || window.sessions.len() >= MAX_RETAINED {
            window.admission_omitted = window.admission_omitted.saturating_add(1);
            if window.admitted >= MAX_SESSIONS {
                window.session_notice = true;
            } else {
                window.retained_notice = true;
            }
            return TcpTrace::default();
        }
        window.admitted += 1;
        let session = Arc::new(Session {
            switch: window.switch.clone(),
            started: now,
            metrics: Mutex::new(Box::new(Metrics {
                changed: true,
                ..Metrics::default()
            })),
        });
        let trace = TcpTrace(Some(Arc::downgrade(&session)));
        window.sessions.insert(window.admitted, session.clone());
        trace
    }
    /// Called by the daemon only. Formatting and output budgeting never occur
    /// in the packet path; traffic counters use only their own session lock.
    pub fn take(&self) -> Vec<String> {
        let mut result = Vec::new();
        let Ok(mut state) = self.0.lock() else {
            return result;
        };
        let Some(window) = &mut state.window else {
            return result;
        };
        let now = Instant::now();
        window.expire(now);
        for (emit, action, reason) in [
            (std::mem::take(&mut window.started), "started", "none"),
            (std::mem::take(&mut window.unchanged), "unchanged", "none"),
            (
                window.retained_notice && !window.retained_reported,
                "limit",
                "retained_limit",
            ),
            (
                window.session_notice && !window.session_reported,
                "limit",
                "session_limit",
            ),
        ] {
            if emit && !window.emit(window.control(action, reason), &mut result, false) {
                window.exhaust(now);
            }
        }
        window.retained_reported |= window.retained_notice;
        window.session_reported |= window.session_notice;
        let sessions: Vec<_> = window
            .sessions
            .iter()
            .map(|(&id, session)| (id, session.clone()))
            .collect();
        for (id, session) in sessions {
            let (metrics, snapshot_at) = {
                let Ok(mut metrics) = session.metrics.lock() else {
                    continue;
                };
                // Clear while holding only this short lock. Updates occurring
                // during formatting set changed again and survive this drain.
                let snapshot = (**metrics).clone();
                // A busy session may update while this sampler waits for its
                // lock. Timestamp the same protected state, not the earlier
                // beginning of the whole registry drain.
                let snapshot_at = Instant::now();
                metrics.changed = false;
                (snapshot, snapshot_at)
            };
            let finish = metrics.ended.or_else(|| {
                window.stopped.map(|(_, reason, at)| {
                    (
                        match reason {
                            "timeout" => "window_expired",
                            "output_limit" => "output_limit",
                            _ => "window_stopped",
                        },
                        at,
                    )
                })
            });
            if !metrics.changed && !metrics.pending() && finish.is_none() {
                continue;
            }
            let at = finish
                .map_or(snapshot_at, |(_, at)| at)
                .min(session.switch.deadline);
            let phase = if finish.is_some() { "end" } else { "progress" };
            let reason = finish.map_or("none", |(reason, _)| reason);
            let line = format!("event=tcp_session generation={} session={id} phase={phase} reason={reason} client_read_bytes={} target_write_bytes={} target_read_bytes={} client_write_bytes={} upload_queue_peak_bytes={} download_queue_peak_bytes={} upload_gate_ms={} download_gate_ms={} upload_rate_pending_ms={} download_rate_pending_ms={} target_write_pending_ms={} client_write_pending_ms={} client_eof={} target_eof={} elapsed_ms={}",
                window.generation, metrics.client_read, metrics.target_write, metrics.target_read, metrics.client_write,
                metrics.upload_peak, metrics.download_peak, metrics.upload_gate.milliseconds(at), metrics.download_gate.milliseconds(at),
                metrics.upload_rate.milliseconds(at), metrics.download_rate.milliseconds(at), metrics.target_pending.milliseconds(at), metrics.client_pending.milliseconds(at),
                u8::from(metrics.client_eof), u8::from(metrics.target_eof), at.saturating_duration_since(session.started).as_millis());
            if !window.emit(line, &mut result, false) {
                window.output_truncated_sessions = window.sessions.len();
                window.exhaust(now);
                break;
            }
            if finish.is_some() {
                window.sessions.remove(&id);
            }
        }
        if let Some((action, reason, _)) = window.stopped {
            window.emit(window.control(action, reason), &mut result, true);
            state.window = None;
        }
        result
    }
}

#[cfg(test)]
#[path = "tcp_diagnostic_tests.rs"]
mod tests;
