use jz_runtime_transport::TcpDiagnostics;

pub(super) enum Action {
    Start,
    Stop,
    Disabled,
}

#[derive(Default)]
pub(super) struct Signals {
    #[cfg(unix)]
    start: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    stop: Option<tokio::signal::unix::Signal>,
}

impl Signals {
    pub fn register() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            if let (Ok(start), Ok(stop)) = (
                signal(SignalKind::user_defined1()),
                signal(SignalKind::user_defined2()),
            ) {
                return Self {
                    start: Some(start),
                    stop: Some(stop),
                };
            }
        }
        disabled();
        Self::default()
    }

    pub async fn recv(&mut self) -> Action {
        #[cfg(unix)]
        if let (Some(start), Some(stop)) = (&mut self.start, &mut self.stop) {
            let action = tokio::select! {
                result = start.recv() => result.map(|()| Action::Start),
                result = stop.recv() => result.map(|()| Action::Stop),
            };
            if let Some(action) = action {
                return action;
            }
            self.start = None;
            self.stop = None;
            return Action::Disabled;
        }
        std::future::pending().await
    }
}

pub(super) fn disabled() {
    eprintln!("event=tcp_diagnostic action=disabled generation=0 reason=signal_registration window_seconds=600 admitted=0 admission_omitted=0 output_truncated_sessions=0 output_bytes_before=0");
}

pub(super) fn flush(diagnostics: &TcpDiagnostics) {
    for line in diagnostics.take() {
        eprintln!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn disabled_signal_stream_remains_pending_instead_of_spinning() {
        let mut signals = Signals::default();
        assert!(tokio::time::timeout(Duration::from_secs(1), signals.recv())
            .await
            .is_err());
    }
}
