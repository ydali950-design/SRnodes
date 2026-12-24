use std::ffi::OsStr;
use std::future::Future;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use jz_node_api::NodeApi;
use jz_node_control::NodeConfig;
use tokio_util::sync::CancellationToken;

const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(250);

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(OsStr::new("check-api")) || args.next().is_some() {
        eprintln!("Usage: jz-node-api check-api\nReads WEBAPI_URL, WEBAPI_TOKEN, NODE_ID from the environment. Checks ping only; does not start a proxy.");
        return ExitCode::from(2);
    }
    run_with_runtime(check_api())
}

fn run_with_runtime(operation: impl Future<Output = ExitCode>) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("stage=runtime_init reason=runtime_initialization_failed");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(operation);
    // System getaddrinfo runs in spawn_blocking and cannot be aborted after it
    // starts. The diagnostic process must not wait indefinitely in Runtime::drop
    // after its request has already timed out or been cancelled.
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
    result
}

async fn check_api() -> ExitCode {
    let config = match NodeConfig::from_env() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("stage=config reason={error}");
            return ExitCode::FAILURE;
        }
    };
    let api = match NodeApi::new(&config) {
        Ok(api) => api,
        Err(error) => {
            eprintln!("stage=api_init reason={error}");
            return ExitCode::FAILURE;
        }
    };
    let cancel = CancellationToken::new();
    let signals = match listen_for_stop(cancel.clone()) {
        Ok(signals) => signals,
        Err(_) => {
            eprintln!("stage=signal_init reason=signal_handler_initialization_failed");
            return ExitCode::FAILURE;
        }
    };
    let started = Instant::now();
    let result = api.ping(&cancel).await;
    signals.abort();
    match result {
        Ok(()) => {
            println!(
                "stage=api_ping result=ok elapsed_ms={}",
                started.elapsed().as_millis()
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!(
                "stage=api_ping result=failed elapsed_ms={} reason={error}",
                started.elapsed().as_millis()
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
fn listen_for_stop(cancel: CancellationToken) -> std::io::Result<tokio::task::JoinHandle<()>> {
    use tokio::signal::unix::{signal, SignalKind};
    // Register both handlers before any request can reach a server.
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(tokio::spawn(async move {
        tokio::select! { _ = interrupt.recv() => {}, _ = terminate.recv() => {} }
        cancel.cancel();
    }))
}

#[cfg(not(unix))]
fn listen_for_stop(cancel: CancellationToken) -> std::io::Result<tokio::task::JoinHandle<()>> {
    Ok(tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        cancel.cancel();
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_shutdown_does_not_wait_for_an_active_blocking_resolver_task() {
        let started = Instant::now();
        let result = run_with_runtime(async {
            let (ready, observed) = tokio::sync::oneshot::channel();
            tokio::task::spawn_blocking(move || {
                ready.send(()).unwrap();
                std::thread::sleep(Duration::from_secs(5));
            });
            // The blocking work has actually started; aborting a queued task
            // would not exercise the resolver shutdown behavior.
            observed.await.unwrap();
            ExitCode::SUCCESS
        });
        assert_eq!(result, ExitCode::SUCCESS);
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
