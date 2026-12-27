use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use jz_node_runtime_host::{health_check, RuntimeConfig};
use jz_runtime_command::{
    configure_with_options, identity_output, initialize_dns, parse_args, Command,
};
use jz_runtime_daemon::{DriverFuture, TransportDriver};
use jz_runtime_transport::{ListenerView, Services};
use jz_runtime_udp::UdpFactory;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

struct Driver(Arc<UdpFactory>);
impl TransportDriver for Driver {
    fn tcp(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        view: Arc<ListenerView>,
        services: Arc<Services>,
    ) -> DriverFuture {
        let factory = self.0.clone();
        Box::pin(async move {
            jz_runtime_tcp::run_connection(stream, peer, view, services, factory).await
        })
    }
    fn udp(
        &self,
        socket: Arc<UdpSocket>,
        views: watch::Receiver<Arc<ListenerView>>,
        services: Arc<Services>,
        cancel: CancellationToken,
    ) -> DriverFuture {
        let factory = self.0.clone();
        Box::pin(async move {
            jz_runtime_udp::run_listener(socket, views, services, factory, cancel).await
        })
    }
}

fn failure(stage: &'static str, error: impl std::fmt::Display) -> ExitCode {
    eprintln!("event=command_failed stage={stage} reason={error}");
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    let command = match parse_args(&std::env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(command) => command,
        Err(error) => return failure("arguments", error),
    };
    match &command {
        Command::Help => {
            println!("JZ Speed Cloud Rust Node\nUsage: jz-node run|check|health|identity|configure|dns-init --config FILE\n       jz-node --version\n       jz-node --help\nconfigure: reads WEBAPI_URL, WEBAPI_TOKEN and NODE_ID from three stdin lines.\nOptional configure flags after --config FILE: --bind-ipv4 IP --bind-ipv6 IP|off --proxy-protocol off|auto|required (default: auto) --outbound-preference ipv4|ipv6 (default: ipv4; the other family remains a sequential fallback).\ndns-init: creates a private DNS.toml next to FILE if absent; validates existing files without replacement. Reads no stdin.\ncheck: validates the current API configuration without binding proxy ports.\nhealth: returns local aggregate state; exit 0 requires ready and not stopping.\nidentity: prints node ID and site SHA256 only.\nProduction runtime and private configuration creation require Linux.");
            return ExitCode::SUCCESS;
        }
        Command::Version => {
            println!("JZ-Speed-Cloud-Node/{}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Command::Configure(path, options) => {
            return match configure_with_options(path, std::io::stdin().lock(), options) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => failure("configure", error),
            };
        }
        Command::Identity(path) => {
            return match RuntimeConfig::load_base(path) {
                Ok(config) => {
                    print!("{}", identity_output(&config));
                    ExitCode::SUCCESS
                }
                Err(error) => failure("identity", error),
            };
        }
        Command::DnsInit(path) => {
            return match initialize_dns(path) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => failure("dns_init", error),
            };
        }
        _ => {}
    }
    if !cfg!(target_os = "linux") {
        return failure("platform", "runtime_platform_unsupported");
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => return failure("runtime", "runtime_initialization_failed"),
    };
    let result = runtime.block_on(execute(command));
    // OS DNS can occupy a blocking resolver thread after cancellation. Do not
    // keep the process alive waiting for its uninterruptible libc resolver.
    runtime.shutdown_timeout(Duration::from_millis(250));
    result
}

async fn execute(command: Command) -> ExitCode {
    let path = match &command {
        Command::Run(path) | Command::Check(path) | Command::Health(path) => path,
        _ => return failure("command", "runtime_command_state_invalid"),
    };
    let loaded = if matches!(command, Command::Health(_)) {
        RuntimeConfig::load_base(path)
    } else {
        RuntimeConfig::load(path)
    };
    let config = match loaded {
        Ok(config) => config,
        Err(error) => return failure("configuration", error),
    };
    if matches!(command, Command::Health(_)) {
        return match health_check(config.control_socket()).await {
            Ok(snapshot) => match serde_json::to_string(&snapshot) {
                Ok(json) => {
                    println!("{json}");
                    if snapshot.ready && !snapshot.shutting_down {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(_) => failure("health", "runtime_health_encoding_failed"),
            },
            Err(error) => failure("health", error),
        };
    }
    let cancel = CancellationToken::new();
    let signals = match listen_for_stop(cancel.clone()) {
        Ok(signals) => signals,
        Err(_) => return failure("signals", "runtime_signal_registration_failed"),
    };
    let result = match command {
        Command::Run(_) => {
            jz_runtime_daemon::run(
                config,
                Arc::new(Driver(Arc::new(UdpFactory::new()))),
                cancel,
            )
            .await
        }
        Command::Check(_) => jz_runtime_daemon::check(&config, &cancel).await,
        _ => unreachable!(),
    };
    signals.abort();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => failure("operation", error),
    }
}

#[cfg(unix)]
fn listen_for_stop(cancel: CancellationToken) -> std::io::Result<tokio::task::JoinHandle<()>> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(tokio::spawn(async move {
        tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {} }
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
