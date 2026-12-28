//! Single-core daemon orchestration. Protocol drivers are injected, not duplicated.
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use jz_node_api::{AccountData, ApiError, NodeApi};
use jz_node_config::{AuditRules, ConfigError, MuTemplate, NodeSnapshot};
use jz_node_runtime_host::{
    health_check, serve_health, HealthSnapshot, HealthState, HostError, OutboundPreference,
    RuntimeConfig,
};
use jz_runtime_core::{AccountRegistry, RuntimeCoreError};
use jz_runtime_net::{AuditMatcher, DnsResolver, RuntimeNetError};
use jz_runtime_transport::{ListenerView, Services, TransportError};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

mod diagnostics;
mod manager;
mod reports;
mod tcp_diagnostic;
pub use manager::ListenerManager;

pub type DriverFuture = Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + 'static>>;
pub trait TransportDriver: Send + Sync + 'static {
    fn tcp(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        view: Arc<ListenerView>,
        services: Arc<Services>,
    ) -> DriverFuture;
    fn udp(
        &self,
        socket: Arc<UdpSocket>,
        views: watch::Receiver<Arc<ListenerView>>,
        services: Arc<Services>,
        cancel: CancellationToken,
    ) -> DriverFuture;
}

#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error("{0}")]
    Api(#[from] ApiError),
    #[error("{0}")]
    Config(#[from] ConfigError),
    #[error("{0}")]
    Host(#[from] HostError),
    #[error("{0}")]
    Core(#[from] RuntimeCoreError),
    #[error("{0}")]
    Network(#[from] RuntimeNetError),
    #[error("{0}")]
    Transport(#[from] TransportError),
    #[error("daemon_listener_task_failed")]
    ListenerTask,
    #[error("daemon_health_task_failed")]
    HealthTask,
    #[error("daemon_startup_timed_out")]
    StartupTimeout,
    #[error("daemon_shutdown_timed_out")]
    ShutdownTimeout,
    #[error("daemon_generation_exhausted")]
    Generation,
    #[error("daemon_status_unavailable")]
    Status,
}

pub(crate) fn stage_error(stage: &'static str, error: impl std::fmt::Display) {
    // Callers pass only fixed-code error enums. No URLs, keys, paths or payloads.
    eprintln!("event=runtime_error stage={stage} reason={error}");
}

async fn timed<T>(
    stage: &'static str,
    operation: impl Future<Output = Result<T, ApiError>>,
) -> Result<T, ApiError> {
    let start = Instant::now();
    let result = operation.await;
    match &result {
        Ok(_) => eprintln!(
            "event=api_complete stage={stage} elapsed_ms={} result=ok",
            start.elapsed().as_millis()
        ),
        Err(error) => eprintln!(
            "event=api_complete stage={stage} elapsed_ms={} result={error}",
            start.elapsed().as_millis()
        ),
    }
    result
}

/// GET validation only. Does not bind proxy listeners or upload counters.
pub async fn check(config: &RuntimeConfig, cancel: &CancellationToken) -> Result<(), DaemonError> {
    let api = NodeApi::new_with_ipv6_preference(
        config.core(),
        config.outbound_preference() == OutboundPreference::Ipv6,
    )?;
    let (node, users, rules) = tokio::join!(
        api.node_info(cancel),
        api.users(cancel),
        api.detect_rules(cancel)
    );
    let template = MuTemplate::new(config.mu_regex(), config.mu_suffix())?;
    let snapshot = NodeSnapshot::from_api(node?.as_value(), users?.as_value(), &template)?;
    snapshot.validate_runtime_support()?;
    let _audit = AuditMatcher::new(&AuditRules::from_api(rules?.as_value())?)?;
    manager::validate_work(&snapshot)?;
    let now = jz_runtime_transport::RuntimeClock::default()
        .now()?
        .unix_seconds;
    for listener in snapshot.listeners() {
        jz_runtime_session::ListenerSecurity::new(listener, snapshot.users(), 1, now)
            .map_err(TransportError::from)?;
    }
    Ok(())
}

struct RuntimeState {
    registry: AccountRegistry,
    manager: ListenerManager,
    node: Option<serde_json::Value>,
    revision: u64,
    last_sync: Option<Instant>,
    unsubmitted: Option<jz_node_control::TrafficRequest>,
}

struct Fetched {
    node: Result<AccountData, ApiError>,
    users: Result<AccountData, ApiError>,
    rules: Result<AccountData, ApiError>,
}

async fn fetch(api: Arc<NodeApi>, cancel: CancellationToken) -> Fetched {
    let (node, users, rules) = tokio::join!(
        timed("node_info", api.node_info(&cancel)),
        timed("users", api.users(&cancel)),
        timed("detect_rules", api.detect_rules(&cancel)),
    );
    Fetched { node, users, rules }
}

impl RuntimeState {
    async fn apply(
        &mut self,
        config: &RuntimeConfig,
        services: &Arc<Services>,
        fetched: Fetched,
    ) -> Result<(), DaemonError> {
        self.apply_values(
            config,
            services,
            fetched.node.as_ref().map(AccountData::as_value),
            fetched.users.as_ref().map(AccountData::as_value),
            fetched.rules.as_ref().map(AccountData::as_value),
        )
        .await
    }

    async fn apply_values(
        &mut self,
        config: &RuntimeConfig,
        services: &Arc<Services>,
        node: Result<&serde_json::Value, &ApiError>,
        users: Result<&serde_json::Value, &ApiError>,
        rules: Result<&serde_json::Value, &ApiError>,
    ) -> Result<(), DaemonError> {
        if self.unsubmitted.is_some() {
            return Err(DaemonError::ListenerTask);
        }
        let template = MuTemplate::new(config.mu_regex(), config.mu_suffix())?;
        let prepared = match (node, users, rules) {
            (Ok(node), Ok(users), Ok(rules)) => (|| {
                let snapshot = NodeSnapshot::from_api(node, users, &template)?;
                snapshot.validate_runtime_support()?;
                let audit = AuditMatcher::new(&AuditRules::from_api(rules)?)?;
                let plan = self.manager.prepare(snapshot, audit, config, services)?;
                Ok::<_, DaemonError>(plan)
            })(),
            _ => Err(DaemonError::Api(ApiError::Transport)),
        };
        match prepared {
            Ok(plan) => {
                // Publication failures are internal/fatal. They must never fall
                // through into the recoverable keep-old-configuration branch.
                let report = self
                    .manager
                    .publish(plan, &mut self.registry, services)
                    .await?;
                self.unsubmitted = Some(report);
                self.node = Some(node.map_err(|_| DaemonError::ListenerTask)?.clone());
                self.revision = self
                    .revision
                    .checked_add(1)
                    .ok_or(DaemonError::Generation)?;
                self.last_sync = Some(Instant::now());
                eprintln!(
                    "event=configuration_applied revision={} listeners={} users={}",
                    self.revision,
                    self.manager.len(),
                    self.registry.accounts().len()
                );
                Ok(())
            }
            Err(error) => {
                stage_error("configuration_preserved", error);
                // A successful account response can remove old permissions
                // despite unrelated API/configuration errors. It cannot grant
                // new users or updated credentials without a complete publish.
                if let (Some(previous), Ok(users)) = (&self.node, users) {
                    // A migrated synthetic MU port may now belong to a users
                    // row. Parse the current node first so its old cached port
                    // cannot prevent revocation with a duplicate-port error.
                    // Invalid/unavailable node data still permits the previous
                    // node to apply a valid users response's restrictions.
                    let restriction = match node {
                        Ok(current) => NodeSnapshot::from_api(current, users, &template)
                            .or_else(|_| NodeSnapshot::from_api(previous, users, &template)),
                        Err(_) => NodeSnapshot::from_api(previous, users, &template),
                    };
                    match restriction {
                        Ok(restriction) => {
                            self.unsubmitted = Some(self.registry.restrict_to(&restriction)?);
                            self.manager.restrict_to(&restriction).await?;
                            if self.registry.accounts().is_empty() {
                                self.manager.stop_all().await?;
                            }
                            return Ok(());
                        }
                        Err(error) => stage_error("account_restriction_rejected", error),
                    }
                }
                self.unsubmitted = Some(self.registry.capture()?);
                Ok(())
            }
        }
    }
}

pub async fn run(
    config: RuntimeConfig,
    driver: Arc<dyn TransportDriver>,
    cancel: CancellationToken,
) -> Result<(), DaemonError> {
    let prefer_ipv6 = config.outbound_preference() == OutboundPreference::Ipv6;
    let api = Arc::new(NodeApi::new_with_ipv6_preference(
        config.core(),
        prefer_ipv6,
    )?);
    let services = Arc::new(
        Services::new(
            DnsResolver::with_server_addresses_and_ipv6(
                config.dns_servers().map(|ip| SocketAddr::new(ip, 53)),
                prefer_ipv6,
            )?,
            config.max_tcp_connections(),
            config.max_udp_associations(),
        )?
        .with_proxy_protocol_mode(match config.proxy_protocol_mode() {
            jz_node_runtime_host::ProxyProtocolMode::Off => {
                jz_runtime_transport::ProxyProtocolMode::Off
            }
            jz_node_runtime_host::ProxyProtocolMode::Auto => {
                jz_runtime_transport::ProxyProtocolMode::Auto
            }
            jz_node_runtime_host::ProxyProtocolMode::Required => {
                jz_runtime_transport::ProxyProtocolMode::Required
            }
        }),
    );
    // Register before any health-ready publication. Diagnostic control never
    // changes the normal health protocol or the proxy cancellation token.
    let mut tcp_signals = tcp_diagnostic::Signals::register();
    let mut state = RuntimeState {
        registry: AccountRegistry::new()?,
        manager: ListenerManager::new(driver),
        node: None,
        revision: 0,
        last_sync: None,
        unsubmitted: None,
    };
    let health = HealthState::default();
    let health_cancel = CancellationToken::new();
    let path = config.control_socket();
    let mut health_task = tokio::spawn(serve_health(
        path.clone(),
        health.clone(),
        health_cancel.clone(),
    ));
    let startup = async {
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Ok(()),
                result = &mut health_task => { result.map_err(|_| DaemonError::HealthTask)??; return Err(DaemonError::HealthTask); },
                _ = tokio::time::sleep(Duration::from_millis(20)) => {
                    if health_check(&path).await.is_ok() { return Ok(()); }
                }
            }
        }
    };
    let startup_result = tokio::time::timeout(Duration::from_secs(3), startup)
        .await
        .map_err(|_| DaemonError::StartupTimeout)
        .and_then(|r| r);
    if let Err(error) = startup_result {
        health_cancel.cancel();
        if !health_task.is_finished() {
            let _ = health_task.await;
        }
        return Err(error);
    }
    let mut updates = tokio::time::interval(config.api_update_interval());
    updates.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut health_ticks = tokio::time::interval(Duration::from_secs(1));
    health_ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut diagnostic_ticks = diagnostics::interval();
    let mut fetches = JoinSet::new();
    let mut reports = JoinSet::new();
    let outcome = async {
        loop {
            // A cycle owns one ordinary batch. Start it once, without a retry
            // queue. The API deadline is 10s and the minimum refresh is 1s;
            // twelve jobs bound the normal overlap including tick completion.
            if state.unsubmitted.is_some() {
                if reports.len() >= 12 {
                    return Err(DaemonError::Transport(TransportError::Limit));
                }
                let report = state.unsubmitted.take().ok_or(DaemonError::ListenerTask)?;
                let api = api.clone();
                let events = services.events.clone();
                reports.spawn(async move {
                    reports::send(&api, report, &events, &CancellationToken::new(), true).await
                });
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                action = tcp_signals.recv() => {
                    match action {
                        tcp_diagnostic::Action::Start => {
                            tcp_diagnostic::flush(&services.tcp_diagnostics);
                            services.tcp_diagnostics.start();
                        },
                        tcp_diagnostic::Action::Stop => services.tcp_diagnostics.stop(),
                        tcp_diagnostic::Action::Disabled => {
                            services.tcp_diagnostics.stop();
                            tcp_diagnostic::disabled();
                        },
                    }
                    tcp_diagnostic::flush(&services.tcp_diagnostics);
                },
                result = &mut health_task => { result.map_err(|_| DaemonError::HealthTask)??; return Err(DaemonError::HealthTask); },
                Some(result) = reports.join_next(), if !reports.is_empty() => { result.map_err(|_| DaemonError::ListenerTask)??; },
                Some(result) = fetches.join_next(), if !fetches.is_empty() => {
                    let fetched = result.map_err(|_| DaemonError::ListenerTask)?;
                    if !cancel.is_cancelled() { state.apply(&config, &services, fetched).await?; }
                },
                _ = health_ticks.tick() => {
                    tcp_diagnostic::flush(&services.tcp_diagnostics);
                    state.manager.check_tasks()?;
                    health.update(HealthSnapshot {
                        ready: state.last_sync.is_some(), listeners:state.manager.len(),users:state.registry.accounts().len(),config_revision:state.revision,
                        last_sync_age_seconds:state.last_sync.map_or(0,|at|at.elapsed().as_secs()),
                        active_connections: config.max_tcp_connections()-services.tcp_slots.available_permits()+config.max_udp_associations()-services.udp_slots.available_permits(),
                        shutting_down:false,
                    })?;
                }
                _ = diagnostic_ticks.tick() => {
                    state.manager.flush_diagnostics();
                    for summary in services.connect_diagnostics.take() {
                        eprintln!("{summary}");
                    }
                    for summary in services.udp_diagnostics.take() {
                        eprintln!("{summary}");
                    }
                },
                _ = updates.tick(), if fetches.is_empty() => {
                    fetches.spawn(fetch(api.clone(), cancel.clone()));
                }
            }
        }
        Ok::<_,DaemonError>(())
    }.await;
    cancel.cancel();
    // All shutdown paths revoke before awaiting I/O, including health/listener
    // failure. A fresh bounded token permits one final ordinary report attempt.
    let _ = health.update(HealthSnapshot {
        shutting_down: true,
        ..health.snapshot().unwrap_or_default()
    });
    let final_report = state.registry.retire_all();
    let final_capture_failed = final_report.is_err();
    let stop = state.manager.stop_all().await;
    services.tasks.close();
    let drain = tokio::time::timeout(Duration::from_secs(5), services.tasks.wait()).await;
    // A completed drain includes the final cancellation/connection outcomes.
    // Emit the remaining buckets even if no later connection produces an event.
    state.manager.flush_diagnostics();
    services.tcp_diagnostics.shutdown();
    tcp_diagnostic::flush(&services.tcp_diagnostics);
    for summary in services.connect_diagnostics.take() {
        eprintln!("{summary}");
    }
    for summary in services.udp_diagnostics.take() {
        eprintln!("{summary}");
    }
    while fetches.join_next().await.is_some() {}
    // Existing submissions have their own 10s bound and finish once. Cancelling
    // a task before its first poll must not silently lose a captured batch.
    for report in [
        state.unsubmitted.take(),
        state.manager.take_unsubmitted(),
        final_report.ok(),
    ]
    .into_iter()
    .flatten()
    {
        let api = api.clone();
        let events = services.events.clone();
        reports.spawn(async move {
            reports::send(&api, report, &events, &CancellationToken::new(), false).await
        });
    }
    let mut report_error = None;
    while let Some(result) = reports.join_next().await {
        let result = result
            .map_err(|_| DaemonError::ListenerTask)
            .and_then(|value| value);
        if report_error.is_none() {
            report_error = result.err();
        }
    }
    health_cancel.cancel();
    if !health_task.is_finished() {
        let _ = health_task.await;
    }
    outcome?;
    stop?;
    drain.map_err(|_| DaemonError::ShutdownTimeout)?;
    if let Some(error) = report_error {
        return Err(error);
    }
    if final_capture_failed {
        return Err(DaemonError::Core(RuntimeCoreError::Publication));
    }
    eprintln!("event=runtime_stopped result=ok");
    Ok(())
}
