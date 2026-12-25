use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use jz_node_config::{ListenerConfig, MultiUserMode, NodeSnapshot};
use jz_node_control::TrafficRequest;
use jz_node_runtime_host::RuntimeConfig;
use jz_runtime_core::AccountRegistry;
use jz_runtime_net::AuditMatcher;
use jz_runtime_session::ListenerSecurity;
use jz_runtime_transport::{ConnectionStage, ListenerView, Services, TransportError};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::{diagnostics::ConnectionDiagnostics, DaemonError, TransportDriver};

// Bounds replicated MU credential/policy state, independently of the API's row bound.
const MAX_CREDENTIAL_BINDINGS: usize = 262_144;

pub(crate) fn validate_work(snapshot: &NodeSnapshot) -> Result<(), DaemonError> {
    let mut cost = 0usize;
    for listener in snapshot.listeners() {
        cost = cost
            .checked_add(if listener.mode == MultiUserMode::Ordinary {
                1
            } else {
                snapshot.users().len()
            })
            .filter(|n| *n <= MAX_CREDENTIAL_BINDINGS)
            .ok_or(TransportError::Limit)?;
    }
    Ok(())
}

struct BoundSockets(Vec<(TcpListener, Arc<UdpSocket>)>);
impl BoundSockets {
    fn bind(config: &RuntimeConfig, port: u16) -> Result<Self, TransportError> {
        let mut addresses = vec![SocketAddr::new(IpAddr::V4(config.bind_ipv4()), port)];
        if let Some(ip) = config.bind_ipv6() {
            addresses.push(SocketAddr::new(IpAddr::V6(ip), port));
        }
        let mut result = Vec::new();
        for address in addresses {
            let domain = if address.is_ipv4() {
                Domain::IPV4
            } else {
                Domain::IPV6
            };
            let tcp = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
            let udp = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
            if address.is_ipv6() {
                tcp.set_only_v6(true)?;
                udp.set_only_v6(true)?;
            }
            tcp.set_reuse_address(true)?;
            tcp.set_nonblocking(true)?;
            udp.set_nonblocking(true)?;
            tcp.bind(&address.into())?;
            tcp.listen(1024)?;
            // Never SO_REUSEADDR/SO_REUSEPORT for UDP: a second runtime must fail.
            udp.bind(&address.into())?;
            result.push((
                TcpListener::from_std(tcp.into())?,
                Arc::new(UdpSocket::from_std(udp.into())?),
            ));
        }
        Ok(Self(result))
    }
}

struct PlannedListener {
    config: ListenerConfig,
    security: ListenerSecurity,
    sockets: Option<BoundSockets>,
    replace_view: bool,
}
pub struct PreparedListeners {
    snapshot: NodeSnapshot,
    audit: AuditMatcher,
    entries: BTreeMap<u16, PlannedListener>,
    next_generation: u64,
}

struct ListenerSlot {
    view: Arc<ListenerView>,
    views: watch::Sender<Arc<ListenerView>>,
    cancel: CancellationToken,
    tasks: JoinSet<Result<(), TransportError>>,
}

pub struct ListenerManager {
    driver: Arc<dyn TransportDriver>,
    slots: BTreeMap<u16, ListenerSlot>,
    next_generation: u64,
    unsubmitted: Option<TrafficRequest>,
    diagnostics: Arc<ConnectionDiagnostics>,
}
impl ListenerManager {
    pub fn new(driver: Arc<dyn TransportDriver>) -> Self {
        Self {
            driver,
            slots: BTreeMap::new(),
            next_generation: 1,
            unsubmitted: None,
            diagnostics: Arc::new(ConnectionDiagnostics::default()),
        }
    }
    pub fn len(&self) -> usize {
        self.slots.len()
    }
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub(crate) fn flush_diagnostics(&self) {
        self.diagnostics.flush();
    }

    pub fn prepare(
        &self,
        snapshot: NodeSnapshot,
        audit: AuditMatcher,
        config: &RuntimeConfig,
        services: &Services,
    ) -> Result<PreparedListeners, DaemonError> {
        snapshot.validate_runtime_support()?;
        validate_work(&snapshot)?;
        let mut next_generation = self.next_generation;
        let mut entries = BTreeMap::new();
        let now = services.clock.now()?.unix_seconds;
        for listener in snapshot.listeners() {
            let old = self.slots.get(&listener.port);
            let security =
                if let Some(old) = old.filter(|old| same_wire(&old.view.config, listener)) {
                    old.view
                        .security
                        .refresh_users(snapshot.users())
                        .map_err(TransportError::from)?
                } else {
                    let generation = next_generation;
                    next_generation = next_generation
                        .checked_add(1)
                        .ok_or(DaemonError::Generation)?;
                    ListenerSecurity::new(listener, snapshot.users(), generation, now)
                        .map_err(TransportError::from)?
                };
            let sockets = if old.is_none() {
                Some(BoundSockets::bind(config, listener.port)?)
            } else {
                None
            };
            let replace_view = old.is_some_and(|old| old.view.config.as_ref() != listener);
            entries.insert(
                listener.port,
                PlannedListener {
                    config: listener.clone(),
                    security,
                    sockets,
                    replace_view,
                },
            );
        }
        Ok(PreparedListeners {
            snapshot,
            audit,
            entries,
            next_generation,
        })
    }

    pub async fn publish(
        &mut self,
        plan: PreparedListeners,
        registry: &mut AccountRegistry,
        services: &Arc<Services>,
    ) -> Result<TrafficRequest, DaemonError> {
        if self.unsubmitted.is_some() {
            return Err(DaemonError::ListenerTask);
        }
        let desired: BTreeSet<_> = plan.entries.keys().copied().collect();
        // Signal every retiring view before awaiting any one of them.
        for (&port, slot) in &self.slots {
            if !desired.contains(&port) || plan.entries[&port].replace_view {
                slot.view.cancel.cancel();
                slot.view.tasks.close();
            }
            if !desired.contains(&port) {
                slot.cancel.cancel();
            }
        }
        let applied = registry.apply(&plan.snapshot)?;
        // Own the captured batch before any fallible await. Shutdown can take
        // it exactly once even if an old worker fails to drain below.
        self.unsubmitted = Some(applied.traffic);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let removed: Vec<_> = self
            .slots
            .keys()
            .filter(|port| !desired.contains(port))
            .copied()
            .collect();
        for port in removed {
            let mut slot = self.slots.remove(&port).ok_or(DaemonError::ListenerTask)?;
            drain_slot(&mut slot, deadline).await?;
        }
        for (port, entry) in plan.entries {
            if let Some(slot) = self.slots.get_mut(&port) {
                let view = if entry.replace_view {
                    tokio::time::timeout_at(deadline, slot.view.tasks.wait())
                        .await
                        .map_err(|_| DaemonError::ShutdownTimeout)?;
                    // Reuse codec replay state on policy/rate-only changes, but
                    // give the replacement view a fresh cancellation identity.
                    ListenerView::new(
                        entry.config,
                        entry.security,
                        applied.accounts.clone(),
                        plan.audit.clone(),
                        CancellationToken::new(),
                    )?
                } else {
                    slot.view.refresh(
                        entry.security,
                        applied.accounts.clone(),
                        plan.audit.clone(),
                    )?
                };
                slot.view = Arc::new(view);
                slot.views.send_replace(slot.view.clone());
            } else {
                let view = Arc::new(ListenerView::new(
                    entry.config,
                    entry.security,
                    applied.accounts.clone(),
                    plan.audit.clone(),
                    CancellationToken::new(),
                )?);
                let sockets = entry.sockets.ok_or(DaemonError::ListenerTask)?;
                self.slots.insert(
                    port,
                    spawn_slot(
                        sockets,
                        view,
                        services.clone(),
                        self.driver.clone(),
                        self.diagnostics.clone(),
                    ),
                );
            }
        }
        self.next_generation = plan.next_generation;
        self.take_unsubmitted().ok_or(DaemonError::ListenerTask)
    }

    pub(crate) fn take_unsubmitted(&mut self) -> Option<TrafficRequest> {
        self.unsubmitted.take()
    }

    /// A verified users response may revoke a MU carrier independently of its
    /// logical users. Never add or replace a listener through this path.
    pub(crate) async fn restrict_to(&mut self, snapshot: &NodeSnapshot) -> Result<(), DaemonError> {
        let verified: BTreeMap<_, _> = snapshot
            .listeners()
            .iter()
            .map(|item| (item.port, item))
            .collect();
        let removing: Vec<_> = self
            .slots
            .iter()
            .filter_map(|(&port, slot)| {
                (verified.get(&port).copied() != Some(slot.view.config.as_ref())).then_some(port)
            })
            .collect();
        for port in &removing {
            let slot = &self.slots[port];
            slot.cancel.cancel();
            slot.view.cancel.cancel();
            slot.view.tasks.close();
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut first_error = None;
        for port in removing {
            if let Some(mut slot) = self.slots.remove(&port) {
                if let Err(error) = drain_slot(&mut slot, deadline).await {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    pub fn check_tasks(&mut self) -> Result<(), DaemonError> {
        for slot in self.slots.values_mut() {
            if slot.tasks.try_join_next().is_some() {
                return Err(DaemonError::ListenerTask);
            }
        }
        Ok(())
    }
    pub async fn stop_all(&mut self) -> Result<(), DaemonError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        for slot in self.slots.values() {
            slot.cancel.cancel();
            slot.view.cancel.cancel();
            slot.view.tasks.close();
        }
        let mut first_error = None;
        for (_, mut slot) in std::mem::take(&mut self.slots) {
            if let Err(error) = drain_slot(&mut slot, deadline).await {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}
impl Drop for ListenerManager {
    fn drop(&mut self) {
        for slot in self.slots.values() {
            slot.cancel.cancel();
            slot.view.cancel.cancel();
            slot.view.tasks.close();
        }
    }
}

fn same_wire(old: &ListenerConfig, new: &ListenerConfig) -> bool {
    old.port == new.port
        && old.source_user_id == new.source_user_id
        && old.password == new.password
        && old.mode == new.mode
        && old.kind == new.kind
        && old.settings == new.settings
}

async fn drain_slot(
    slot: &mut ListenerSlot,
    deadline: tokio::time::Instant,
) -> Result<(), DaemonError> {
    let drain = async {
        while slot.tasks.join_next().await.is_some() {}
        slot.view.tasks.wait().await;
    };
    tokio::time::timeout_at(deadline, drain)
        .await
        .map_err(|_| DaemonError::ShutdownTimeout)
}

fn spawn_slot(
    sockets: BoundSockets,
    view: Arc<ListenerView>,
    services: Arc<Services>,
    driver: Arc<dyn TransportDriver>,
    diagnostics: Arc<ConnectionDiagnostics>,
) -> ListenerSlot {
    let (views, receiver) = watch::channel(view.clone());
    let cancel = CancellationToken::new();
    let mut tasks = JoinSet::new();
    for (tcp, udp) in sockets.0 {
        tasks.spawn(accept(
            tcp,
            receiver.clone(),
            services.clone(),
            driver.clone(),
            cancel.clone(),
            diagnostics.clone(),
        ));
        tasks.spawn(driver.udp(udp, receiver.clone(), services.clone(), cancel.clone()));
    }
    ListenerSlot {
        view,
        views,
        cancel,
        tasks,
    }
}

async fn accept(
    listener: TcpListener,
    views: watch::Receiver<Arc<ListenerView>>,
    services: Arc<Services>,
    driver: Arc<dyn TransportDriver>,
    cancel: CancellationToken,
    diagnostics: Arc<ConnectionDiagnostics>,
) -> Result<(), TransportError> {
    loop {
        let accepted = tokio::select! { biased; _=cancel.cancelled()=>return Ok(()), result=listener.accept()=>result };
        let (stream, peer) = match accepted {
            Ok(connection) => connection,
            Err(error) => {
                diagnostics.record(ConnectionStage::TcpAccept, &TransportError::from(error));
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Ok(()),
                    _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                }
                continue;
            }
        };
        let setup_started = Instant::now();
        let view = views.borrow().clone();
        if view.cancel.is_cancelled() {
            diagnostics.record(
                ConnectionStage::TcpSetup,
                &TransportError::Cancelled.at(ConnectionStage::TcpSetup, setup_started.elapsed()),
            );
            continue;
        }
        let Ok(permit) = services.tcp_slots.clone().try_acquire_owned() else {
            diagnostics.record(ConnectionStage::TcpCapacity, &TransportError::Limit);
            continue;
        };
        let operation = driver.tcp(stream, peer, view.clone(), services.clone());
        let connection_diagnostics = diagnostics.clone();
        let task = view.tasks.track_future(async move {
            let _permit = permit;
            if let Err(error) = operation.await {
                connection_diagnostics.record(ConnectionStage::TcpSession, &error);
            }
        });
        // Registration precedes the final check, so cancel+wait cannot miss a
        // session accepted concurrently from an old immutable view.
        if view.cancel.is_cancelled() || cancel.is_cancelled() {
            diagnostics.record(
                ConnectionStage::TcpSetup,
                &TransportError::Cancelled.at(ConnectionStage::TcpSetup, setup_started.elapsed()),
            );
            drop(task);
            continue;
        }
        services.tasks.spawn(task);
    }
}

#[cfg(test)]
mod tests;
