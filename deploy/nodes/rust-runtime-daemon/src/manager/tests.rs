use super::*;
use crate::{ApiError, DriverFuture, RuntimeState};
use jz_node_config::{AuditRules, MuTemplate};
use jz_runtime_net::DnsResolver;
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

struct Driver;
impl TransportDriver for Driver {
    fn tcp(
        &self,
        stream: TcpStream,
        _peer: SocketAddr,
        view: Arc<ListenerView>,
        _services: Arc<Services>,
    ) -> DriverFuture {
        Box::pin(async move {
            let _stream = stream;
            view.cancel.cancelled().await;
            Ok(())
        })
    }
    fn udp(
        &self,
        socket: Arc<UdpSocket>,
        _views: watch::Receiver<Arc<ListenerView>>,
        _services: Arc<Services>,
        cancel: CancellationToken,
    ) -> DriverFuture {
        Box::pin(async move {
            let _socket = socket;
            cancel.cancelled().await;
            Ok(())
        })
    }
}
fn config() -> RuntimeConfig {
    RuntimeConfig::from_json(br#"{"WEBAPI_URL":"https://fixture.test","WEBAPI_TOKEN":"fixture-secret","NODE_ID":17,"BIND_IPV4":"127.0.0.1","BIND_IPV6":null}"#).unwrap()
}
fn services() -> Arc<Services> {
    Arc::new(
        Services::new(
            DnsResolver::with_server_addresses_and_ipv6(
                ["127.0.0.1:5353".parse().unwrap(); 2],
                false,
            )
            .unwrap(),
            4,
            4,
        )
        .unwrap(),
    )
}
fn user(id: u32, port: u16, mode: u8) -> Value {
    json!({"id":id,"port":port,"passwd":"fixture-only-password","method":"chacha20-ietf","protocol":"auth_aes128_md5","obfs":"tls1.2_ticket_auth","protocol_param":"","obfs_param":"","forbidden_ip":"","forbidden_port":"","disconnect_ip":"","is_multi_user":mode,"node_speedlimit":0,"u":0,"d":0})
}
fn snapshot(rows: Value, mu_only: i64) -> NodeSnapshot {
    NodeSnapshot::from_api(
        &json!({"node_speedlimit":0,"traffic_rate":1,"mu_only":mu_only,"sort":0}),
        &rows,
        &MuTemplate::new("%5m%id.%suffix", "fixture.test").unwrap(),
    )
    .unwrap()
}
fn audit() -> AuditMatcher {
    AuditMatcher::new(&AuditRules::from_api(&json!([])).unwrap()).unwrap()
}

#[tokio::test(start_paused = true)]
async fn failed_old_view_drain_preserves_captured_traffic_for_one_final_submission() {
    let services = services();
    let config = config();
    let mut registry = AccountRegistry::new().unwrap();
    let mut manager = ListenerManager::new(Arc::new(Driver));
    let port = free_port().await;
    let first = manager
        .prepare(
            snapshot(json!([user(7, port, 0)]), -1),
            audit(),
            &config,
            &services,
        )
        .unwrap();
    manager
        .publish(first, &mut registry, &services)
        .await
        .unwrap();
    let old = manager.slots[&port].view.clone();
    old.accounts[&7]
        .after_authentication()
        .unwrap()
        .record_encoded_download(73)
        .unwrap();
    let held_worker = old.tasks.track_future(std::future::pending::<()>());
    let mut replacement = user(7, port, 0);
    replacement["forbidden_port"] = json!("25");
    let plan = manager
        .prepare(
            snapshot(json!([replacement]), -1),
            audit(),
            &config,
            &services,
        )
        .unwrap();
    assert!(matches!(
        manager.publish(plan, &mut registry, &services).await,
        Err(DaemonError::ShutdownTimeout)
    ));
    let report = manager.take_unsubmitted().unwrap();
    assert_eq!(report.data.len(), 1);
    assert_eq!(report.data[0].user_id, 7);
    assert_eq!(report.data[0].u, 0);
    assert_eq!(report.data[0].d, 73);
    assert!(manager.take_unsubmitted().is_none());
    assert!(registry.retire_all().unwrap().data.is_empty());
    drop(held_worker);
    manager.stop_all().await.unwrap();
}
async fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test(start_paused = true)]
async fn several_stuck_listeners_share_one_shutdown_deadline() {
    let services = services();
    let config = config();
    let mut registry = AccountRegistry::new().unwrap();
    let mut manager = ListenerManager::new(Arc::new(Driver));
    let first = free_port().await;
    let mut second = free_port().await;
    while second == first {
        second = free_port().await;
    }
    let plan = manager
        .prepare(
            snapshot(json!([user(7, first, 0), user(8, second, 0)]), -1),
            audit(),
            &config,
            &services,
        )
        .unwrap();
    manager
        .publish(plan, &mut registry, &services)
        .await
        .unwrap();
    let held: Vec<_> = manager
        .slots
        .values()
        .map(|slot| slot.view.tasks.track_future(std::future::pending::<()>()))
        .collect();
    let started = tokio::time::Instant::now();
    assert!(matches!(
        manager.stop_all().await,
        Err(DaemonError::ShutdownTimeout)
    ));
    assert!(started.elapsed() <= Duration::from_secs(5) + Duration::from_millis(10));
    assert!(manager.is_empty());
    drop(held);
}

#[tokio::test]
async fn partial_sync_revokes_changed_or_removed_mu_carrier_but_keeps_logical_user() {
    for remove in [false, true] {
        let services = services();
        let config = config();
        let mut registry = AccountRegistry::new().unwrap();
        let mut manager = ListenerManager::new(Arc::new(Driver));
        let port = free_port().await;
        let logical = user(7, 31007, 0);
        let carrier = user(8, port, 2);
        let initial = snapshot(json!([logical.clone(), carrier.clone()]), 1);
        let plan = manager
            .prepare(initial, audit(), &config, &services)
            .unwrap();
        manager
            .publish(plan, &mut registry, &services)
            .await
            .unwrap();
        let old = manager.slots[&port].view.clone();
        let mut changed = carrier;
        changed["passwd"] = json!("changed-synthetic-password");
        let restricted = snapshot(
            if remove {
                json!([logical])
            } else {
                json!([logical, changed])
            },
            1,
        );
        registry.restrict_to(&restricted).unwrap();
        assert!(registry.accounts()[&7].after_authentication().is_ok());
        manager.restrict_to(&restricted).await.unwrap();
        assert!(old.cancel.is_cancelled());
        assert!(manager.is_empty());
        assert!(TcpListener::bind(("127.0.0.1", port)).await.is_ok());
        assert!(UdpSocket::bind(("127.0.0.1", port)).await.is_ok());
    }
}

fn runtime_state() -> RuntimeState {
    RuntimeState {
        registry: AccountRegistry::new().unwrap(),
        manager: ListenerManager::new(Arc::new(Driver)),
        node: None,
        revision: 0,
        last_sync: None,
        unsubmitted: None,
    }
}

fn free_ports<const N: usize>() -> [u16; N] {
    // Hold all reservations together so this fixture never chooses one port twice.
    let sockets: [_; N] =
        std::array::from_fn(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    std::array::from_fn(|index| sockets[index].local_addr().unwrap().port())
}

async fn accepted_connection(port: u16, services: &Services) -> TcpStream {
    let before = services.tcp_slots.available_permits();
    let client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while services.tcp_slots.available_permits() == before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    client
}

async fn assert_closed(client: &mut TcpStream) {
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), client.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

async fn assert_unbound(port: u16) {
    let _tcp = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let _udp = UdpSocket::bind(("127.0.0.1", port)).await.unwrap();
}

#[tokio::test]
async fn rules_failure_during_synthetic_port_migration_revokes_old_connections_without_grants() {
    let services = services();
    let config = config();
    let mut state = runtime_state();
    let [logical_port, carrier_port, kept_port, old_synthetic, new_user_port, new_synthetic] =
        free_ports();
    let logical = user(7, logical_port, 0);
    let carrier = user(8, carrier_port, 2);
    let kept = user(9, kept_port, 2);
    let previous = json!({
        "node_speedlimit":0,"traffic_rate":1,"mu_only":2,"sort":0,
        "method":format!("{old_synthetic},synthetic-fixture-password,chacha20-ietf,auth_aes128_md5,tls1.2_ticket_auth")
    });
    let rows = json!([logical.clone(), carrier.clone(), kept.clone()]);
    let rules = json!([]);
    state
        .apply_values(&config, &services, Ok(&previous), Ok(&rows), Ok(&rules))
        .await
        .unwrap();
    state.unsubmitted.take().unwrap();
    let last_sync = state.last_sync;
    let old_carrier = state.manager.slots[&carrier_port].view.clone();
    let old_synthetic_view = state.manager.slots[&old_synthetic].view.clone();
    let kept_view = state.manager.slots[&kept_port].view.clone();
    let mut carrier_client = accepted_connection(carrier_port, &services).await;
    let mut synthetic_client = accepted_connection(old_synthetic, &services).await;
    let kept_client = accepted_connection(kept_port, &services).await;
    old_carrier.accounts[&7]
        .after_authentication()
        .unwrap()
        .record_encoded_download(73)
        .unwrap();
    let mut current = previous.clone();
    current["method"] = json!(format!(
        "{new_synthetic},synthetic-fixture-password,chacha20-ietf,auth_aes128_md5,tls1.2_ticket_auth"
    ));
    let mut moved_carrier = carrier;
    moved_carrier["port"] = json!(old_synthetic);
    let changed_rows = json!([logical, moved_carrier, kept, user(10, new_user_port, 0)]);
    let template = MuTemplate::new(config.mu_regex(), config.mu_suffix()).unwrap();
    assert!(matches!(
        NodeSnapshot::from_api(&previous, &changed_rows, &template),
        Err(jz_node_config::ConfigError::Duplicate)
    ));
    NodeSnapshot::from_api(&current, &changed_rows, &template)
        .unwrap()
        .validate_runtime_support()
        .unwrap();
    state
        .apply_values(
            &config,
            &services,
            Ok(&current),
            Ok(&changed_rows),
            Err(&ApiError::HttpStatus(503)),
        )
        .await
        .unwrap();

    assert_eq!(state.node.as_ref(), Some(&previous));
    assert_eq!(state.revision, 1);
    assert_eq!(state.last_sync, last_sync);
    let report = state.unsubmitted.take().unwrap();
    assert_eq!(report.data.len(), 1);
    assert_eq!(report.data[0].user_id, 7);
    assert_eq!(report.data[0].d, 73);
    assert_eq!(state.registry.accounts().len(), 1);
    assert!(state.registry.accounts()[&7].after_authentication().is_ok());
    assert_eq!(
        state.registry.accounts()[&7].meter.generation(),
        kept_view.accounts[&7].meter.generation()
    );
    assert_eq!(state.manager.len(), 1);
    assert!(old_carrier.cancel.is_cancelled());
    assert!(old_synthetic_view.cancel.is_cancelled());
    assert!(!kept_view.cancel.is_cancelled());
    assert!(Arc::ptr_eq(
        &state.manager.slots[&kept_port].view,
        &kept_view
    ));
    assert_closed(&mut carrier_client).await;
    assert_closed(&mut synthetic_client).await;
    assert_eq!(
        kept_client.try_read(&mut [0]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    for port in [carrier_port, old_synthetic, new_synthetic, new_user_port] {
        assert_unbound(port).await;
    }
    state.manager.stop_all().await.unwrap();
}

#[tokio::test]
async fn invalid_or_unavailable_node_still_revokes_users_without_granting_new_permissions() {
    let previous = json!({"node_speedlimit":0,"traffic_rate":1,"mu_only":1,"sort":0});
    let mut invalid = previous.clone();
    invalid["traffic_rate"] = json!("invalid-fixture-rate");
    let unavailable = ApiError::HttpStatus(503);
    for current in [Ok(&invalid), Err(&unavailable)] {
        let services = services();
        let config = config();
        let mut state = runtime_state();
        let [logical_port, removed_user_port, carrier_port, kept_port, new_user_port, new_carrier] =
            free_ports();
        let logical = user(7, logical_port, 0);
        let kept = user(9, kept_port, 2);
        let rows = json!([
            logical.clone(),
            user(10, removed_user_port, 0),
            user(8, carrier_port, 2),
            kept.clone()
        ]);
        let rules = json!([]);
        state
            .apply_values(&config, &services, Ok(&previous), Ok(&rows), Ok(&rules))
            .await
            .unwrap();
        state.unsubmitted.take().unwrap();
        let last_sync = state.last_sync;
        let old = state.manager.slots[&carrier_port].view.clone();
        let kept_view = state.manager.slots[&kept_port].view.clone();
        let mut old_client = accepted_connection(carrier_port, &services).await;
        let kept_client = accepted_connection(kept_port, &services).await;
        let changed_rows = json!([
            logical,
            kept,
            user(11, new_user_port, 0),
            user(12, new_carrier, 2)
        ]);
        state
            .apply_values(&config, &services, current, Ok(&changed_rows), Ok(&rules))
            .await
            .unwrap();

        assert_eq!(state.node.as_ref(), Some(&previous));
        assert_eq!(state.revision, 1);
        assert_eq!(state.last_sync, last_sync);
        assert!(state.unsubmitted.is_some());
        assert_eq!(state.registry.accounts().len(), 1);
        assert!(state.registry.accounts()[&7].after_authentication().is_ok());
        assert!(old.accounts[&10].after_authentication().is_err());
        assert_eq!(state.manager.len(), 1);
        assert!(old.cancel.is_cancelled());
        assert!(!kept_view.cancel.is_cancelled());
        assert_closed(&mut old_client).await;
        assert_eq!(
            kept_client.try_read(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        for port in [carrier_port, new_carrier, new_user_port] {
            assert_unbound(port).await;
        }
        state.manager.stop_all().await.unwrap();
    }
}

#[tokio::test]
async fn new_bind_failure_preserves_published_listener_and_accounts() {
    let services = services();
    let config = config();
    let mut registry = AccountRegistry::new().unwrap();
    let mut manager = ListenerManager::new(Arc::new(Driver));
    let port = free_port().await;
    let first = manager
        .prepare(
            snapshot(json!([user(7, port, 0)]), -1),
            audit(),
            &config,
            &services,
        )
        .unwrap();
    manager
        .publish(first, &mut registry, &services)
        .await
        .unwrap();
    let old = manager.slots[&port].view.clone();
    let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let blocked = busy.local_addr().unwrap().port();
    assert!(manager
        .prepare(
            snapshot(json!([user(7, port, 0), user(8, blocked, 0)]), -1),
            audit(),
            &config,
            &services
        )
        .is_err());
    assert!(!old.cancel.is_cancelled());
    assert!(old.accounts[&7].after_authentication().is_ok());
    assert_eq!(manager.len(), 1);
    manager.stop_all().await.unwrap();
}

#[tokio::test]
async fn carrier_policy_change_cancels_view_but_preserves_user_and_replay_generation() {
    let services = services();
    let config = config();
    let mut registry = AccountRegistry::new().unwrap();
    let mut manager = ListenerManager::new(Arc::new(Driver));
    let port = free_port().await;
    let ordinary = if port == 31007 { 31008 } else { 31007 };
    let rows = json!([user(7, ordinary, 0), user(9, port, 1)]);
    let first = manager
        .prepare(snapshot(rows.clone(), 1), audit(), &config, &services)
        .unwrap();
    manager
        .publish(first, &mut registry, &services)
        .await
        .unwrap();
    let old = manager.slots[&port].view.clone();
    let mut rows = rows;
    rows[1]["forbidden_port"] = json!("25");
    let next = manager
        .prepare(snapshot(rows, 1), audit(), &config, &services)
        .unwrap();
    manager
        .publish(next, &mut registry, &services)
        .await
        .unwrap();
    assert!(old.cancel.is_cancelled());
    assert!(old.accounts[&7].after_authentication().is_ok());
    let new = &manager.slots[&port].view;
    assert!(!new.cancel.is_cancelled());
    assert_eq!(old.security.generation(), new.security.generation());
    manager.stop_all().await.unwrap();
}

#[tokio::test]
async fn credential_change_retires_old_account_and_empty_success_releases_port() {
    let services = services();
    let config = config();
    let mut registry = AccountRegistry::new().unwrap();
    let mut manager = ListenerManager::new(Arc::new(Driver));
    let port = free_port().await;
    let first = manager
        .prepare(
            snapshot(json!([user(7, port, 0)]), -1),
            audit(),
            &config,
            &services,
        )
        .unwrap();
    manager
        .publish(first, &mut registry, &services)
        .await
        .unwrap();
    let old = manager.slots[&port].view.clone();
    let mut changed = user(7, port, 0);
    changed["passwd"] = json!("rotated-fixture-password");
    let next = manager
        .prepare(snapshot(json!([changed]), -1), audit(), &config, &services)
        .unwrap();
    manager
        .publish(next, &mut registry, &services)
        .await
        .unwrap();
    assert!(old.accounts[&7].after_authentication().is_err());
    assert_ne!(
        old.security.generation(),
        manager.slots[&port].view.security.generation()
    );
    let empty = manager
        .prepare(snapshot(Value::Null, -1), audit(), &config, &services)
        .unwrap();
    manager
        .publish(empty, &mut registry, &services)
        .await
        .unwrap();
    assert!(manager.is_empty());
    assert!(registry.accounts().is_empty());
    let _tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    let _udp = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
}

#[tokio::test]
async fn shutdown_tracks_accepted_connection_until_cancellation_and_returns_permit() {
    let services = services();
    let config = config();
    let mut registry = AccountRegistry::new().unwrap();
    let mut manager = ListenerManager::new(Arc::new(Driver));
    let port = free_port().await;
    let plan = manager
        .prepare(
            snapshot(json!([user(7, port, 0)]), -1),
            audit(),
            &config,
            &services,
        )
        .unwrap();
    manager
        .publish(plan, &mut registry, &services)
        .await
        .unwrap();
    let _client = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while services.tcp_slots.available_permits() == 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    manager.stop_all().await.unwrap();
    services.tasks.close();
    services.tasks.wait().await;
    assert_eq!(services.tcp_slots.available_permits(), 4);
}

#[tokio::test]
async fn cancellation_after_registration_is_counted_without_polling_the_connection() {
    struct CancelBeforePoll;
    impl TransportDriver for CancelBeforePoll {
        fn tcp(
            &self,
            stream: TcpStream,
            _peer: SocketAddr,
            view: Arc<ListenerView>,
            _services: Arc<Services>,
        ) -> DriverFuture {
            // Deterministically reach the final registration/cancellation check.
            view.cancel.cancel();
            Box::pin(async move {
                let _stream = stream;
                panic!("cancelled connection must not be polled");
            })
        }

        fn udp(
            &self,
            socket: Arc<UdpSocket>,
            views: watch::Receiver<Arc<ListenerView>>,
            services: Arc<Services>,
            cancel: CancellationToken,
        ) -> DriverFuture {
            Driver.udp(socket, views, services, cancel)
        }
    }

    let services = services();
    let mut registry = AccountRegistry::new().unwrap();
    let mut manager = ListenerManager::new(Arc::new(CancelBeforePoll));
    let port = free_port().await;
    let plan = manager
        .prepare(
            snapshot(json!([user(7, port, 0)]), -1),
            audit(),
            &config(),
            &services,
        )
        .unwrap();
    manager
        .publish(plan, &mut registry, &services)
        .await
        .unwrap();
    let mut client = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), client.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    manager.stop_all().await.unwrap();
    services.tasks.close();
    services.tasks.wait().await;
    assert_eq!(services.tcp_slots.available_permits(), 4);
    let summaries = manager.diagnostics.take();
    assert_eq!(summaries.len(), 1);
    let line = summaries[0].to_string();
    assert!(line.starts_with(
        "event=connection_summary stage=tcp_setup outcome=cancelled count=1 timed_count=1 "
    ));
    assert!(line.ends_with(" reason=transport_cancelled"));
    assert!(manager.diagnostics.take().is_empty());
    assert!(registry.capture().unwrap().data.is_empty());
}

#[tokio::test]
async fn stopped_connections_from_all_listeners_remain_in_the_final_summary() {
    struct CancelledDriver;
    impl TransportDriver for CancelledDriver {
        fn tcp(
            &self,
            stream: TcpStream,
            _peer: SocketAddr,
            view: Arc<ListenerView>,
            _services: Arc<Services>,
        ) -> DriverFuture {
            Box::pin(async move {
                let _stream = stream;
                view.cancel.cancelled().await;
                Err(TransportError::Cancelled
                    .at(ConnectionStage::TcpRelay, Duration::from_millis(11)))
            })
        }

        fn udp(
            &self,
            socket: Arc<UdpSocket>,
            views: watch::Receiver<Arc<ListenerView>>,
            services: Arc<Services>,
            cancel: CancellationToken,
        ) -> DriverFuture {
            Driver.udp(socket, views, services, cancel)
        }
    }

    let services = services();
    let config = config();
    let mut registry = AccountRegistry::new().unwrap();
    let mut manager = ListenerManager::new(Arc::new(CancelledDriver));
    let isolated_manager = ListenerManager::new(Arc::new(Driver));
    let [first, second] = free_ports();
    let plan = manager
        .prepare(
            snapshot(json!([user(7, first, 0), user(8, second, 0)]), -1),
            audit(),
            &config,
            &services,
        )
        .unwrap();
    manager
        .publish(plan, &mut registry, &services)
        .await
        .unwrap();
    let _first = accepted_connection(first, &services).await;
    let _second = accepted_connection(second, &services).await;
    assert!(manager.diagnostics.take().is_empty());
    manager.stop_all().await.unwrap();
    services.tasks.close();
    services.tasks.wait().await;
    assert_eq!(services.tcp_slots.available_permits(), 4);
    assert!(isolated_manager.diagnostics.take().is_empty());
    let summaries = manager.diagnostics.take();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].to_string(), "event=connection_summary stage=tcp_relay outcome=cancelled count=2 timed_count=2 elapsed_ms_total=22 elapsed_ms_max=11 reason=transport_cancelled");
    assert!(manager.diagnostics.take().is_empty());
}

#[tokio::test]
async fn unchanged_refresh_retains_view_lifecycle_and_codec_replay_generation() {
    let services = services();
    let config = config();
    let mut registry = AccountRegistry::new().unwrap();
    let mut manager = ListenerManager::new(Arc::new(Driver));
    let port = free_port().await;
    let snapshot = snapshot(json!([user(7, port, 0)]), -1);
    let first = manager
        .prepare(snapshot.clone(), audit(), &config, &services)
        .unwrap();
    manager
        .publish(first, &mut registry, &services)
        .await
        .unwrap();
    let old = manager.slots[&port].view.clone();
    let second = manager
        .prepare(snapshot, audit(), &config, &services)
        .unwrap();
    manager
        .publish(second, &mut registry, &services)
        .await
        .unwrap();
    let new = manager.slots[&port].view.clone();
    assert_eq!(old.security.generation(), new.security.generation());
    assert_eq!(
        old.accounts[&7].meter.generation(),
        new.accounts[&7].meter.generation()
    );
    old.cancel.cancel();
    assert!(new.cancel.is_cancelled());
    manager.stop_all().await.unwrap();
}
