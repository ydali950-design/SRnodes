//! Loopback-only acceptance source. Compile locally; execute on the test host.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, Mac};
use jz_node_config::header::{
    encode_udp_response, ConnectType, TargetAddress, TargetHeader, UdpDatagram,
};
use jz_node_config::{AccessPolicy, AuditRules, MuTemplate, NodeSnapshot};
use jz_runtime_core::AccountRegistry;
use jz_runtime_net::{AuditMatcher, DnsResolver};
use jz_runtime_session::ListenerSecurity;
use jz_runtime_transport::{
    DatagramChannel, DatagramFactory, DatagramResponse, ListenerView, Services, SessionContext,
    TransportError,
};
use jz_ssr_cipher::{CipherKey, StreamMethod};
use md5::{Digest, Md5};
use serde_json::json;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::{run_listener, UdpFactory};

const WAIT: Duration = Duration::from_secs(5);

#[path = "factory_dns_tests.rs"]
mod factory_dns_tests;

pub(crate) struct Fixture {
    pub(crate) registry: AccountRegistry,
    snapshot: NodeSnapshot,
    pub(crate) services: Arc<Services>,
    pub(crate) view: Arc<ListenerView>,
}

impl Fixture {
    pub(crate) fn new(multi: bool, limit: usize) -> Self {
        let rows: Vec<_> = [7, 8, 9]
            .into_iter()
            .map(|id| {
                json!({"id":id,"port":31000+id,"passwd":format!("fixture-password-{id}"),
                    "method":"chacha20-ietf","protocol":"auth_aes128_md5",
                    "obfs":"tls1.2_ticket_auth","protocol_param":"","obfs_param":"",
                    "forbidden_ip":"","forbidden_port":"","disconnect_ip":"",
                    "is_multi_user":if id==9 {2} else {0},"node_speedlimit":0,"u":0,"d":0})
            })
            .collect();
        let snapshot = NodeSnapshot::from_api(
            &json!({"node_speedlimit":0,"traffic_rate":1,"mu_only":0,"sort":0}),
            &json!(rows),
            &MuTemplate::new("%5m%id.%suffix", "fixture.test").unwrap(),
        )
        .unwrap();
        let mut registry = AccountRegistry::new().unwrap();
        let accounts = registry.apply(&snapshot).unwrap().accounts;
        let config = snapshot
            .listeners()
            .iter()
            .find(|config| config.port == if multi { 31009 } else { 31007 })
            .unwrap()
            .clone();
        let services = Arc::new(
            Services::new(
                DnsResolver::with_server_addresses_and_ipv6(
                    ["127.0.0.1:5353".parse().unwrap(); 2],
                    false,
                )
                .unwrap(),
                8,
                limit,
            )
            .unwrap(),
        );
        let security = ListenerSecurity::new(
            &config,
            snapshot.users(),
            1,
            services.clock.now().unwrap().unix_seconds,
        )
        .unwrap();
        let view = Arc::new(
            ListenerView::new(
                config,
                security,
                accounts,
                AuditMatcher::new(&AuditRules::from_api(&json!([])).unwrap()).unwrap(),
                CancellationToken::new(),
            )
            .unwrap(),
        );
        Self {
            registry,
            snapshot,
            services,
            view,
        }
    }

    pub(crate) fn session(&self, uid: u32) -> SessionContext {
        SessionContext::authenticated(
            self.view.clone(),
            self.services.clone(),
            uid,
            "127.0.0.1:42001".parse().unwrap(),
        )
        .unwrap()
    }

    pub(crate) async fn finish(&self) {
        self.view.cancel.cancel();
        self.services.tasks.close();
        self.view.tasks.close();
        timeout(WAIT, self.services.tasks.wait()).await.unwrap();
        timeout(WAIT, self.view.tasks.wait()).await.unwrap();
    }
}

fn datagram(target: SocketAddr, bytes: &[u8]) -> UdpDatagram {
    UdpDatagram {
        header: TargetHeader {
            address: TargetAddress::Ip(target.ip()),
            port: target.port(),
            connect_type: ConnectType::Tcp,
        },
        payload: bytes.to_vec(),
    }
}

async fn socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

async fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = vec![0; 65_536];
    let (length, source) = timeout(WAIT, socket.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    buffer.truncate(length);
    (buffer, source)
}

async fn response(channel: &mut DatagramChannel) -> DatagramResponse {
    timeout(WAIT, channel.responses.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
}

async fn closed(channel: &mut DatagramChannel) {
    timeout(WAIT, async {
        while channel.responses.recv().await.is_some() {}
    })
    .await
    .unwrap();
}

async fn no_packet(socket: &UdpSocket) {
    let mut buffer = [0; 64];
    assert!(
        timeout(Duration::from_millis(100), socket.recv_from(&mut buffer))
            .await
            .is_err()
    );
}

pub(crate) fn diagnostic_lines(fixture: &Fixture) -> Vec<String> {
    fixture
        .services
        .udp_diagnostics
        .take()
        .into_iter()
        .map(|row| row.to_string())
        .collect()
}

pub(crate) fn diagnostic_totals(
    lines: &[String],
    stage: &str,
    outcome: &str,
    reason: Option<&str>,
) -> (u128, u128) {
    lines.iter().fold((0, 0), |total, line| {
        let fields: std::collections::BTreeMap<_, _> = line
            .split_whitespace()
            .map(|part| part.split_once('=').unwrap())
            .collect();
        if fields["stage"] != stage
            || fields["outcome"] != outcome
            || reason.is_some_and(|reason| fields["reason"] != reason)
        {
            return total;
        }
        (
            total.0 + fields["packets"].parse::<u128>().unwrap(),
            total.1 + fields["bytes"].parse::<u128>().unwrap(),
        )
    })
}

#[tokio::test]
async fn queue_diagnostics_do_not_wait_for_or_include_a_late_reserved_send() {
    use jz_runtime_transport::{UdpReason, UdpStage};
    use tokio::sync::mpsc;

    let fixture = Fixture::new(false, 1);
    let session = fixture.session(7);
    let (sender, mut receiver) = mpsc::channel(2);
    assert!(sender.try_send(b"observed".to_vec()).is_ok());
    let permit = sender.reserve().await.unwrap();

    // The permit stays in this stack frame until after the synchronous drain.
    // Waiting for it would prevent this test from reaching permit.send below.
    crate::discard_queue(
        &session,
        &mut receiver,
        UdpStage::SessionQueue,
        UdpReason::Cancelled,
        Vec::len,
    );
    assert!(receiver.is_closed());
    assert!(matches!(
        receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        sender.try_send(b"new".to_vec()),
        Err(mpsc::error::TrySendError::Closed(_))
    ));
    let lines = diagnostic_lines(&fixture);
    assert_eq!(
        diagnostic_totals(&lines, "session_queue", "cancelled", Some("cancelled")),
        (1, 8)
    );

    // Tokio permits acquired before close remain usable. This receive is only
    // test evidence: the production closing worker does not resume processing.
    permit.send(b"late".to_vec());
    assert_eq!(receiver.try_recv().unwrap(), b"late");
    assert!(diagnostic_lines(&fixture).is_empty());
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().d, 0);
    drop(receiver);
    fixture.finish().await;
}

#[tokio::test]
async fn factory_real_echo_bills_only_successful_target_upload() {
    let fixture = Fixture::new(false, 4);
    let target = socket().await;
    let mut channel = UdpFactory::new().open(fixture.session(7)).unwrap();
    channel
        .requests
        .send(datagram(target.local_addr().unwrap(), b"query"))
        .await
        .unwrap();
    let (query, origin) = receive(&target).await;
    assert_eq!(query, b"query");
    target.send_to(b"raw-reply", origin).await.unwrap();
    let reply = response(&mut channel).await;
    assert_eq!(reply.payload, b"raw-reply");
    assert_eq!(reply.source, target.local_addr().unwrap());
    let counters = fixture.view.accounts[&7].meter.snapshot().unwrap();
    assert_eq!(counters.u, 5);
    assert_eq!(counters.d, 0);
    let events = fixture.services.events.capture().unwrap();
    assert_eq!(events.alive.len(), 1);
    assert_eq!(events.alive[0].user_id, 7);
    let lines = diagnostic_lines(&fixture);
    assert_eq!(
        diagnostic_totals(&lines, "target_send", "accepted", Some("none")),
        (1, 5)
    );
    assert_eq!(
        diagnostic_totals(&lines, "target_receive", "observed", Some("none")),
        (1, 9)
    );
    assert!(lines.iter().all(|line| !line.contains("outcome=dropped")));
    drop(channel);
    fixture.finish().await;
}

#[tokio::test]
async fn zero_length_udp_is_sent_and_returned_without_upload_charge() {
    let fixture = Fixture::new(false, 2);
    let target = socket().await;
    let mut channel = UdpFactory::new().open(fixture.session(7)).unwrap();
    channel
        .requests
        .send(datagram(target.local_addr().unwrap(), b""))
        .await
        .unwrap();
    let (query, origin) = receive(&target).await;
    assert!(query.is_empty());
    assert_eq!(target.send_to(b"", origin).await.unwrap(), 0);
    assert!(response(&mut channel).await.payload.is_empty());
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().d, 0);
    let lines = diagnostic_lines(&fixture);
    assert_eq!(
        diagnostic_totals(&lines, "target_send", "accepted", Some("none")),
        (1, 0)
    );
    assert_eq!(
        diagnostic_totals(&lines, "target_receive", "observed", Some("none")),
        (1, 0)
    );
    drop(channel);
    fixture.finish().await;
}

#[tokio::test]
async fn exact_target_source_filter_drops_other_port_without_downstream_billing() {
    let fixture = Fixture::new(false, 2);
    let target = socket().await;
    let stranger = socket().await;
    let mut channel = UdpFactory::new().open(fixture.session(7)).unwrap();
    channel
        .requests
        .send(datagram(target.local_addr().unwrap(), b"query"))
        .await
        .unwrap();
    let (_, origin) = receive(&target).await;
    stranger.send_to(b"stranger", origin).await.unwrap();
    assert!(
        timeout(Duration::from_millis(100), channel.responses.recv())
            .await
            .is_err()
    );
    target.send_to(b"trusted", origin).await.unwrap();
    assert_eq!(response(&mut channel).await.payload, b"trusted");
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().d, 0);
    let lines = diagnostic_lines(&fixture);
    assert_eq!(
        diagnostic_totals(&lines, "target_source", "dropped", Some("source_mismatch")),
        (1, 8)
    );
    assert_eq!(
        diagnostic_totals(&lines, "target_receive", "observed", Some("none")),
        (1, 7)
    );
    drop(channel);
    fixture.finish().await;
}

#[tokio::test]
async fn same_peer_users_and_same_user_sessions_have_distinct_target_sockets() {
    let fixture = Fixture::new(true, 4);
    let target = socket().await;
    let factory = UdpFactory::new();
    let mut first = factory.open(fixture.session(7)).unwrap();
    let mut second = factory.open(fixture.session(8)).unwrap();
    let mut third = factory.open(fixture.session(7)).unwrap();
    let mut origins = Vec::new();
    for (channel, payload) in [
        (&mut first, b"one".as_slice()),
        (&mut second, b"two"),
        (&mut third, b"three"),
    ] {
        channel
            .requests
            .send(datagram(target.local_addr().unwrap(), payload))
            .await
            .unwrap();
        let (bytes, origin) = receive(&target).await;
        target.send_to(&bytes, origin).await.unwrap();
        assert_eq!(response(channel).await.payload, payload);
        assert!(!origins.contains(&origin));
        origins.push(origin);
    }
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 8);
    assert_eq!(fixture.view.accounts[&8].meter.snapshot().unwrap().u, 3);
    drop((first, second, third));
    fixture.finish().await;
}

#[tokio::test]
async fn actual_socket_limit_does_not_close_an_existing_association() {
    let fixture = Fixture::new(false, 1);
    let target = socket().await;
    let other = socket().await;
    let mut channel = UdpFactory::new().open(fixture.session(7)).unwrap();
    channel
        .requests
        .send(datagram(target.local_addr().unwrap(), b"one"))
        .await
        .unwrap();
    let (_, origin) = receive(&target).await;
    assert_eq!(fixture.services.udp_slots.available_permits(), 0);
    channel
        .requests
        .send(datagram(other.local_addr().unwrap(), b"denied"))
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_millis(100), channel.responses.recv())
            .await
            .is_err()
    );
    no_packet(&other).await;
    target.send_to(b"still-live", origin).await.unwrap();
    assert_eq!(response(&mut channel).await.payload, b"still-live");
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 3);
    drop(channel);
    fixture.finish().await;
    assert_eq!(fixture.services.udp_slots.available_permits(), 1);
}

#[tokio::test]
async fn empty_sessions_share_a_global_limit_across_factory_instances() {
    let fixture = Fixture::new(false, 2);
    let mut first = UdpFactory::new().open(fixture.session(7)).unwrap();
    let second = UdpFactory::new().open(fixture.session(7)).unwrap();
    assert!(matches!(
        UdpFactory::new().open(fixture.session(7)),
        Err(TransportError::Limit)
    ));
    assert_eq!(fixture.services.udp_slots.available_permits(), 2);
    first.cancel.cancel();
    closed(&mut first).await;
    let third = UdpFactory::new().open(fixture.session(7)).unwrap();
    drop((first, second, third));
    fixture.finish().await;
    assert_eq!(fixture.services.udp_session_slots.available_permits(), 2);
}

#[tokio::test]
async fn revocation_stops_pending_receives_and_drops_late_responses() {
    let mut fixture = Fixture::new(false, 2);
    let target = socket().await;
    let meter = fixture.view.accounts[&7].meter.clone();
    let mut channel = UdpFactory::new().open(fixture.session(7)).unwrap();
    channel
        .requests
        .send(datagram(target.local_addr().unwrap(), b"before"))
        .await
        .unwrap();
    let (_, origin) = receive(&target).await;
    fixture.registry.retire_all().unwrap();
    closed(&mut channel).await;
    target.send_to(b"late", origin).await.unwrap();
    assert!(channel
        .requests
        .send(datagram(target.local_addr().unwrap(), b"after"))
        .await
        .is_err());
    assert_eq!(meter.snapshot().unwrap().u, 6);
    assert_eq!(meter.snapshot().unwrap().d, 0);
    fixture.finish().await;
}

#[tokio::test]
async fn channel_cancel_stops_all_targets_and_releases_both_budgets() {
    let fixture = Fixture::new(false, 3);
    let mut channel = UdpFactory::new().open(fixture.session(7)).unwrap();
    for _ in 0..2 {
        let target = socket().await;
        channel
            .requests
            .send(datagram(target.local_addr().unwrap(), b"x"))
            .await
            .unwrap();
        receive(&target).await;
    }
    channel.cancel.cancel();
    closed(&mut channel).await;
    assert_eq!(fixture.services.udp_slots.available_permits(), 3);
    assert_eq!(fixture.services.udp_session_slots.available_permits(), 3);
    fixture.finish().await;
}

#[tokio::test]
async fn inactive_session_and_associations_expire_after_sixty_seconds() {
    let fixture = Fixture::new(false, 2);
    let target = socket().await;
    let mut channel = UdpFactory::new().open(fixture.session(7)).unwrap();
    channel
        .requests
        .send(datagram(target.local_addr().unwrap(), b"one"))
        .await
        .unwrap();
    let (_, origin) = receive(&target).await;
    target.send_to(b"ready", origin).await.unwrap();
    response(&mut channel).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    closed(&mut channel).await;
    assert_eq!(fixture.services.udp_slots.available_permits(), 2);
    assert_eq!(fixture.services.udp_session_slots.available_permits(), 2);
    fixture.finish().await;
}

#[tokio::test]
async fn each_datagram_rechecks_both_carrier_and_logical_user_policy() {
    for carrier in [false, true] {
        let mut fixture = Fixture::new(true, 2);
        let target = socket().await;
        let policy = AccessPolicy::parse("127.0.0.1/32", "", "").unwrap();
        let mut config = fixture.view.config.as_ref().clone();
        let mut accounts = fixture.view.accounts.as_ref().clone();
        if carrier {
            config.policy = policy;
        } else {
            let user = accounts.get_mut(&7).unwrap();
            let mut configuration = user.config.as_ref().clone();
            configuration.policy = policy;
            user.config = Arc::new(configuration);
        }
        fixture.view = Arc::new(
            ListenerView::new(
                config,
                fixture.view.security.clone(),
                Arc::new(accounts),
                fixture.view.audit.clone(),
                CancellationToken::new(),
            )
            .unwrap(),
        );
        let mut channel = UdpFactory::new().open(fixture.session(7)).unwrap();
        channel
            .requests
            .send(datagram(target.local_addr().unwrap(), b"denied"))
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(100), channel.responses.recv())
                .await
                .is_err()
        );
        assert!(!channel.requests.is_closed());
        assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
        assert_eq!(fixture.services.udp_slots.available_permits(), 2);
        no_packet(&target).await;
        drop(channel);
        fixture.finish().await;
    }
}

fn cipher_key(view: &ListenerView) -> CipherKey {
    CipherKey::from_password(
        StreamMethod::parse(&view.config.settings.method).unwrap(),
        view.config.password.as_bytes(),
    )
    .unwrap()
}

fn tag(key: &[u8], bytes: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Md5> as Mac>::new_from_slice(key).unwrap();
    mac.update(bytes);
    mac.finalize().into_bytes().to_vec()
}

// Exact synthetic client fixture from rust-runtime-session/src/tests.rs.
fn client_wire(view: &ListenerView, uid: u32, plain: &[u8]) -> Vec<u8> {
    let key = cipher_key(view);
    let auth_key = if view.config.mode == jz_node_config::MultiUserMode::Ordinary {
        key.as_bytes().to_vec()
    } else {
        Md5::digest(view.accounts[&uid].config.password.as_bytes()).to_vec()
    };
    let mut bytes = plain.to_vec();
    bytes.extend_from_slice(&uid.to_le_bytes());
    bytes.extend_from_slice(&tag(&auth_key, &bytes)[..4]);
    jz_ssr_cipher::encrypt_udp(&key, &bytes).unwrap()
}

fn plain_reply(view: &ListenerView, wire: &[u8]) -> Vec<u8> {
    let key = cipher_key(view);
    let bytes = jz_ssr_cipher::decrypt_udp(&key, wire).unwrap().payload;
    let body = &bytes[..bytes.len() - 4];
    assert_eq!(&bytes[bytes.len() - 4..], &tag(key.as_bytes(), body)[..4]);
    body.to_vec()
}

struct Native {
    socket: Arc<UdpSocket>,
    updates: watch::Sender<Arc<ListenerView>>,
    cancel: CancellationToken,
    task: JoinHandle<Result<(), TransportError>>,
}

impl Native {
    async fn start(fixture: &Fixture) -> Self {
        let socket = Arc::new(socket().await);
        let (updates, views) = watch::channel(fixture.view.clone());
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run_listener(
            socket.clone(),
            views,
            fixture.services.clone(),
            Arc::new(UdpFactory::new()),
            cancel.clone(),
        ));
        Self {
            socket,
            updates,
            cancel,
            task,
        }
    }

    async fn send(
        &self,
        client: &UdpSocket,
        view: &ListenerView,
        uid: u32,
        target: SocketAddr,
        bytes: &[u8],
    ) {
        let plain = encode_udp_response(target, bytes).unwrap();
        client
            .send_to(
                &client_wire(view, uid, &plain),
                self.socket.local_addr().unwrap(),
            )
            .await
            .unwrap();
    }

    async fn stop(self) {
        self.cancel.cancel();
        timeout(WAIT, self.task).await.unwrap().unwrap().unwrap();
    }
}

#[tokio::test]
async fn native_echo_counts_complete_encoded_response_once() {
    let fixture = Fixture::new(false, 4);
    let native = Native::start(&fixture).await;
    let target = socket().await;
    let client = socket().await;
    native
        .send(
            &client,
            &fixture.view,
            7,
            target.local_addr().unwrap(),
            b"native",
        )
        .await;
    let (bytes, origin) = receive(&target).await;
    target.send_to(&bytes, origin).await.unwrap();
    let (wire, _) = receive(&client).await;
    assert_eq!(
        plain_reply(&fixture.view, &wire),
        encode_udp_response(target.local_addr().unwrap(), b"native").unwrap()
    );
    let counters = fixture.view.accounts[&7].meter.snapshot().unwrap();
    assert_eq!(counters.u, 6);
    assert_eq!(counters.d, wire.len() as u64);
    native.stop().await;
    fixture.finish().await;
}

#[tokio::test]
async fn native_same_peer_account_switch_cannot_send_old_target_response() {
    let fixture = Fixture::new(true, 3);
    let native = Native::start(&fixture).await;
    let target = socket().await;
    let client = socket().await;
    native
        .send(
            &client,
            &fixture.view,
            7,
            target.local_addr().unwrap(),
            b"first",
        )
        .await;
    let (_, first) = receive(&target).await;
    native
        .send(
            &client,
            &fixture.view,
            8,
            target.local_addr().unwrap(),
            b"second",
        )
        .await;
    let (_, second) = receive(&target).await;
    assert_ne!(first, second);
    target.send_to(b"old", first).await.unwrap();
    target.send_to(b"new", second).await.unwrap();
    let (wire, _) = receive(&client).await;
    assert_eq!(
        plain_reply(&fixture.view, &wire),
        encode_udp_response(target.local_addr().unwrap(), b"new").unwrap()
    );
    no_packet(&client).await;
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().d, 0);
    assert_eq!(
        fixture.view.accounts[&8].meter.snapshot().unwrap().d,
        wire.len() as u64
    );
    native.stop().await;
    fixture.finish().await;
}

#[tokio::test]
async fn native_refresh_retains_target_socket_and_applies_new_audit_to_every_packet() {
    let mut fixture = Fixture::new(false, 4);
    let native = Native::start(&fixture).await;
    let target = socket().await;
    let client = socket().await;
    native
        .send(
            &client,
            &fixture.view,
            7,
            target.local_addr().unwrap(),
            b"first",
        )
        .await;
    let (_, first) = receive(&target).await;
    let accounts = fixture.registry.apply(&fixture.snapshot).unwrap().accounts;
    fixture.view = Arc::new(
        fixture
            .view
            .refresh(
                fixture
                    .view
                    .security
                    .refresh_users(fixture.snapshot.users())
                    .unwrap(),
                accounts,
                AuditMatcher::new(
                    &AuditRules::from_api(&json!([{"id":41,"type":1,"regex":"blocked-marker"}]))
                        .unwrap(),
                )
                .unwrap(),
            )
            .unwrap(),
    );
    native.updates.send(fixture.view.clone()).unwrap();
    native
        .send(
            &client,
            &fixture.view,
            7,
            target.local_addr().unwrap(),
            b"blocked-marker",
        )
        .await;
    no_packet(&target).await;
    native
        .send(
            &client,
            &fixture.view,
            7,
            target.local_addr().unwrap(),
            b"second",
        )
        .await;
    let (bytes, second) = receive(&target).await;
    assert_eq!(bytes, b"second");
    assert_eq!(first, second);
    let events = fixture.services.events.capture().unwrap();
    assert_eq!(events.detected.len(), 1);
    assert_eq!(events.detected[0].list_id, 41);
    native.stop().await;
    fixture.finish().await;
}

#[tokio::test]
async fn cancelled_view_does_not_stop_physical_listener_before_new_generation() {
    let mut fixture = Fixture::new(false, 4);
    let native = Native::start(&fixture).await;
    let target = socket().await;
    let client = socket().await;
    native
        .send(
            &client,
            &fixture.view,
            7,
            target.local_addr().unwrap(),
            b"before",
        )
        .await;
    receive(&target).await;
    fixture.view.cancel.cancel();
    fixture.view.tasks.close();
    timeout(WAIT, fixture.view.tasks.wait()).await.unwrap();
    assert!(!native.task.is_finished());
    native
        .send(
            &client,
            &fixture.view,
            7,
            target.local_addr().unwrap(),
            b"gap",
        )
        .await;
    no_packet(&target).await;
    let security = ListenerSecurity::new(
        &fixture.view.config,
        fixture.snapshot.users(),
        2,
        fixture.services.clock.now().unwrap().unix_seconds,
    )
    .unwrap();
    fixture.view = Arc::new(
        ListenerView::new(
            fixture.view.config.as_ref().clone(),
            security,
            fixture.view.accounts.clone(),
            fixture.view.audit.clone(),
            CancellationToken::new(),
        )
        .unwrap(),
    );
    native.updates.send(fixture.view.clone()).unwrap();
    native
        .send(
            &client,
            &fixture.view,
            7,
            target.local_addr().unwrap(),
            b"after",
        )
        .await;
    let (bytes, origin) = receive(&target).await;
    assert_eq!(bytes, b"after");
    target.send_to(b"works", origin).await.unwrap();
    receive(&client).await;
    native.stop().await;
    fixture.finish().await;
}

#[tokio::test]
async fn invalid_native_auth_padding_mode_and_zero_port_never_bill() {
    let fixture = Fixture::new(false, 4);
    let native = Native::start(&fixture).await;
    let target = socket().await;
    let client = socket().await;
    let address = native.socket.local_addr().unwrap();
    client.send_to(b"not-authenticated", address).await.unwrap();
    let valid = encode_udp_response(target.local_addr().unwrap(), b"blocked").unwrap();
    let padding = [vec![0x81], valid.clone()].concat();
    let mut mode = valid.clone();
    mode[0] |= 8;
    let mut zero = valid;
    zero[5] = 0;
    zero[6] = 0;
    for plain in [padding, mode, zero] {
        client
            .send_to(&client_wire(&fixture.view, 7, &plain), address)
            .await
            .unwrap();
    }
    no_packet(&target).await;
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().d, 0);
    assert_eq!(fixture.services.udp_slots.available_permits(), 4);
    native.stop().await;
    let lines = diagnostic_lines(&fixture);
    assert_eq!(
        diagnostic_totals(&lines, "native_receive", "observed", Some("none")).0,
        4
    );
    assert_eq!(
        diagnostic_totals(&lines, "native_decode", "dropped", None).0,
        4
    );
    assert_eq!(
        diagnostic_totals(&lines, "authenticated", "accepted", None),
        (0, 0)
    );
    assert!(lines.iter().all(|line| line.contains("scope=node")
        && !line.contains("user_id")
        && !line.contains("127.0.0.1")
        && !line.contains("fixture-password")));
    fixture.finish().await;
}

#[tokio::test]
async fn repeated_authenticated_native_datagrams_are_not_silently_deduplicated() {
    let fixture = Fixture::new(false, 4);
    let native = Native::start(&fixture).await;
    let target = socket().await;
    let client = socket().await;
    let plain = encode_udp_response(target.local_addr().unwrap(), b"same").unwrap();
    let wire = client_wire(&fixture.view, 7, &plain);
    for _ in 0..2 {
        client
            .send_to(&wire, native.socket.local_addr().unwrap())
            .await
            .unwrap();
        assert_eq!(receive(&target).await.0, b"same");
    }
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 8);
    native.stop().await;
    fixture.finish().await;
}

#[tokio::test]
async fn requests_are_bounded_at_thirty_two_before_any_worker_runs() {
    let fixture = Fixture::new(false, 2);
    let target = socket().await;
    let mut channel = UdpFactory::new().open(fixture.session(7)).unwrap();
    // The current-thread executor cannot poll the spawned worker between these
    // synchronous sends; this proves queue capacity without a timing race.
    for _ in 0..32 {
        assert!(channel
            .requests
            .try_send(datagram(target.local_addr().unwrap(), b"x"))
            .is_ok());
    }
    assert!(matches!(
        channel
            .requests
            .try_send(datagram(target.local_addr().unwrap(), b"x")),
        Err(tokio::sync::mpsc::error::TrySendError::Full(_))
    ));
    channel.cancel.cancel();
    closed(&mut channel).await;
    no_packet(&target).await;
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
    fixture.finish().await;
}

#[tokio::test]
async fn a_slow_dns_peer_does_not_block_another_native_peer() {
    let mut fixture = Fixture::new(false, 4);
    let dns = socket().await;
    fixture.services = Arc::new(
        Services::new(
            DnsResolver::with_server_addresses_and_ipv6([dns.local_addr().unwrap(); 2], false)
                .unwrap(),
            4,
            4,
        )
        .unwrap(),
    );
    let native = Native::start(&fixture).await;
    let slow = socket().await;
    let fast = socket().await;
    let target = socket().await;
    let domain = b"waiting.fixture.test.";
    let mut plain = vec![3, domain.len() as u8];
    plain.extend_from_slice(domain);
    plain.extend_from_slice(&target.local_addr().unwrap().port().to_be_bytes());
    plain.extend_from_slice(b"waiting");
    slow.send_to(
        &client_wire(&fixture.view, 7, &plain),
        native.socket.local_addr().unwrap(),
    )
    .await
    .unwrap();
    // Receive the actual query and deliberately withhold its answer.
    receive(&dns).await;
    native
        .send(
            &fast,
            &fixture.view,
            7,
            target.local_addr().unwrap(),
            b"fast",
        )
        .await;
    let (bytes, origin) = timeout(Duration::from_secs(1), receive(&target))
        .await
        .unwrap();
    assert_eq!(bytes, b"fast");
    target.send_to(b"ready", origin).await.unwrap();
    receive(&fast).await;
    no_packet(&slow).await;
    native.stop().await;
    fixture.finish().await;
}

#[tokio::test]
async fn failed_native_client_send_counts_one_encoded_response_without_replay() {
    let fixture = Fixture::new(false, 2);
    let native = Native::start(&fixture).await;
    let target = socket().await;
    let client = socket().await;
    native
        .send(
            &client,
            &fixture.view,
            7,
            target.local_addr().unwrap(),
            b"q",
        )
        .await;
    let (_, origin) = receive(&target).await;
    // The target IPv4 datagram fits 65,507 bytes. Adding source header and
    // the existing codec overhead makes the client IPv4 send exceed that bound.
    let payload = vec![0x5a; 65_500];
    let plain = encode_udp_response(target.local_addr().unwrap(), &payload).unwrap();
    let encoded_length = fixture.view.security.encode_udp(&plain).unwrap().len();
    assert!(encoded_length > 65_507);
    target.send_to(&payload, origin).await.unwrap();
    timeout(WAIT, async {
        while fixture.view.accounts[&7].meter.snapshot().unwrap().d == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    no_packet(&client).await;
    assert_eq!(
        fixture.view.accounts[&7].meter.snapshot().unwrap().d,
        encoded_length as u64
    );
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 1);
    native.stop().await;
    fixture.finish().await;
}

#[tokio::test]
async fn failed_target_datagram_does_not_kill_another_target_on_the_same_channel() {
    let fixture = Fixture::new(false, 2);
    let good = socket().await;
    let bad = socket().await;
    let mut channel = UdpFactory::new().open(fixture.session(7)).unwrap();
    channel
        .requests
        .send(datagram(good.local_addr().unwrap(), b"one"))
        .await
        .unwrap();
    let (_, origin) = receive(&good).await;
    good.send_to(b"ready", origin).await.unwrap();
    response(&mut channel).await;
    channel
        .requests
        .send(datagram(bad.local_addr().unwrap(), &vec![0x5a; 65_535]))
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_millis(100), channel.responses.recv())
            .await
            .is_err()
    );
    no_packet(&bad).await;
    channel
        .requests
        .send(datagram(good.local_addr().unwrap(), b"two"))
        .await
        .unwrap();
    let (bytes, second_origin) = receive(&good).await;
    assert_eq!(origin, second_origin);
    assert_eq!(bytes, b"two");
    good.send_to(b"still-alive", second_origin).await.unwrap();
    assert_eq!(response(&mut channel).await.payload, b"still-alive");
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 6);
    drop(channel);
    fixture.finish().await;
}

#[tokio::test]
async fn ipv6_target_round_trip_keeps_exact_source_address_and_port() {
    let fixture = Fixture::new(false, 2);
    let target = UdpSocket::bind("[::1]:0").await.unwrap();
    let mut channel = UdpFactory::new().open(fixture.session(7)).unwrap();
    channel
        .requests
        .send(datagram(target.local_addr().unwrap(), b"ipv6"))
        .await
        .unwrap();
    let (bytes, origin) = receive(&target).await;
    assert!(origin.is_ipv6());
    target.send_to(&bytes, origin).await.unwrap();
    let reply = response(&mut channel).await;
    assert_eq!(reply.source, target.local_addr().unwrap());
    assert_eq!(reply.payload, b"ipv6");
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 4);
    drop(channel);
    fixture.finish().await;
}

#[tokio::test]
async fn naturally_expired_target_reopens_on_first_request_while_other_target_stays_live() {
    let fixture = Fixture::new(false, 2);
    let idle = socket().await;
    let anchor = socket().await;
    let mut channel = UdpFactory::new().open(fixture.session(7)).unwrap();
    for target in [&idle, &anchor] {
        channel
            .requests
            .send(datagram(target.local_addr().unwrap(), b"before"))
            .await
            .unwrap();
        let (_, origin) = receive(target).await;
        target.send_to(b"ready", origin).await.unwrap();
        response(&mut channel).await;
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(59)).await;
    tokio::time::resume();
    channel
        .requests
        .send(datagram(anchor.local_addr().unwrap(), b"keep-live"))
        .await
        .unwrap();
    let (_, anchor_origin) = receive(&anchor).await;
    anchor.send_to(b"alive", anchor_origin).await.unwrap();
    response(&mut channel).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(2)).await;
    timeout(WAIT, async {
        while fixture.services.udp_slots.available_permits() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::time::resume();
    channel
        .requests
        .send(datagram(idle.local_addr().unwrap(), b"first-after-idle"))
        .await
        .unwrap();
    let (bytes, origin) = receive(&idle).await;
    assert_eq!(bytes, b"first-after-idle");
    idle.send_to(b"reopened", origin).await.unwrap();
    assert_eq!(response(&mut channel).await.payload, b"reopened");
    anchor.send_to(b"unchanged", anchor_origin).await.unwrap();
    assert_eq!(response(&mut channel).await.payload, b"unchanged");
    drop(channel);
    fixture.finish().await;
    assert_eq!(fixture.services.udp_slots.available_permits(), 2);
}

#[tokio::test]
async fn naturally_expired_native_peer_reopens_on_its_first_datagram() {
    let fixture = Fixture::new(false, 2);
    let native = Native::start(&fixture).await;
    let target = socket().await;
    let idle_client = socket().await;
    let anchor_client = socket().await;
    for client in [&idle_client, &anchor_client] {
        native
            .send(
                client,
                &fixture.view,
                7,
                target.local_addr().unwrap(),
                b"before",
            )
            .await;
        let (_, origin) = receive(&target).await;
        target.send_to(b"ready", origin).await.unwrap();
        receive(client).await;
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(59)).await;
    tokio::time::resume();
    native
        .send(
            &anchor_client,
            &fixture.view,
            7,
            target.local_addr().unwrap(),
            b"keep-live",
        )
        .await;
    let (_, anchor_origin) = receive(&target).await;
    target.send_to(b"alive", anchor_origin).await.unwrap();
    receive(&anchor_client).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(2)).await;
    timeout(WAIT, async {
        // The remaining live peer owns exactly dispatcher + session + target.
        // Wait for the expired dispatcher's actual exit, not only its inner
        // session permit release, before testing the very first new datagram.
        while fixture.services.udp_session_slots.available_permits() != 1
            || fixture.services.tasks.len() != 3
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::time::resume();
    native
        .send(
            &idle_client,
            &fixture.view,
            7,
            target.local_addr().unwrap(),
            b"first-after-idle",
        )
        .await;
    let (bytes, origin) = receive(&target).await;
    assert_eq!(bytes, b"first-after-idle");
    target.send_to(b"reopened", origin).await.unwrap();
    let (wire, _) = receive(&idle_client).await;
    assert_eq!(
        plain_reply(&fixture.view, &wire),
        encode_udp_response(target.local_addr().unwrap(), b"reopened").unwrap()
    );
    target.send_to(b"unchanged", anchor_origin).await.unwrap();
    receive(&anchor_client).await;
    native.stop().await;
    fixture.finish().await;
    assert_eq!(fixture.services.udp_session_slots.available_permits(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_native_peers_keep_independent_live_entries_and_exact_counters() {
    let fixture = Fixture::new(false, 24);
    let native = Native::start(&fixture).await;
    let listener = native.socket.local_addr().unwrap();
    let target = socket().await;
    let address = target.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        for _ in 0..60 {
            let (payload, source) = receive(&target).await;
            target.send_to(&payload, source).await.unwrap();
        }
    });
    let mut clients = tokio::task::JoinSet::new();
    for client_id in 0..20 {
        let view = fixture.view.clone();
        clients.spawn(async move {
            let client = socket().await;
            let mut uploaded = 0;
            let mut downloaded = 0;
            for round in 0..3 {
                let payload = format!("synthetic-peer-{client_id}-round-{round}").into_bytes();
                let plain = encode_udp_response(address, &payload).unwrap();
                client
                    .send_to(&client_wire(&view, 7, &plain), listener)
                    .await
                    .unwrap();
                let (wire, source) = receive(&client).await;
                assert_eq!(source, listener);
                assert_eq!(plain_reply(&view, &wire), plain);
                uploaded += payload.len() as u64;
                downloaded += wire.len() as u64;
            }
            (uploaded, downloaded)
        });
    }
    let mut uploaded = 0;
    let mut downloaded = 0;
    while let Some(result) = clients.join_next().await {
        let (up, down) = result.unwrap();
        uploaded += up;
        downloaded += down;
    }
    timeout(WAIT, target_task).await.unwrap().unwrap();
    let counters = fixture.view.accounts[&7].meter.snapshot().unwrap();
    assert_eq!(counters.u, uploaded);
    assert_eq!(counters.d, downloaded);
    native.stop().await;
    fixture.finish().await;
    assert_eq!(fixture.services.udp_slots.available_permits(), 24);
    assert_eq!(fixture.services.udp_session_slots.available_permits(), 24);
}

#[path = "proxy_tests.rs"]
mod proxy_tests;
