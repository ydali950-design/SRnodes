use super::*;
use jz_node_config::{AuditRules, MuTemplate, NodeSnapshot};
use jz_runtime_core::AccountRegistry;
use jz_runtime_net::{AuditMatcher, DnsResolver, TcpRateLimiter};
use jz_runtime_session::ListenerSecurity;
use jz_runtime_transport::{DatagramChannel, DatagramResponse};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

pub(super) fn setup() -> (AccountRegistry, SessionContext) {
    setup_mode(false)
}

fn setup_mode(multi_user: bool) -> (AccountRegistry, SessionContext) {
    let mut node = json!({"node_speedlimit":0,"traffic_rate":1,"mu_only":-1,"sort":0});
    let user = json!({"id":7,"port":31007,"passwd":"synthetic-transport-password",
        "method":"chacha20-ietf","protocol":"auth_aes128_md5","obfs":"tls1.2_ticket_auth",
        "protocol_param":"","obfs_param":"","forbidden_ip":"","forbidden_port":"",
        "disconnect_ip":"","is_multi_user":0,"node_speedlimit":0,"u":0,"d":0});
    let mut users = vec![user.clone()];
    if multi_user {
        node["mu_only"] = json!(1);
        let mut carrier = user;
        carrier["id"] = json!(8);
        carrier["port"] = json!(32008);
        carrier["passwd"] = json!("synthetic-carrier-password");
        carrier["is_multi_user"] = json!(2);
        users.push(carrier);
    }
    let snapshot = NodeSnapshot::from_api(
        &node,
        &json!(users),
        &MuTemplate::new("%5m%id.%suffix", "fixture.test").unwrap(),
    )
    .unwrap();
    let mut registry = AccountRegistry::new().unwrap();
    let accounts = registry.apply(&snapshot).unwrap().accounts;
    let config = snapshot.listeners()[0].clone();
    let services = Arc::new(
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
    let context =
        SessionContext::authenticated(view, services, 7, "127.0.0.1:42001".parse().unwrap())
            .unwrap();
    (registry, context)
}

// These tests exercise transport and accounting after authentication. Actual
// SSR wire interoperability is tested externally by the root with Mihomo.
struct Plain;
impl Codec for Plain {
    fn receive(&mut self, wire: &[u8], _: AuthTime) -> Result<DecodedTcp, SessionError> {
        Ok(DecodedTcp {
            control: Vec::new(),
            plaintext: wire.to_vec(),
            user_id: Some(7),
        })
    }
    fn encode(&mut self, bytes: &[u8], _: u32) -> Result<Vec<u8>, SessionError> {
        Ok(bytes.to_vec())
    }
    fn finish(&mut self) -> Result<(), SessionError> {
        Ok(())
    }
}

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, accepted) = tokio::try_join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    )
    .unwrap();
    (client, accepted.0)
}

fn pump(
    client: TcpStream,
    target: TcpStream,
    context: SessionContext,
    initial: Vec<u8>,
) -> JoinHandle<Result<(), TransportError>> {
    tokio::spawn(async move {
        let (read, write) = client.into_split();
        let mut write = TcpDownload::handshake(write);
        write.bind_authenticated(&context.account)?;
        let trace = context.services.tcp_diagnostics.begin();
        let result = context
            .guard(tcp::drive(
                &mut Plain,
                read,
                write,
                target,
                Queue::default(),
                tcp::ClientInput {
                    payload: initial,
                    buffer: vec![0; STREAM_BUFFER],
                },
                &context,
                trace.probe(),
            ))
            .await;
        trace.finish(&result);
        result
    })
}

async fn bounded(task: impl Future<Output = ()>) {
    timeout(Duration::from_secs(15), task)
        .await
        .expect("socket test timed out");
}

struct NoDatagrams;
impl DatagramFactory for NoDatagrams {
    fn open(&self, _: SessionContext) -> Result<DatagramChannel, TransportError> {
        Err(TransportError::State)
    }
}

#[test]
fn padding_target_and_payload_are_kept_atomic_for_audit() {
    let bytes = [0x80, 2, 0xaa, 0xbb, 1, 127, 0, 0, 1, 0, 80, b'p'];
    for size in 0..11 {
        assert!(initial_request(&bytes[..size]).unwrap().is_none());
    }
    let (header, payload, audit) = initial_request(&bytes).unwrap().unwrap();
    assert_eq!(header.port, 80);
    assert_eq!(payload, b"p");
    assert_eq!(audit, bytes[4..]);
}

#[test]
fn queues_and_initial_parser_enforce_limits() {
    let mut queue = Queue::default();
    queue.push(vec![0; queue::QUEUE_LIMIT], false).unwrap();
    assert!(matches!(
        queue.push(vec![1], false),
        Err(TransportError::Limit)
    ));
    let mut bytes = vec![0; header::MAX_DECODE_BUFFER];
    assert!(matches!(
        append(&mut bytes, &[1]),
        Err(TransportError::Limit)
    ));
}

#[tokio::test]
async fn tcp_upload_half_close_preserves_target_response_and_exact_counters() {
    bounded(async {
        let (_registry, context) = setup();
        context.services.tcp_diagnostics.start();
        let (mut client, relay_client) = pair().await;
        let (relay_target, mut target) = pair().await;
        let task = pump(
            relay_client,
            relay_target,
            context.clone(),
            b"initial-".to_vec(),
        );
        let peer = tokio::spawn(async move {
            let mut received = Vec::new();
            target.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"initial-body");
            target.write_all(b"reply-after-eof").await.unwrap();
            target.shutdown().await.unwrap();
        });
        client.write_all(b"body").await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply-after-eof");
        assert!(task.await.unwrap().is_ok());
        peer.await.unwrap();
        let counters = context.user.meter.snapshot().unwrap();
        assert_eq!(counters.u, 12);
        assert_eq!(counters.d, 15);
        let lines = context.services.tcp_diagnostics.take();
        let line = lines
            .iter()
            .find(|line| line.starts_with("event=tcp_session "))
            .unwrap();
        assert!(line.contains("phase=end reason=completed "));
        assert!(line.contains("client_eof=1 target_eof=1 "));
        // Initial plaintext was already consumed by the handshake. It belongs
        // to target writes, not to the relay's client read byte counter.
        assert!(line.contains("client_read_bytes=4 target_write_bytes=12 "));
    })
    .await;
}

#[tokio::test]
async fn target_half_close_does_not_discard_later_client_upload() {
    bounded(async {
        let (_registry, context) = setup();
        let (mut client, relay_client) = pair().await;
        let (relay_target, mut target) = pair().await;
        let task = pump(relay_client, relay_target, context.clone(), Vec::new());
        target.shutdown().await.unwrap();
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        client.write_all(b"late-upload").await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        target.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"late-upload");
        assert!(task.await.unwrap().is_ok());
        let counters = context.user.meter.snapshot().unwrap();
        assert_eq!(counters.u, 11);
        assert_eq!(counters.d, 0);
    })
    .await;
}

#[tokio::test]
async fn target_half_close_discards_only_sendback_and_keeps_same_decode_upload() {
    struct Sendback {
        empty_first: bool,
        empty_seen: Arc<tokio::sync::Notify>,
    }
    impl Codec for Sendback {
        fn receive(&mut self, wire: &[u8], _: AuthTime) -> Result<DecodedTcp, SessionError> {
            let plaintext = if std::mem::take(&mut self.empty_first) {
                self.empty_seen.notify_one();
                Vec::new()
            } else {
                wire.to_vec()
            };
            Ok(DecodedTcp {
                control: b"sendback".to_vec(),
                plaintext,
                user_id: Some(7),
            })
        }
        fn encode(&mut self, bytes: &[u8], _: u32) -> Result<Vec<u8>, SessionError> {
            Ok(bytes.to_vec())
        }
        fn finish(&mut self) -> Result<(), SessionError> {
            Ok(())
        }
    }
    bounded(async {
        let (_registry, context) = setup();
        let (mut client, relay_client) = pair().await;
        let (relay_target, mut target) = pair().await;
        let empty_seen = Arc::new(tokio::sync::Notify::new());
        let mut codec = Sendback {
            empty_first: true,
            empty_seen: empty_seen.clone(),
        };
        let session = context.clone();
        let task = tokio::spawn(async move {
            let (read, write) = relay_client.into_split();
            let mut write = TcpDownload::handshake(write);
            write.bind_authenticated(&session.account)?;
            session
                .guard(tcp::drive(
                    &mut codec,
                    read,
                    write,
                    relay_target,
                    Queue::default(),
                    tcp::ClientInput {
                        payload: Vec::new(),
                        buffer: vec![0; STREAM_BUFFER],
                    },
                    &session,
                    jz_runtime_transport::TcpProbe::default(),
                ))
                .await
        });
        target.shutdown().await.unwrap();
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        // A private codec seam emits a control-only decode, then a decode
        // containing both control and valid plaintext after the observed FIN.
        client.write_all(b"x").await.unwrap();
        empty_seen.notified().await;
        client.write_all(b"late-upload").await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        target.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"late-upload");
        assert!(task.await.unwrap().is_ok());
        let counters = context.user.meter.snapshot().unwrap();
        assert_eq!((counters.u, counters.d), (11, 0));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn target_reads_continue_while_upload_socket_is_backpressured() {
    bounded(async {
        const SIZE: usize = 8 * 1024 * 1024;
        let (_registry, context) = setup();
        let (client, relay_client) = pair().await;
        let (relay_target, mut target) = pair().await;
        let task = pump(relay_client, relay_target, context.clone(), Vec::new());
        // Target deliberately writes its whole response before reading upload.
        // A relay blocked in target.write_all cannot drain this response.
        let peer = tokio::spawn(async move {
            target.write_all(&vec![0x42; SIZE]).await.unwrap();
            target.shutdown().await.unwrap();
            let mut received = Vec::new();
            target.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, vec![0x24; SIZE]);
        });
        let (mut read, mut write) = client.into_split();
        let sender = async {
            write.write_all(&vec![0x24; SIZE]).await.unwrap();
            write.shutdown().await.unwrap();
        };
        let receiver = async {
            let mut received = Vec::new();
            read.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, vec![0x42; SIZE]);
        };
        tokio::join!(sender, receiver);
        peer.await.unwrap();
        assert!(task.await.unwrap().is_ok());
        let counters = context.user.meter.snapshot().unwrap();
        assert_eq!((counters.u, counters.d), (SIZE as u64, SIZE as u64));
    })
    .await;
}

#[tokio::test]
async fn account_and_listener_cancellation_interrupt_idle_socket_reads() {
    bounded(async {
        for retire in [false, true] {
            let (mut registry, context) = setup();
            let (_client, relay_client) = pair().await;
            let (relay_target, _target) = pair().await;
            let task = pump(relay_client, relay_target, context.clone(), Vec::new());
            tokio::task::yield_now().await;
            if retire {
                registry.retire_all().unwrap();
            } else {
                context.view.cancel.cancel();
                assert!(context.account.ensure_active().is_ok());
            }
            assert!(matches!(
                timeout(Duration::from_secs(1), task)
                    .await
                    .unwrap()
                    .unwrap(),
                Err(error) if matches!(error.root_cause(), TransportError::Cancelled)
            ));
        }
    })
    .await;
}

#[tokio::test]
async fn diagnostic_owner_records_outer_guard_cancellation_after_bidirectional_io() {
    bounded(async {
        let (_registry, context) = setup();
        context.services.tcp_diagnostics.start();
        let (mut client, relay_client) = pair().await;
        let (relay_target, mut target) = pair().await;
        let task = pump(relay_client, relay_target, context.clone(), Vec::new());
        client.write_all(b"hello").await.unwrap();
        let mut upload = [0; 5];
        target.read_exact(&mut upload).await.unwrap();
        assert_eq!(&upload, b"hello");
        target.write_all(b"welcome").await.unwrap();
        let mut download = [0; 7];
        client.read_exact(&mut download).await.unwrap();
        assert_eq!(&download, b"welcome");
        context.view.cancel.cancel();
        assert!(matches!(
            task.await.unwrap(),
            Err(TransportError::Cancelled)
        ));
        let lines = context.services.tcp_diagnostics.take();
        let sessions: Vec<_> = lines
            .iter()
            .filter(|line| line.starts_with("event=tcp_session "))
            .collect();
        assert_eq!(sessions.len(), 1);
        let line = sessions[0];
        assert!(line.contains("phase=end reason=cancelled "));
        for field in [
            "client_read_bytes=5 ",
            "target_write_bytes=5 ",
            "target_read_bytes=7 ",
            "client_write_bytes=7 ",
        ] {
            assert!(line.contains(field), "missing fixed metric {field}");
        }
        assert!(line.contains("client_eof=0 target_eof=0 "));
    })
    .await;
}

#[tokio::test]
async fn unauthenticated_eof_cannot_connect_or_charge_a_user() {
    bounded(async {
        let (_registry, context) = setup();
        let (mut client, relay_client) = pair().await;
        client.shutdown().await.unwrap();
        let error = run_connection(
            relay_client,
            context.peer,
            context.view.clone(),
            context.services.clone(),
            Arc::new(NoDatagrams),
        )
        .await
        .unwrap_err();
        assert!(matches!(error.root_cause(), TransportError::EmptyInput));
        assert_eq!(error.location().unwrap().0, ConnectionStage::Handshake);
        assert_eq!(
            error.outcome(),
            jz_runtime_transport::ConnectionOutcome::Closed
        );
        let counters = context.user.meter.snapshot().unwrap();
        assert_eq!((counters.u, counters.d), (0, 0));
        assert!(context.services.events.capture().unwrap().alive.is_empty());
    })
    .await;
}

#[tokio::test]
async fn silent_unauthenticated_connection_has_fixed_handshake_deadline() {
    let (_registry, context) = setup();
    let (_client, relay_client) = pair().await;
    tokio::time::pause();
    let task = tokio::spawn(run_connection(
        relay_client,
        context.peer,
        context.view.clone(),
        context.services.clone(),
        Arc::new(NoDatagrams),
    ));
    tokio::task::yield_now().await;
    tokio::time::advance(HANDSHAKE_TIMEOUT + Duration::from_secs(1)).await;
    let error = task.await.unwrap().unwrap_err();
    assert!(matches!(error.root_cause(), TransportError::Timeout));
    let (stage, elapsed_ms) = error.location().unwrap();
    assert_eq!(stage, ConnectionStage::Handshake);
    assert!((10_000..=11_000).contains(&elapsed_ms));
    let counters = context.user.meter.snapshot().unwrap();
    assert_eq!((counters.u, counters.d), (0, 0));
}

struct ShortWriter {
    blocked: bool,
    bytes: Vec<u8>,
}
impl AsyncWrite for ShortWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.blocked {
            return Poll::Pending;
        }
        let count = bytes.len().min(2);
        this.bytes.extend_from_slice(&bytes[..count]);
        Poll::Ready(Ok(count))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn fifo_preserves_controls_and_charges_target_once_across_pending_and_short_writes() {
    let (_registry, context) = setup();
    let mut queue = Queue::default();
    queue.push(b"CTRL".to_vec(), false).unwrap();
    queue.push(b"target".to_vec(), true).unwrap();
    queue.push(b"ACK".to_vec(), false).unwrap();
    let mut writer = ShortWriter {
        blocked: false,
        bytes: Vec::new(),
    };
    queue
        .write(&mut writer, Some(&context.account))
        .await
        .unwrap();
    queue
        .write(&mut writer, Some(&context.account))
        .await
        .unwrap();
    assert_eq!(context.user.meter.snapshot().unwrap().d, 0);
    writer.blocked = true;
    for _ in 0..5 {
        let mut attempt = Box::pin(queue.write(&mut writer, Some(&context.account)));
        assert!(attempt
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
    }
    assert_eq!(context.user.meter.snapshot().unwrap().d, 6);
    writer.blocked = false;
    while !queue.is_empty() {
        queue
            .write(&mut writer, Some(&context.account))
            .await
            .unwrap();
    }
    assert_eq!(writer.bytes, b"CTRLtargetACK");
    assert_eq!(context.user.meter.snapshot().unwrap().d, 6);
}

#[tokio::test]
async fn connect_falls_back_only_before_any_payload_is_written() {
    bounded(async {
        let (_registry, context) = setup();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut target = connect(
            &context,
            vec![
                "127.0.0.1:0".parse().unwrap(),
                listener.local_addr().unwrap(),
            ],
        )
        .await
        .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        target.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.unwrap();
        assert!(bytes.is_empty());
        assert_eq!(context.user.meter.snapshot().unwrap().u, 0);
    })
    .await;
}

fn datagram_channel() -> (
    DatagramChannel,
    tokio::sync::mpsc::Receiver<header::UdpDatagram>,
    tokio::sync::mpsc::Sender<Result<DatagramResponse, TransportError>>,
) {
    let (requests, receive) = tokio::sync::mpsc::channel(1);
    let (send, responses) = tokio::sync::mpsc::channel(1);
    (
        DatagramChannel {
            requests,
            responses,
            cancel: CancellationToken::new(),
        },
        receive,
        send,
    )
}

struct OneChannel(Mutex<Option<DatagramChannel>>);
impl DatagramFactory for OneChannel {
    fn open(&self, _: SessionContext) -> Result<DatagramChannel, TransportError> {
        self.0
            .lock()
            .map_err(|_| TransportError::State)?
            .take()
            .ok_or(TransportError::State)
    }
}

fn one_channel(channel: DatagramChannel) -> Arc<dyn DatagramFactory> {
    Arc::new(OneChannel(Mutex::new(Some(channel))))
}

fn pump_datagrams(
    stream: TcpStream,
    context: SessionContext,
    channel: DatagramChannel,
) -> JoinHandle<Result<(), TransportError>> {
    tokio::spawn(async move {
        let (read, write) = stream.into_split();
        let mut write = TcpDownload::handshake(write);
        write.bind_authenticated(&context.account)?;
        context
            .guard(udp::drive(
                &mut Plain,
                read,
                write,
                one_channel(channel),
                Queue::default(),
                Vec::new(),
                &context,
            ))
            .await
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_carrier_finishes_large_upload_before_reading_independent_responses() {
    bounded(async {
        const FRAMES: usize = 512;
        const PAYLOAD: usize = 16 * 1024;
        let (_registry, context) = setup();
        let (mut client, relay_client) = pair().await;
        #[cfg(unix)]
        socket2::SockRef::from(&client)
            .set_recv_buffer_size(64 * 1024)
            .unwrap();
        let (channel, mut requests, responses) = datagram_channel();
        let task = pump_datagrams(relay_client, context.clone(), channel);
        let source: SocketAddr = "127.0.0.1:5300".parse().unwrap();
        let request = header::encode_udp_over_tcp_response(source, &vec![0x24; PAYLOAD]).unwrap();
        let response = header::encode_udp_over_tcp_response(source, &vec![0x42; PAYLOAD]).unwrap();
        let peer = tokio::spawn(async move {
            let receive = async {
                for _ in 0..FRAMES {
                    assert_eq!(requests.recv().await.unwrap().payload, vec![0x24; PAYLOAD]);
                }
            };
            let send = async {
                for _ in 0..FRAMES {
                    responses
                        .send(Ok(DatagramResponse {
                            source,
                            payload: vec![0x42; PAYLOAD],
                        }))
                        .await
                        .unwrap();
                }
            };
            tokio::join!(receive, send);
        });
        // Target requests and responses advance independently. The client
        // deliberately sends8MiB before reading even its first reply frame.
        for _ in 0..FRAMES {
            client.write_all(&request).await.unwrap();
        }
        client.shutdown().await.unwrap();
        let mut received = vec![0; response.len()];
        for _ in 0..FRAMES {
            client.read_exact(&mut received).await.unwrap();
            assert_eq!(received, response);
        }
        peer.await.unwrap();
        let counters = context.user.meter.snapshot().unwrap();
        assert_eq!(counters.u, 0); // The factory substitute does not send UDP.
        assert_eq!(counters.d, (FRAMES * response.len()) as u64);
        context.view.cancel.cancel();
        assert!(matches!(
            task.await.unwrap(),
            Err(error) if matches!(error.root_cause(), TransportError::Cancelled)
        ));
    })
    .await;
}

#[tokio::test]
async fn udp_oversized_ipv6_response_is_dropped_before_throttle_or_billing() {
    bounded(async {
        let (_registry, mut context) = setup();
        Arc::get_mut(&mut context.view)
            .unwrap()
            .listener_rates
            .download = TcpRateLimiter::new(1.0).unwrap();
        let (mut client, relay_client) = pair().await;
        let (channel, mut requests, responses) = datagram_channel();
        let task = pump_datagrams(relay_client, context.clone(), channel);
        let source: SocketAddr = "[::1]:5300".parse().unwrap();
        client
            .write_all(&header::encode_udp_over_tcp_response(source, b"open").unwrap())
            .await
            .unwrap();
        requests.recv().await.unwrap();
        let oversized = vec![0x42; 65_514];
        assert!(header::encode_udp_response(source, &oversized).is_ok());
        assert!(matches!(
            header::encode_udp_over_tcp_response(source, &oversized),
            Err(header::HeaderError::Limit)
        ));
        responses
            .send(Ok(DatagramResponse {
                source,
                payload: oversized,
            }))
            .await
            .unwrap();
        responses
            .send(Ok(DatagramResponse {
                source,
                payload: b"normal-after-oversized".to_vec(),
            }))
            .await
            .unwrap();
        let expected =
            header::encode_udp_over_tcp_response(source, b"normal-after-oversized").unwrap();
        let mut received = vec![0; expected.len()];
        client.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected);
        let counters = context.user.meter.snapshot().unwrap();
        assert_eq!((counters.u, counters.d), (0, expected.len() as u64));
        assert!(!task.is_finished());
        context.view.cancel.cancel();
        assert!(matches!(
            task.await.unwrap(),
            Err(error) if matches!(error.root_cause(), TransportError::Cancelled)
        ));
    })
    .await;
}

#[tokio::test]
async fn udp_frames_drop_fragments_and_keep_replies_after_tcp_half_close() {
    bounded(async {
        let (_registry, context) = setup();
        let (mut client, relay_client) = pair().await;
        let (channel, mut requests, responses) = datagram_channel();
        let cancellation = channel.cancel.clone();
        let session = context.clone();
        let task = tokio::spawn(async move {
            let (read, write) = relay_client.into_split();
            let mut write = TcpDownload::handshake(write);
            write.bind_authenticated(&session.account)?;
            session
                .guard(udp::drive(
                    &mut Plain,
                    read,
                    write,
                    one_channel(channel),
                    Queue::default(),
                    Vec::new(),
                    &session,
                ))
                .await
        });
        let source: SocketAddr = "127.0.0.1:5300".parse().unwrap();
        let first = header::encode_udp_over_tcp_response(source, b"one").unwrap();
        let second = header::encode_udp_over_tcp_response(source, b"two").unwrap();
        let mut fragment = first.clone();
        fragment[2] = 1;
        client.write_all(&fragment).await.unwrap();
        client.write_all(&first[..1]).await.unwrap();
        client
            .write_all(&[first[1..].to_vec(), second].concat())
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(requests.recv().await.unwrap().payload, b"one");
        assert_eq!(requests.recv().await.unwrap().payload, b"two");
        responses
            .send(Ok(DatagramResponse {
                source,
                payload: b"answer".to_vec(),
            }))
            .await
            .unwrap();
        let expected = header::encode_udp_over_tcp_response(source, b"answer").unwrap();
        let mut received = vec![0; expected.len()];
        client.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected);
        assert_eq!(context.user.meter.snapshot().unwrap().u, 0); // Factory owns upload; test stub sends nothing.
        assert_eq!(
            context.user.meter.snapshot().unwrap().d,
            expected.len() as u64
        );
        context.view.cancel.cancel();
        assert!(matches!(
            task.await.unwrap(),
            Err(error) if matches!(error.root_cause(), TransportError::Cancelled)
        ));
        assert!(cancellation.is_cancelled());
    })
    .await;
}

#[tokio::test]
async fn udp_partial_frame_at_eof_fails_and_cancels_its_channel() {
    bounded(async {
        let (_registry, context) = setup();
        let (mut client, relay_client) = pair().await;
        let (channel, _requests, _responses) = datagram_channel();
        let cancellation = channel.cancel.clone();
        client.shutdown().await.unwrap();
        let (read, write) = relay_client.into_split();
        let mut write = TcpDownload::handshake(write);
        write.bind_authenticated(&context.account).unwrap();
        let result = context
            .guard(udp::drive(
                &mut Plain,
                read,
                write,
                one_channel(channel),
                Queue::default(),
                vec![0, 12, 0],
                &context,
            ))
            .await;
        assert!(
            matches!(result, Err(error) if matches!(error.root_cause(), TransportError::Header))
        );
        assert!(cancellation.is_cancelled());
    })
    .await;
}

#[tokio::test]
async fn persistent_multi_user_rate_future_does_not_charge_listener_again_on_repoll() {
    let (_registry, mut context) = setup_mode(true);
    let view = Arc::get_mut(&mut context.view).unwrap();
    assert_eq!(view.config.mode, jz_node_config::MultiUserMode::Protocol);
    assert!(view.accounts.contains_key(&7));
    view.listener_rates.upload = TcpRateLimiter::new(100.0).unwrap();
    view.user_rates.get_mut(&7).unwrap().upload = TcpRateLimiter::new(1.0).unwrap();
    tokio::time::pause();
    view.user_rates[&7]
        .upload
        .wait_for(2, &view.cancel)
        .await
        .unwrap();
    let mut future = Some(rate_block(&context, vec![0; 200], true));
    for _ in 0..20 {
        let mut poll = Box::pin(pending_block(&mut future));
        assert!(poll
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
    }
    tokio::time::advance(Duration::from_millis(1100)).await;
    assert_eq!(pending_block(&mut future).await.unwrap().len(), 200);
    // Only the first listener reservation happened: its debt has decayed below
    //100. Recreating the composite future would charge it repeatedly here.
    timeout(
        Duration::from_millis(1),
        context
            .view
            .listener_rates
            .upload
            .wait_for(1, &context.view.cancel),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(context.user.meter.snapshot().unwrap().u, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_can_finish_upload_before_reading_while_target_reads_and_writes_independently() {
    bounded(async {
        const SIZE: usize = 8 * 1024 * 1024;
        let (_registry, context) = setup();
        let (mut client, relay_client) = pair().await;
        #[cfg(unix)]
        socket2::SockRef::from(&client)
            .set_recv_buffer_size(64 * 1024)
            .unwrap();
        let (relay_target, target) = pair().await;
        let task = pump(relay_client, relay_target, context.clone(), Vec::new());
        let peer = tokio::spawn(async move {
            let (mut read, mut write) = target.into_split();
            let reader = async {
                let mut request = Vec::new();
                read.read_to_end(&mut request).await.unwrap();
                assert_eq!(request, vec![0x24; SIZE]);
            };
            let writer = async {
                write.write_all(&vec![0x42; SIZE]).await.unwrap();
                write.shutdown().await.unwrap();
            };
            tokio::join!(reader, writer);
        });
        // No concurrent client read: the old output-space gate stops this
        // write_all once target output fills the client receive side.
        client.write_all(&vec![0x24; SIZE]).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, vec![0x42; SIZE]);
        peer.await.unwrap();
        assert!(task.await.unwrap().is_ok());
        let counters = context.user.meter.snapshot().unwrap();
        assert_eq!((counters.u, counters.d), (SIZE as u64, SIZE as u64));
    })
    .await;
}

#[tokio::test]
async fn reserved_control_space_and_pending_control_tail_keep_fifo_and_bounds() {
    let mut queue = Queue::default();
    assert!(queue.room_for_target(jz_runtime_session::MAX_ENCODED_OUTPUT));
    queue
        .push(vec![b'T'; jz_runtime_session::MAX_ENCODED_OUTPUT], true)
        .unwrap();
    assert!(!queue.room_for_target(1));
    assert!(queue.room_for(MAX_CONTROL_OUTPUT));
    let mut controls = queue::Controls::default();
    controls
        .enqueue(&mut queue, vec![b'C'; MAX_CONTROL_OUTPUT])
        .unwrap();
    controls.enqueue(&mut queue, b"later".to_vec()).unwrap();
    assert!(!controls.is_empty());
    assert!(matches!(
        controls.enqueue(&mut queue, vec![0; MAX_CONTROL_OUTPUT]),
        Err(TransportError::Limit)
    ));
    let (_registry, context) = setup();
    let mut writer = ShortWriter {
        blocked: false,
        bytes: Vec::new(),
    };
    while !queue.is_empty() {
        queue
            .write(&mut writer, Some(&context.account))
            .await
            .unwrap();
    }
    controls.flush(&mut queue).unwrap();
    while !queue.is_empty() {
        queue
            .write(&mut writer, Some(&context.account))
            .await
            .unwrap();
    }
    let expected = [
        vec![b'T'; jz_runtime_session::MAX_ENCODED_OUTPUT],
        vec![b'C'; MAX_CONTROL_OUTPUT],
        b"later".to_vec(),
    ]
    .concat();
    assert_eq!(writer.bytes, expected);
    assert!(controls.is_empty());
    assert_eq!(
        context.user.meter.snapshot().unwrap().d,
        jz_runtime_session::MAX_ENCODED_OUTPUT as u64
    );
}

#[tokio::test]
async fn udp_downstream_throttle_includes_ipv4_and_ipv6_frame_headers() {
    bounded(async {
        for source in ["127.0.0.1:5300", "[::1]:5300"] {
            let (_registry, mut context) = setup();
            Arc::get_mut(&mut context.view)
                .unwrap()
                .listener_rates
                .download = TcpRateLimiter::new(1.0).unwrap();
            let (mut client, relay_client) = pair().await;
            let (channel, mut requests, responses) = datagram_channel();
            let source: SocketAddr = source.parse().unwrap();
            let session = context.clone();
            let task = tokio::spawn(async move {
                let (read, write) = relay_client.into_split();
                let mut write = TcpDownload::handshake(write);
                write.bind_authenticated(&session.account)?;
                session
                    .guard(udp::drive(
                        &mut Plain,
                        read,
                        write,
                        one_channel(channel),
                        Queue::default(),
                        Vec::new(),
                        &session,
                    ))
                    .await
            });
            client
                .write_all(&header::encode_udp_over_tcp_response(source, b"open").unwrap())
                .await
                .unwrap();
            requests.recv().await.unwrap();
            responses
                .send(Ok(DatagramResponse {
                    source,
                    payload: vec![b'x'],
                }))
                .await
                .unwrap();
            let expected = header::encode_udp_over_tcp_response(source, b"x").unwrap();
            let mut first = vec![0; expected.len()];
            client.read_exact(&mut first).await.unwrap();
            assert_eq!(first, expected);
            responses
                .send(Ok(DatagramResponse {
                    source,
                    payload: vec![b'y'],
                }))
                .await
                .unwrap();
            // Payload-only charging admits the second one-byte payload at once.
            // Full clear-frame charging still has >9 seconds of debt here.
            assert!(
                timeout(Duration::from_millis(100), client.read(&mut [0; 1]))
                    .await
                    .is_err()
            );
            context.view.cancel.cancel();
            assert!(matches!(
                task.await.unwrap(),
                Err(error) if matches!(error.root_cause(), TransportError::Cancelled)
            ));
        }
    })
    .await;
}

#[derive(Default)]
struct IdleFactory {
    opened: AtomicUsize,
    closed: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    tasks: tokio_util::task::TaskTracker,
}
impl DatagramFactory for IdleFactory {
    fn open(&self, _: SessionContext) -> Result<DatagramChannel, TransportError> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        let (requests, mut receiver) = tokio::sync::mpsc::channel::<header::UdpDatagram>(1);
        let (sender, responses) = tokio::sync::mpsc::channel(1);
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let closed = self.closed.clone();
        let seen = self.seen.clone();
        self.tasks.spawn(async move {
            let idle = tokio::time::sleep(jz_runtime_transport::UDP_IDLE_TIMEOUT);
            tokio::pin!(idle);
            loop {
                tokio::select! {
                    _ = worker_cancel.cancelled() => break,
                    _ = &mut idle => break,
                    request = receiver.recv() => {
                        let Some(request) = request else { break; };
                        seen.lock().unwrap().push(request.payload.clone());
                        let response = DatagramResponse { source: "127.0.0.1:5300".parse().unwrap(), payload: request.payload };
                        if sender.send(Ok(response)).await.is_err() { break; }
                        idle.as_mut().reset(tokio::time::Instant::now() + jz_runtime_transport::UDP_IDLE_TIMEOUT);
                    }
                }
            }
            receiver.close();
            drop(sender);
            closed.fetch_add(1, Ordering::SeqCst);
        });
        Ok(DatagramChannel {
            requests,
            responses,
            cancel,
        })
    }
}

#[tokio::test]
async fn tcp_carrier_reopens_naturally_idle_udp_channel_at_61_seconds_without_replay() {
    // This test intentionally advances the same Tokio clock by61 seconds.
    // Give its outer watchdog75 virtual seconds, not the normal15-second cap.
    timeout(Duration::from_secs(75), async {
        let (_registry, context) = setup();
        let (mut client, relay_client) = pair().await;
        let factory = Arc::new(IdleFactory::default());
        let worker_factory = factory.clone();
        let session = context.clone();
        let task = tokio::spawn(async move {
            let (read, write) = relay_client.into_split();
            let mut write = TcpDownload::handshake(write);
            write.bind_authenticated(&session.account)?;
            session
                .guard(udp::drive(
                    &mut Plain,
                    read,
                    write,
                    worker_factory,
                    Queue::default(),
                    Vec::new(),
                    &session,
                ))
                .await
        });
        let source = "127.0.0.1:5300".parse().unwrap();
        let first = header::encode_udp_over_tcp_response(source, b"first").unwrap();
        client.write_all(&first).await.unwrap();
        let mut reply = vec![0; first.len()];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, first);
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(61)).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert_eq!(factory.closed.load(Ordering::SeqCst), 1);
        assert!(!task.is_finished());
        tokio::time::resume();
        let second = header::encode_udp_over_tcp_response(source, b"second").unwrap();
        client.write_all(&second).await.unwrap();
        let mut reply = vec![0; second.len()];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, second);
        assert_eq!(factory.opened.load(Ordering::SeqCst), 2);
        assert_eq!(
            *factory.seen.lock().unwrap(),
            vec![b"first".to_vec(), b"second".to_vec()]
        );
        context.view.cancel.cancel();
        assert!(matches!(
            task.await.unwrap(),
            Err(error) if matches!(error.root_cause(), TransportError::Cancelled)
        ));
        factory.tasks.close();
        factory.tasks.wait().await;
    })
    .await
    .expect("UDP idle carrier test timed out");
}

#[path = "proxy_tests.rs"]
mod proxy_tests;

#[path = "diagnostic_tests.rs"]
mod diagnostic_tests;

#[path = "fast_path_tests.rs"]
mod fast_path_tests;

#[tokio::test]
async fn ordinary_tcp_download_queue_counts_target_socket_bytes_not_controls() {
    bounded(async {
        let (mut registry, context) = setup();
        let (mut client, server) = pair().await;
        let (_, write) = server.into_split();
        let mut writer = TcpDownload::handshake(write);
        writer.bind_authenticated(&context.account).unwrap();
        let diagnostics = &context.services.tcp_diagnostics;
        diagnostics.start();
        let trace = diagnostics.begin();
        let mut writer = tcp_diagnostic::Writer::new(
            writer,
            trace.probe(),
            jz_runtime_transport::TcpWriteSide::Client,
        );
        let mut queue = Queue::default();
        queue.push(b"CT".to_vec(), false).unwrap();
        queue.push(b"RL".to_vec(), false).unwrap();
        queue.push(b"tar".to_vec(), true).unwrap();
        queue.push(b"get".to_vec(), true).unwrap();
        queue.push(b"ACK".to_vec(), false).unwrap();
        while !queue.is_empty() {
            queue.write_download(&mut writer).await.unwrap();
        }
        let mut received = [0; 13];
        client.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"CTRLtargetACK");
        assert_eq!(context.user.meter.snapshot().unwrap().d, 6);
        registry.retire_all().unwrap();
        queue.push(b"late".to_vec(), true).unwrap();
        assert!(queue.write_download(&mut writer).await.is_err());
        assert_eq!(queue.remaining(), 4);
        assert_eq!(context.user.meter.snapshot().unwrap().d, 6);
        writer.shutdown().await.unwrap();
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        trace.finish(&Ok(()));
        let lines = diagnostics.take();
        assert!(lines
            .iter()
            .any(|line| line.starts_with("event=tcp_session ")
                && line.contains("client_write_bytes=13 ")));
    })
    .await;
}
