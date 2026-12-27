use super::*;
use crate::tls_support::{certificates, read_request};
use jz_node_control::TrafficRequest;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::{server::TlsStream, TlsAcceptor};

const HOST: &str = "sequential.fixture.test";

struct Task<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn listeners() -> (TcpListener, TcpListener, u16) {
    let ipv4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ipv4.local_addr().unwrap().port();
    let ipv6 = TcpListener::bind(("::1", port)).await.unwrap();
    (ipv4, ipv6, port)
}

fn api(
    port: u16,
    addresses: Vec<SocketAddr>,
    prefer_ipv6: bool,
    deadline: Duration,
    root: &[u8],
) -> NodeApi {
    let mut clients = Sequential::new(deadline, prefer_ipv6);
    clients.addresses = Some(addresses);
    clients.roots = Some(vec![reqwest::Certificate::from_der(root).unwrap()]);
    NodeApi {
        transport: Transport::Sequential(clients),
        base: Url::parse(&format!("https://{HOST}:{port}")).unwrap(),
        token: "sequential-synthetic-key".to_owned(),
        node_id: 17,
        deadline,
    }
}

fn report() -> TrafficRequest {
    TrafficRequest::from_json(br#"{"data":[{"u":17,"d":19,"user_id":901}]}"#).unwrap()
}

async fn complete_request(stream: &mut TlsStream<TcpStream>) -> Vec<u8> {
    let mut bytes = read_request(stream).await.unwrap();
    let end = bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .unwrap();
    let length = String::from_utf8_lossy(&bytes[..end])
        .lines()
        .find_map(|line| {
            line.split_once(':')
                .filter(|(key, _)| key.eq_ignore_ascii_case("content-length"))
                .map(|(_, value)| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    while bytes.len() < end + 4 + length {
        let mut buffer = [0; 1024];
        let count = stream.read(&mut buffer).await.unwrap();
        assert_ne!(count, 0, "complete POST body was not received");
        bytes.extend_from_slice(&buffer[..count]);
        assert!(bytes.len() < 16 * 1024);
    }
    bytes
}

fn assert_post(bytes: &[u8], port: u16) {
    let end = bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .unwrap();
    let headers = String::from_utf8_lossy(&bytes[..end]);
    assert!(headers.starts_with(
        "POST /mod_mu/users/traffic?node_id=17&key=sequential-synthetic-key HTTP/1.1\r\n"
    ));
    assert!(headers.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("host") && value.trim() == format!("{HOST}:{port}")
        })
    }));
    assert_eq!(&bytes[end + 4..], report().to_json().unwrap());
}

async fn accept_tls(listener: &TcpListener, server: Arc<ServerConfig>) -> TlsStream<TcpStream> {
    let (socket, _) = listener.accept().await.unwrap();
    let stream = TlsAcceptor::from(server).accept(socket).await.unwrap();
    assert_eq!(stream.get_ref().1.server_name(), Some(HOST));
    stream
}

async fn reply(stream: &mut TlsStream<TcpStream>, keep_alive: bool) {
    let body = r#"{"ret":1,"data":"ok"}"#;
    let connection = if keep_alive { "keep-alive" } else { "close" };
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
}

async fn assert_not_accepted(listener: &TcpListener) {
    assert!(
        tokio::time::timeout(Duration::from_millis(80), listener.accept())
            .await
            .is_err()
    );
}

async fn assert_stream_closed(stream: &mut (impl AsyncRead + Unpin)) {
    let mut byte = [0];
    let result = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut byte))
        .await
        .expect("request left its socket open");
    match result {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ) => {}
        other => panic!("closed request socket received unexpected data: {other:?}"),
    }
}

#[test]
fn construction_defaults_to_ipv4_and_accepts_explicit_ipv6_preference() {
    let config = jz_node_control::NodeConfig::from_values(&BTreeMap::from([
        ("WEBAPI_URL".to_owned(), format!("https://{HOST}")),
        ("WEBAPI_TOKEN".to_owned(), "synthetic-key".to_owned()),
        ("NODE_ID".to_owned(), "17".to_owned()),
    ]))
    .unwrap();
    for (api, expected) in [
        (NodeApi::new(&config).unwrap(), false),
        (
            NodeApi::new_with_ipv6_preference(&config, true).unwrap(),
            true,
        ),
    ] {
        let Transport::Sequential(clients) = api.transport else {
            panic!("sequential transport required")
        };
        assert_eq!(clients.prefer_ipv6, expected);
    }
}

#[test]
fn groups_are_stable_deduplicated_and_preserve_both_families_at_limit() {
    let ipv6: SocketAddr = "[::1]:443".parse().unwrap();
    let mut values = vec![ipv6, ipv6];
    for number in 1..=32 {
        values.push(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, number)),
            443,
        ));
    }
    let ipv4 = group_addresses(values.clone(), false);
    assert_eq!(ipv4[0].len(), MAX_ADDRESSES_PER_FAMILY);
    assert_eq!(ipv4[1], vec![ipv6]);
    let prefer6 = group_addresses(values, true);
    assert_eq!(prefer6[0], vec![ipv6]);
    assert_eq!(prefer6[1], ipv4[0]);
}

#[tokio::test]
async fn numeric_hosts_never_gain_another_family_or_use_dns() {
    for (url, address) in [
        ("https://127.0.0.1:8443", "127.0.0.1:8443"),
        ("https://[::1]:9443", "[::1]:9443"),
    ] {
        for prefer_ipv6 in [false, true] {
            let clients = Sequential::new(Duration::from_secs(2), prefer_ipv6);
            let groups = clients.addresses(&Url::parse(url).unwrap()).await.unwrap();
            let all: Vec<_> = groups.into_iter().flatten().collect();
            assert_eq!(all, vec![address.parse::<SocketAddr>().unwrap()]);
        }
    }
}

#[tokio::test]
async fn both_preferences_keep_original_tls_name_and_do_not_dial_the_other_family() {
    for prefer_ipv6 in [false, true] {
        let (ipv4, ipv6, port) = listeners().await;
        let addresses = vec![ipv6.local_addr().unwrap(), ipv4.local_addr().unwrap()];
        let certificates = certificates(HOST, false);
        let api = api(
            port,
            addresses,
            prefer_ipv6,
            Duration::from_secs(3),
            certificates.root.der(),
        );
        let (preferred, unused) = if prefer_ipv6 {
            (ipv6, ipv4)
        } else {
            (ipv4, ipv6)
        };
        let mut worker = Task(tokio::spawn(async move {
            let mut stream = accept_tls(&preferred, certificates.server).await;
            let bytes = complete_request(&mut stream).await;
            reply(&mut stream, false).await;
            bytes
        }));
        api.traffic(&report(), &CancellationToken::new())
            .await
            .unwrap();
        assert_post(&(&mut worker.0).await.unwrap(), port);
        assert_not_accepted(&unused).await;
    }
}

#[tokio::test]
async fn refused_first_address_falls_back_before_sending_one_post() {
    for prefer_ipv6 in [false, true] {
        let (ipv4, ipv6, port) = listeners().await;
        let addresses = vec![ipv4.local_addr().unwrap(), ipv6.local_addr().unwrap()];
        let certificates = certificates(HOST, false);
        let api = api(
            port,
            addresses,
            prefer_ipv6,
            Duration::from_secs(3),
            certificates.root.der(),
        );
        let (refused, fallback) = if prefer_ipv6 {
            (ipv6, ipv4)
        } else {
            (ipv4, ipv6)
        };
        drop(refused);
        let mut worker = Task(tokio::spawn(async move {
            let mut stream = accept_tls(&fallback, certificates.server).await;
            let bytes = complete_request(&mut stream).await;
            reply(&mut stream, false).await;
            bytes
        }));
        api.traffic(&report(), &CancellationToken::new())
            .await
            .unwrap();
        assert_post(&(&mut worker.0).await.unwrap(), port);
    }
}

#[tokio::test]
async fn invalid_tls_name_is_rejected_before_fallback_sends_http() {
    let (ipv4, ipv6, port) = listeners().await;
    let addresses = vec![ipv4.local_addr().unwrap(), ipv6.local_addr().unwrap()];
    let wrong = certificates("wrong.sequential.fixture.test", false);
    let correct = certificates(HOST, false);
    let mut api = api(
        port,
        addresses,
        false,
        Duration::from_secs(3),
        correct.root.der(),
    );
    let Transport::Sequential(clients) = &mut api.transport else {
        panic!("sequential transport required")
    };
    clients
        .roots
        .as_mut()
        .unwrap()
        .push(reqwest::Certificate::from_der(wrong.root.der()).unwrap());
    let mut rejected = Task(tokio::spawn(async move {
        let (stream, _) = ipv4.accept().await.unwrap();
        assert!(TlsAcceptor::from(wrong.server)
            .accept(stream)
            .await
            .is_err());
    }));
    let mut accepted = Task(tokio::spawn(async move {
        let mut stream = accept_tls(&ipv6, correct.server).await;
        let bytes = complete_request(&mut stream).await;
        reply(&mut stream, false).await;
        bytes
    }));
    api.traffic(&report(), &CancellationToken::new())
        .await
        .unwrap();
    assert_post(&(&mut accepted.0).await.unwrap(), port);
    (&mut rejected.0).await.unwrap();
}

#[tokio::test]
async fn stalled_tls_is_closed_before_the_other_family_connects() {
    let (ipv4, ipv6, port) = listeners().await;
    let addresses = vec![ipv4.local_addr().unwrap(), ipv6.local_addr().unwrap()];
    let certificates = certificates(HOST, false);
    let api = api(
        port,
        addresses,
        false,
        Duration::from_secs(2),
        certificates.root.der(),
    );
    let mut worker = Task(tokio::spawn(async move {
        let (mut stalled, _) = ipv4.accept().await.unwrap();
        let started = Instant::now();
        let mut bytes = [0; 2048];
        let first = stalled.read(&mut bytes).await.unwrap();
        assert!(
            first > 0 && bytes[0] == 0x16,
            "TLS ClientHello must actually arrive"
        );
        loop {
            tokio::select! {
                biased;
                result = stalled.read(&mut bytes) => match result {
                    Ok(0) => break,
                    Ok(_) => {},
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => break,
                    Err(error) => panic!("unexpected fixture IO failure: {error}"),
                },
                _ = ipv6.accept() => panic!("fallback connected while first TLS socket was still open"),
            }
        }
        assert!(started.elapsed() >= Duration::from_millis(350));
        let mut stream = accept_tls(&ipv6, certificates.server).await;
        let bytes = complete_request(&mut stream).await;
        reply(&mut stream, false).await;
        bytes
    }));
    api.traffic(&report(), &CancellationToken::new())
        .await
        .unwrap();
    assert_post(&(&mut worker.0).await.unwrap(), port);
}

#[derive(Clone, Copy)]
enum AfterPost {
    Close,
    Wait,
    PartialBody,
    Status503,
}

async fn after_post(mode: AfterPost, cancel_after_body: bool) {
    let (ipv4, ipv6, port) = listeners().await;
    let addresses = vec![ipv4.local_addr().unwrap(), ipv6.local_addr().unwrap()];
    let certificates = certificates(HOST, false);
    let api = api(
        port,
        addresses,
        false,
        Duration::from_millis(600),
        certificates.root.der(),
    );
    let (sent, mut received) = mpsc::unbounded_channel();
    let worker = Task(tokio::spawn(async move {
        let mut stream = accept_tls(&ipv4, certificates.server).await;
        let bytes = complete_request(&mut stream).await;
        sent.send(bytes).unwrap();
        match mode {
            AfterPost::Close => {}
            AfterPost::Wait => std::future::pending::<()>().await,
            AfterPost::PartialBody => {
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{")
                    .await
                    .unwrap();
                std::future::pending::<()>().await;
            }
            AfterPost::Status503 => {
                stream.write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            }
        }
    }));
    let cancel = CancellationToken::new();
    let report = report();
    let call = api.traffic(&report, &cancel);
    tokio::pin!(call);
    let bytes = tokio::select! {
        biased;
        bytes = received.recv() => bytes.unwrap(),
        result = &mut call => panic!("request finished before complete POST receipt: {result:?}"),
    };
    assert_post(&bytes, port);
    if cancel_after_body {
        cancel.cancel();
    }
    let result = call.await;
    if cancel_after_body {
        assert_eq!(result, Err(ApiError::Cancelled));
    } else {
        match mode {
            AfterPost::Close => assert!(matches!(result, Err(ApiError::Transport))),
            AfterPost::Wait | AfterPost::PartialBody => assert_eq!(result, Err(ApiError::Timeout)),
            AfterPost::Status503 => assert_eq!(result, Err(ApiError::HttpStatus(503))),
        }
    }
    assert_not_accepted(&ipv6).await;
    assert!(received.try_recv().is_err());
    drop(worker);
}

#[tokio::test]
async fn complete_post_lost_response_is_never_sent_to_the_other_family() {
    after_post(AfterPost::Close, false).await;
}

#[tokio::test]
async fn complete_post_timeout_and_partial_response_never_change_family() {
    after_post(AfterPost::Wait, false).await;
    after_post(AfterPost::PartialBody, false).await;
}

#[tokio::test]
async fn complete_post_http_failure_and_cancellation_never_change_family() {
    after_post(AfterPost::Status503, false).await;
    after_post(AfterPost::Wait, true).await;
}

#[tokio::test]
async fn fallback_response_uses_the_original_total_deadline() {
    let (ipv4, ipv6, port) = listeners().await;
    let addresses = vec![ipv4.local_addr().unwrap(), ipv6.local_addr().unwrap()];
    let certificates = certificates(HOST, false);
    let deadline = Duration::from_millis(1600);
    let api = api(port, addresses, false, deadline, certificates.root.der());
    let mut stalled = Task(tokio::spawn(async move {
        let (mut stream, _) = ipv4.accept().await.unwrap();
        let mut bytes = Vec::new();
        let _ = stream.read_to_end(&mut bytes).await;
        assert!(!bytes.is_empty() && bytes[0] == 0x16);
    }));
    let (sent, mut received) = mpsc::unbounded_channel();
    let waiting = Task(tokio::spawn(async move {
        let mut stream = accept_tls(&ipv6, certificates.server).await;
        sent.send(complete_request(&mut stream).await).unwrap();
        std::future::pending::<()>().await;
    }));
    let started = Instant::now();
    assert_eq!(
        api.traffic(&report(), &CancellationToken::new()).await,
        Err(ApiError::Timeout)
    );
    assert!(started.elapsed() >= Duration::from_millis(1400));
    assert!(started.elapsed() < Duration::from_millis(1900));
    assert_post(&received.try_recv().unwrap(), port);
    assert!(received.try_recv().is_err());
    (&mut stalled.0).await.unwrap();
    drop(waiting);
}

#[tokio::test]
async fn cached_client_configuration_never_shares_http_connections_and_is_bounded() {
    let (ipv4, unused, port) = listeners().await;
    let address = ipv4.local_addr().unwrap();
    let certificates = certificates(HOST, false);
    let api = api(
        port,
        vec![address],
        false,
        Duration::from_secs(3),
        certificates.root.der(),
    );
    let mut server = certificates.server.as_ref().clone();
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let server = Arc::new(server);
    let mut worker = Task(tokio::spawn(async move {
        for _ in 0..2 {
            let mut stream = accept_tls(&ipv4, server.clone()).await;
            assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
            let bytes = complete_request(&mut stream).await;
            assert_post(&bytes, port);
            // The server explicitly permits reuse. The control client must
            // still close this connection before the next request uses one.
            reply(&mut stream, true).await;
            assert_stream_closed(&mut stream).await;
        }
    }));
    for _ in 0..2 {
        api.traffic(&report(), &CancellationToken::new())
            .await
            .unwrap();
    }
    tokio::time::timeout(Duration::from_secs(1), &mut worker.0)
        .await
        .unwrap()
        .unwrap();
    assert_not_accepted(&unused).await;
    let Transport::Sequential(clients) = &api.transport else {
        panic!("sequential transport required")
    };
    assert_eq!(clients.clients.lock().unwrap().len(), 1);
    for number in 1..=32 {
        let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, number)), port);
        clients
            .client(&api.base, address, clients.connect_time())
            .unwrap();
    }
    assert_eq!(clients.clients.lock().unwrap().len(), MAX_CACHED_CLIENTS);
}

#[derive(Clone, Copy)]
enum ConcurrentEnd {
    CancelHandshake,
    FallbackSuccess,
    FallbackBodyTimeout,
}

async fn concurrent_response_and_handshake(prefer_ipv6: bool, end: ConcurrentEnd) {
    let (ipv4, ipv6, port) = listeners().await;
    let addresses = vec![ipv4.local_addr().unwrap(), ipv6.local_addr().unwrap()];
    let certificates = certificates(HOST, false);
    let deadline = Duration::from_secs(8);
    let api = Arc::new(api(
        port,
        addresses,
        prefer_ipv6,
        deadline,
        certificates.root.der(),
    ));
    let (preferred, fallback) = if prefer_ipv6 {
        (ipv6, ipv4)
    } else {
        (ipv4, ipv6)
    };
    let first_api = api.clone();
    let mut first_call = Task(tokio::spawn(async move {
        first_api
            .traffic(&report(), &CancellationToken::new())
            .await
    }));
    let mut first = tokio::time::timeout(
        Duration::from_secs(1),
        accept_tls(&preferred, certificates.server.clone()),
    )
    .await
    .unwrap();
    assert_post(&complete_request(&mut first).await, port);
    let body = br#"{"ret":1,"data":"ok"}"#;
    first
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    first.write_all(&body[..1]).await.unwrap();

    // Keep one response body outstanding, then prove the other request has
    // started a real TLS handshake through the same cached Client object.
    let second_cancel = CancellationToken::new();
    let second_stop = second_cancel.clone();
    let second_api = api.clone();
    let started = Instant::now();
    let mut second_call = Task(tokio::spawn(async move {
        second_api.traffic(&report(), &second_stop).await
    }));
    let (mut stalled, _) = tokio::time::timeout(Duration::from_secs(1), preferred.accept())
        .await
        .unwrap()
        .unwrap();
    let mut hello = [0; 2048];
    let count = tokio::time::timeout(Duration::from_secs(1), stalled.read(&mut hello))
        .await
        .unwrap()
        .unwrap();
    assert!(
        count > 0 && hello[0] == 0x16,
        "TLS ClientHello was not observed"
    );
    let Transport::Sequential(clients) = &api.transport else {
        panic!("sequential transport required")
    };
    assert_eq!(clients.clients.lock().unwrap().len(), 1);

    // This is the old checkout-versus-connect trigger: finish the first
    // response while the second TLS connection is pending. A shared pool can
    // send the second POST on the first socket and detach its original dial.
    first.write_all(&body[1..]).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), &mut first_call.0)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_stream_closed(&mut first).await;
    assert!(!second_call.0.is_finished());

    if matches!(end, ConcurrentEnd::CancelHandshake) {
        second_cancel.cancel();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), &mut second_call.0)
                .await
                .unwrap()
                .unwrap(),
            Err(ApiError::Cancelled)
        );
    }
    // Observe closure on the actual stalled socket before allowing any
    // fallback acceptance. Prefer queued EOF over a simultaneously ready SYN.
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            tokio::select! {
                biased;
                result = stalled.read(&mut hello) => match result {
                    Ok(0) => break,
                    Ok(_) => {},
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => break,
                    Err(error) => panic!("unexpected TLS fixture failure: {error}"),
                },
                _ = fallback.accept() => panic!("other family connected before the first socket closed"),
            }
        }
    })
    .await
    .expect("cancelled or timed-out handshake remained alive");

    if !matches!(end, ConcurrentEnd::CancelHandshake) {
        assert!(started.elapsed() >= Duration::from_millis(2500));
        let mut accepted = tokio::time::timeout(
            Duration::from_secs(1),
            accept_tls(&fallback, certificates.server),
        )
        .await
        .unwrap();
        assert_post(&complete_request(&mut accepted).await, port);
        match end {
            ConcurrentEnd::FallbackSuccess => {
                reply(&mut accepted, true).await;
                tokio::time::timeout(Duration::from_secs(1), &mut second_call.0)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
            }
            ConcurrentEnd::FallbackBodyTimeout => {
                accepted
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: keep-alive\r\n\r\n{")
                    .await
                    .unwrap();
                assert_eq!(
                    tokio::time::timeout(deadline, &mut second_call.0)
                        .await
                        .unwrap()
                        .unwrap(),
                    Err(ApiError::Timeout)
                );
                assert!(started.elapsed() >= deadline - Duration::from_millis(300));
                assert!(started.elapsed() < deadline + Duration::from_millis(500));
            }
            ConcurrentEnd::CancelHandshake => unreachable!(),
        }
        assert_stream_closed(&mut accepted).await;
    }
    assert_not_accepted(&preferred).await;
    assert_not_accepted(&fallback).await;
}

#[tokio::test]
async fn concurrent_completed_response_cannot_detach_a_cancelled_tls_dial() {
    for prefer_ipv6 in [false, true] {
        concurrent_response_and_handshake(prefer_ipv6, ConcurrentEnd::CancelHandshake).await;
    }
}

#[tokio::test]
async fn concurrent_completed_response_keeps_fallback_serial_and_post_single() {
    for prefer_ipv6 in [false, true] {
        concurrent_response_and_handshake(prefer_ipv6, ConcurrentEnd::FallbackSuccess).await;
    }
}

#[tokio::test]
async fn concurrent_completed_response_does_not_extend_total_deadline() {
    concurrent_response_and_handshake(false, ConcurrentEnd::FallbackBodyTimeout).await;
}

#[tokio::test]
async fn cancellation_during_first_tls_stops_before_fallback() {
    let (ipv4, ipv6, port) = listeners().await;
    let addresses = vec![ipv4.local_addr().unwrap(), ipv6.local_addr().unwrap()];
    let certificates = certificates(HOST, false);
    let api = api(
        port,
        addresses,
        false,
        Duration::from_secs(3),
        certificates.root.der(),
    );
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let mut worker = Task(tokio::spawn(async move {
        let (mut stream, _) = ipv4.accept().await.unwrap();
        let mut bytes = [0; 2048];
        assert!(stream.read(&mut bytes).await.unwrap() > 0);
        stop.cancel();
        let _ = stream.read_to_end(&mut Vec::new()).await;
    }));
    let started = Instant::now();
    assert_eq!(
        api.traffic(&report(), &cancel).await,
        Err(ApiError::Cancelled)
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    tokio::time::timeout(Duration::from_secs(1), &mut worker.0)
        .await
        .unwrap()
        .unwrap();
    assert_not_accepted(&ipv6).await;
}

#[tokio::test]
async fn multiple_stalled_preferred_addresses_leave_half_budget_for_fallback() {
    let (first, fallback, port) = listeners().await;
    let second = TcpListener::bind(("127.0.0.2", port)).await.unwrap();
    let certificates = certificates(HOST, false);
    let api = api(
        port,
        vec![
            first.local_addr().unwrap(),
            second.local_addr().unwrap(),
            fallback.local_addr().unwrap(),
        ],
        false,
        Duration::from_secs(8),
        certificates.root.der(),
    );
    let mut workers = Vec::new();
    for listener in [first, second] {
        workers.push(Task(tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let _ = stream.read_to_end(&mut bytes).await;
            assert!(!bytes.is_empty() && bytes[0] == 0x16);
        })));
    }
    let mut response = Task(tokio::spawn(async move {
        let mut stream = accept_tls(&fallback, certificates.server).await;
        let bytes = complete_request(&mut stream).await;
        reply(&mut stream, false).await;
        bytes
    }));
    let started = Instant::now();
    api.traffic(&report(), &CancellationToken::new())
        .await
        .unwrap();
    assert!(started.elapsed() >= Duration::from_millis(3200));
    assert!(started.elapsed() < Duration::from_secs(6));
    assert_post(&(&mut response.0).await.unwrap(), port);
    for worker in &mut workers {
        tokio::time::timeout(Duration::from_secs(1), &mut worker.0)
            .await
            .unwrap()
            .unwrap();
    }
}
