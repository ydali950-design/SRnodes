use super::*;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

#[path = "control_tests.rs"]
mod control_tests;

struct Fixture {
    api: NodeApi,
    requests: mpsc::UnboundedReceiver<Vec<u8>>,
    count: Arc<AtomicUsize>,
    worker: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

async fn fixture(response: String, delay: Duration) -> Fixture {
    chunk_fixture(vec![(delay, response.into_bytes())]).await
}

async fn chunk_fixture(chunks: Vec<(Duration, Vec<u8>)>) -> Fixture {
    fixture_deadline(chunks, Duration::from_millis(500)).await
}

async fn fixture_deadline(chunks: Vec<(Duration, Vec<u8>)>, deadline: Duration) -> Fixture {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (send, requests) = mpsc::unbounded_channel();
    let count = Arc::new(AtomicUsize::new(0));
    let observed = count.clone();
    let chunks = Arc::new(chunks);
    let worker = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (mut stream, _) = tokio::select! {
                result = listener.accept() => result.unwrap(),
                Some(result) = connections.join_next(), if !connections.is_empty() => {
                    result.unwrap();
                    continue;
                }
            };
            let observed = observed.clone();
            let send = send.clone();
            let chunks = chunks.clone();
            connections.spawn(async move {
                let mut bytes = Vec::new();
                loop {
                    let mut buffer = [0u8; 1024];
                    let size = stream.read(&mut buffer).await.unwrap();
                    if size == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&buffer[..size]);
                    assert!(bytes.len() < 65536);
                    if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                        let header = String::from_utf8_lossy(&bytes[..end]);
                        let length = header
                            .lines()
                            .find_map(|line| {
                                line.split_once(':')
                                    .filter(|(key, _)| key.eq_ignore_ascii_case("content-length"))
                                    .map(|(_, value)| value.trim().parse::<usize>().unwrap())
                            })
                            .unwrap_or(0);
                        if bytes.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                observed.fetch_add(1, Ordering::SeqCst);
                if send.send(bytes).is_err() {
                    return;
                }
                for (delay, bytes) in chunks.iter() {
                    tokio::time::sleep(*delay).await;
                    if stream.write_all(bytes).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let api = NodeApi::build(
        Url::parse(&format!("http://{address}")).unwrap(),
        "synthetic-key-&=123".to_owned(),
        17,
        deadline,
        NodeApi::client_builder(deadline).https_only(false),
    )
    .unwrap();
    Fixture {
        api,
        requests,
        count,
        worker,
    }
}

fn response(status: u16, body: &str) -> String {
    format!("HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len())
}

#[tokio::test]
async fn uses_exact_path_query_brand_and_ordinary_traffic_body() {
    let mut server = fixture(response(200, r#"{"ret":1,"data":"ok"}"#), Duration::ZERO).await;
    let report =
        TrafficRequest::from_json(br#"{"data":[{"u":100,"d":200,"user_id":901}]}"#).unwrap();
    server
        .api
        .traffic(&report, &CancellationToken::new())
        .await
        .unwrap();
    let request = server.requests.recv().await.unwrap();
    let header_end = request
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .unwrap();
    let header = String::from_utf8_lossy(&request[..header_end]);
    let line = header.lines().next().unwrap();
    assert!(line.starts_with("POST /mod_mu/users/traffic?"));
    let target = line.split_whitespace().nth(1).unwrap();
    let parsed = Url::parse(&format!("https://panel.example.test{target}")).unwrap();
    assert_eq!(
        parsed.query_pairs().collect::<Vec<_>>(),
        vec![
            ("node_id".into(), "17".into()),
            ("key".into(), "synthetic-key-&=123".into())
        ]
    );
    assert!(header
        .lines()
        .any(|line| line
            .split_once(':')
            .is_some_and(|(name, value)| name.eq_ignore_ascii_case("user-agent")
                && value.trim() == USER_AGENT)));
    assert_eq!(&request[header_end + 4..], report.to_json().unwrap());
    assert_eq!(server.count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_failure_does_not_retry_or_expose_response() {
    let server = fixture(response(503, "synthetic-server-secret"), Duration::ZERO).await;
    let result = server
        .api
        .traffic(&TrafficRequest { data: vec![] }, &CancellationToken::new())
        .await;
    assert_eq!(result, Err(ApiError::HttpStatus(503)));
    assert_eq!(server.count.load(Ordering::SeqCst), 1);
    assert!(!format!("{result:?}").contains("synthetic"));
}

fn sample_report() -> TrafficRequest {
    TrafficRequest::from_json(br#"{"data":[{"u":100,"d":200,"user_id":901}]}"#).unwrap()
}

fn assert_complete_post(bytes: &[u8], report: &TrafficRequest) {
    assert!(bytes.starts_with(b"POST /mod_mu/users/traffic?"));
    let end = bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .unwrap();
    assert_eq!(&bytes[end + 4..], report.to_json().unwrap());
}

#[tokio::test]
async fn socket_upload_report_failure_does_not_replay_or_charge_unauthenticated_bytes() {
    use jz_node_relay::{AuthenticatedAccount, TcpUpload, TrafficBook, UdpUpload};
    use tokio::net::{TcpStream, UdpSocket};

    tokio::time::timeout(Duration::from_secs(5), async {
        let mut server = fixture(response(503, "synthetic failure"), Duration::ZERO).await;
        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let session = AuthenticatedAccount::after_authentication(&meter).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut target, _) = listener.accept().await.unwrap();
        let (_read, write) = socket.into_split();
        let mut tcp = TcpUpload::unauthenticated(write);
        assert_eq!(
            tcp.write_all(b"1234567").await.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        tcp.bind_authenticated(&session).unwrap();
        tcp.write_all(b"0123456789").await.unwrap();
        tcp.shutdown().await.unwrap();
        let mut received = Vec::new();
        target.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"0123456789");
        let first = book.capture().unwrap();
        assert_eq!(
            first,
            TrafficRequest::from_json(br#"{"data":[{"u":10,"d":0,"user_id":17}]}"#).unwrap()
        );
        assert_eq!(
            server.api.traffic(&first, &CancellationToken::new()).await,
            Err(ApiError::HttpStatus(503))
        );
        assert_complete_post(&server.requests.recv().await.unwrap(), &first);
        drop(first);
        assert!(book.capture().unwrap().data.is_empty());

        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut udp = UdpUpload::unauthenticated(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        udp.bind_authenticated(&session).unwrap();
        assert_eq!(
            udp.send_to(b"abc", target.local_addr().unwrap())
                .await
                .unwrap(),
            3
        );
        let mut received = [0; 16];
        let (length, _) = target.recv_from(&mut received).await.unwrap();
        assert_eq!(&received[..length], b"abc");
        let second = book.capture().unwrap();
        assert_eq!(
            second,
            TrafficRequest::from_json(br#"{"data":[{"u":3,"d":0,"user_id":17}]}"#).unwrap()
        );
        assert_eq!(
            server.api.traffic(&second, &CancellationToken::new()).await,
            Err(ApiError::HttpStatus(503))
        );
        assert_complete_post(&server.requests.recv().await.unwrap(), &second);
        drop(second);
        assert!(book.capture().unwrap().data.is_empty());
        assert_eq!(meter.snapshot().unwrap().u, 13);
        assert_eq!(server.count.load(Ordering::SeqCst), 2);
    })
    .await
    .expect("bounded socket-to-HTTP failure fixture");
}

#[tokio::test]
async fn batch_retirement_posts_active_and_retired_socket_traffic_in_one_request() {
    use jz_node_relay::{AuthenticatedAccount, TrafficBook, UdpUpload};
    use tokio::net::UdpSocket;

    tokio::time::timeout(Duration::from_secs(5), async {
        let mut server = fixture(response(200, r#"{"ret":1,"data":"ok"}"#), Duration::ZERO).await;
        let mut book = TrafficBook::new(3).unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = target.local_addr().unwrap();
        let mut meters = Vec::new();
        let mut uploads = Vec::new();
        for (port, user_id, payload) in [
            (9001, 17, b"a".as_slice()),
            (9002, 18, b"bb".as_slice()),
            (9003, 19, b"ccc".as_slice()),
        ] {
            let meter = book.open_account(port, user_id).unwrap();
            let session = AuthenticatedAccount::after_authentication(&meter).unwrap();
            let mut upload = UdpUpload::unauthenticated(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            upload.bind_authenticated(&session).unwrap();
            assert_eq!(upload.send_to(payload, destination).await.unwrap(), payload.len());
            let mut received = [0; 16];
            let (length, _) = target.recv_from(&mut received).await.unwrap();
            assert_eq!(&received[..length], payload);
            meters.push(meter);
            uploads.push(upload);
        }
        // This batch replaces this cycle's periodic capture, so there is one
        // HTTP request containing both retired tails and still-active deltas.
        let report = book.retire_many(&meters[..2]).unwrap();
        assert_eq!(
            report,
            TrafficRequest::from_json(br#"{"data":[{"u":1,"d":0,"user_id":17},{"u":2,"d":0,"user_id":18},{"u":3,"d":0,"user_id":19}]}"#).unwrap()
        );
        server.api.traffic(&report, &CancellationToken::new()).await.unwrap();
        assert_complete_post(&server.requests.recv().await.unwrap(), &report);
        assert_eq!(server.count.load(Ordering::SeqCst), 1);
        assert!(uploads[0].send_to(b"retired", destination).await.is_err());
        assert!(uploads[1].send_to(b"retired", destination).await.is_err());
        assert_eq!(uploads[2].send_to(b"four", destination).await.unwrap(), 4);
        let mut received = [0; 16];
        let (length, _) = target.recv_from(&mut received).await.unwrap();
        assert_eq!(&received[..length], b"four");
        let next = book.capture().unwrap();
        assert_eq!(
            next,
            TrafficRequest::from_json(br#"{"data":[{"u":4,"d":0,"user_id":19}]}"#).unwrap()
        );
        server.api.traffic(&next, &CancellationToken::new()).await.unwrap();
        assert_complete_post(&server.requests.recv().await.unwrap(), &next);
        assert_eq!(server.count.load(Ordering::SeqCst), 2);
        assert!(book.capture().unwrap().data.is_empty());
    })
    .await
    .expect("bounded batch retirement HTTP fixture");
}

#[tokio::test]
async fn connection_closed_after_complete_post_is_not_replayed() {
    let mut server = fixture(String::new(), Duration::ZERO).await;
    let report = sample_report();
    let result = server.api.traffic(&report, &CancellationToken::new()).await;
    assert!(matches!(
        result,
        Err(ApiError::Transport | ApiError::Connection)
    ));
    assert_complete_post(&server.requests.recv().await.unwrap(), &report);
    assert_eq!(server.count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn timeout_after_complete_post_is_not_replayed() {
    let mut server = fixture(
        response(200, r#"{"ret":1,"data":"ok"}"#),
        Duration::from_secs(5),
    )
    .await;
    let report = sample_report();
    assert_eq!(
        server.api.traffic(&report, &CancellationToken::new()).await,
        Err(ApiError::Timeout)
    );
    assert_complete_post(&server.requests.recv().await.unwrap(), &report);
    assert_eq!(server.count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cancel_after_complete_post_is_not_replayed() {
    let mut server = fixture(
        response(200, r#"{"ret":1,"data":"ok"}"#),
        Duration::from_secs(5),
    )
    .await;
    let report = sample_report();
    let cancel = CancellationToken::new();
    let call = server.api.traffic(&report, &cancel);
    tokio::pin!(call);
    tokio::select! {
        result = &mut call => panic!("POST completed before cancellation: {result:?}"),
        bytes = server.requests.recv() => {
            assert_complete_post(&bytes.unwrap(), &report);
            cancel.cancel();
        }
    }
    assert_eq!(call.await, Err(ApiError::Cancelled));
    assert_eq!(server.count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn never_follows_redirects_with_credentials() {
    let server=fixture("HTTP/1.1 307 Temporary Redirect\r\nLocation: https://other.example.test/collect\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),Duration::ZERO).await;
    assert_eq!(
        server.api.ping(&CancellationToken::new()).await,
        Err(ApiError::HttpStatus(307))
    );
    assert_eq!(server.count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cancels_inflight_request() {
    let mut server = fixture(
        response(200, r#"{"ret":1,"data":"pong"}"#),
        Duration::from_millis(300),
    )
    .await;
    let cancel = CancellationToken::new();
    let call = server.api.ping(&cancel);
    tokio::pin!(call);
    tokio::select! {
        value=&mut call => panic!("request finished before fixture received it: {value:?}"),
        _=server.requests.recv() => cancel.cancel(),
    }
    assert_eq!(call.await, Err(ApiError::Cancelled));
    assert_eq!(server.count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cancelled_before_start_sends_nothing() {
    let server = fixture(response(200, r#"{"ret":1,"data":"pong"}"#), Duration::ZERO).await;
    let cancel = CancellationToken::new();
    cancel.cancel();
    assert_eq!(server.api.ping(&cancel).await, Err(ApiError::Cancelled));
    assert_eq!(server.count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn response_body_size_is_bounded() {
    let server = fixture(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_RESPONSE_BYTES + 1
        ),
        Duration::ZERO,
    )
    .await;
    assert_eq!(
        server.api.ping(&CancellationToken::new()).await,
        Err(ApiError::ResponseTooLarge)
    );
}

#[tokio::test]
async fn chunked_response_cannot_exceed_body_limit() {
    let first = "x".repeat(MAX_RESPONSE_BYTES / 2);
    let second = "x".repeat(MAX_RESPONSE_BYTES / 2 + 1);
    let server = fixture_deadline(vec![(Duration::ZERO, format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        first.len(), first, second.len(), second
    ).into_bytes())], Duration::from_secs(5)).await;
    assert_eq!(
        server.api.ping(&CancellationToken::new()).await,
        Err(ApiError::ResponseTooLarge)
    );
}

#[tokio::test]
async fn deadline_covers_stalled_response_body() {
    let server = chunk_fixture(vec![
        (
            Duration::ZERO,
            b"HTTP/1.1 200 OK\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{".to_vec(),
        ),
        (
            Duration::from_secs(5),
            b"\"ret\":1,\"data\":\"pong\"}".to_vec(),
        ),
    ])
    .await;
    assert_eq!(
        server.api.ping(&CancellationToken::new()).await,
        Err(ApiError::Timeout)
    );
    assert_eq!(server.count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn deadline_covers_wait_for_response_without_retry() {
    let server = fixture(
        response(200, r#"{"ret":1,"data":"pong"}"#),
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(
        server.api.ping(&CancellationToken::new()).await,
        Err(ApiError::Timeout)
    );
    assert_eq!(server.count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn users_null_is_valid_but_html_or_wrong_ping_is_not() {
    let server = fixture(response(200, r#"{"ret":1,"data":null}"#), Duration::ZERO).await;
    assert!(server
        .api
        .users(&CancellationToken::new())
        .await
        .unwrap()
        .as_value()
        .is_null());
    assert_eq!(
        server.api.ping(&CancellationToken::new()).await,
        Err(ApiError::InvalidResponse)
    );
    assert_eq!(envelope(br#"{"ret":1}"#), Err(ApiError::InvalidResponse));
    assert_eq!(envelope(br#"{"ret":0}"#), Err(ApiError::Rejected));
    assert_eq!(
        envelope(br#"{"ret":0,"data":"secret"}"#),
        Err(ApiError::Rejected)
    );
    assert_eq!(
        envelope(b"<html>secret</html>"),
        Err(ApiError::InvalidResponse)
    );
    assert_eq!(
        envelope(br#"{"ret":1,"data":[],"data":null}"#),
        Err(ApiError::InvalidResponse)
    );
}

#[test]
fn envelope_requires_an_object_and_distinguishes_missing_from_null() {
    assert_eq!(envelope(br#"{"ret":1,"data":null}"#), Ok(Value::Null));
    for body in [
        br#"[1,null]"#.as_slice(),
        br#"[0]"#,
        br#"{"ret":1}"#,
        br#"{"ret":0,"ret":1,"data":[]}"#,
        br#"{"ret":1,"data":null,"data":[]}"#,
    ] {
        assert_eq!(envelope(body), Err(ApiError::InvalidResponse));
    }
}

#[tokio::test]
async fn node_info_and_users_validate_outer_shapes_and_paths() {
    let mut server = fixture(response(200, r#"{"ret":1,"data":{}}"#), Duration::ZERO).await;
    assert!(server
        .api
        .node_info(&CancellationToken::new())
        .await
        .unwrap()
        .as_value()
        .is_object());
    let request = server.requests.recv().await.unwrap();
    let line = std::str::from_utf8(&request)
        .unwrap()
        .lines()
        .next()
        .unwrap();
    assert_eq!(
        line,
        "GET /mod_mu/nodes/17/info?key=synthetic-key-%26%3D123 HTTP/1.1"
    );
    assert!(matches!(
        server.api.users(&CancellationToken::new()).await,
        Err(ApiError::InvalidResponse)
    ));

    let server = fixture(response(200, r#"{"ret":1,"data":[]}"#), Duration::ZERO).await;
    assert!(server
        .api
        .users(&CancellationToken::new())
        .await
        .unwrap()
        .as_value()
        .is_array());
    assert!(matches!(
        server.api.node_info(&CancellationToken::new()).await,
        Err(ApiError::InvalidResponse)
    ));
}
