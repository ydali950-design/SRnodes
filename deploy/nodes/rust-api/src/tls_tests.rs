use super::*;
use crate::tls_support::{certificates, read_request};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

async fn tls_exchange(
    host: &str,
    expired: bool,
    trust_server_ca: bool,
) -> (Result<(), ApiError>, bool) {
    let certificates = certificates(host, expired);
    let trusted = if trust_server_ca {
        certificates.root.der().to_vec()
    } else {
        crate::tls_support::certificates("localhost", false)
            .root
            .der()
            .to_vec()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let acceptor = TlsAcceptor::from(certificates.server);
        let Ok(mut stream) = acceptor.accept(stream).await else {
            return false;
        };
        let Ok(request) = read_request(&mut stream).await else {
            return false;
        };
        assert!(request.starts_with(b"GET /mod_mu/func/ping?key=tls-synthetic-secret HTTP/1.1\r\n"));
        let body = r#"{"ret":1,"data":"pong"}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        true
    });
    let deadline = Duration::from_secs(5);
    // Reuse production policies with a fixture deadline, dedicated trust root,
    // and loopback resolution. Certificate/name verification stays enabled.
    let builder = NodeApi::client_builder(deadline)
        .tls_certs_only([reqwest::Certificate::from_der(&trusted).unwrap()])
        .resolve("localhost", address);
    let api = NodeApi::build(
        Url::parse(&format!("https://localhost:{}", address.port())).unwrap(),
        "tls-synthetic-secret".to_owned(),
        17,
        deadline,
        builder,
    )
    .unwrap();
    let result = api.ping(&CancellationToken::new()).await;
    let received_http = tokio::time::timeout(deadline, worker)
        .await
        .expect("TLS fixture did not finish")
        .unwrap();
    (result, received_http)
}

#[tokio::test]
async fn trusted_ca_completes_real_tls_and_ping() {
    assert_eq!(tls_exchange("localhost", false, true).await, (Ok(()), true));
}

#[tokio::test]
async fn untrusted_ca_is_rejected_before_http() {
    assert_eq!(
        tls_exchange("localhost", false, false).await,
        (Err(ApiError::Connection), false)
    );
}

#[tokio::test]
async fn certificate_name_mismatch_is_rejected_before_http() {
    assert_eq!(
        tls_exchange("different.example.test", false, true).await,
        (Err(ApiError::Connection), false)
    );
}

#[tokio::test]
async fn expired_leaf_is_rejected_before_http() {
    assert_eq!(
        tls_exchange("localhost", true, true).await,
        (Err(ApiError::Connection), false)
    );
}
