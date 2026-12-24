#![cfg(unix)]

use std::process::Stdio;
use std::time::{Duration, Instant};

use rustix::process::{kill_process, Pid, Signal};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::process::{Child, Command};
use tokio::time::timeout;

#[cfg(target_os = "linux")]
mod support;

const SECRET: &str = "cli-synthetic-private-key";
const FIXTURE_DEADLINE: Duration = Duration::from_secs(5);
const CANCEL_DEADLINE: Duration = Duration::from_secs(2);

fn command(url: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_jz-node-api"));
    command
        .env_clear()
        .env("WEBAPI_URL", url)
        .env("WEBAPI_TOKEN", SECRET)
        .env("NODE_ID", "17")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

async fn cancel_and_check(child: Child, signal: Signal) {
    let pid = Pid::from_raw(i32::try_from(child.id().unwrap()).unwrap()).unwrap();
    let started = Instant::now();
    // This PID belongs to our unreaped child, never a process-name lookup.
    kill_process(pid, signal).unwrap();
    let output = timeout(CANCEL_DEADLINE, child.wait_with_output())
        .await
        .expect("CLI did not exit within the cancellation deadline")
        .unwrap();
    assert!(started.elapsed() < CANCEL_DEADLINE);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("stage=api_ping result=failed elapsed_ms="));
    assert!(stderr.contains("reason=api_request_cancelled"));
    assert_redacted(&stderr);
}

fn assert_redacted(output: &str) {
    for private in [SECRET, "https://", "localhost", "127.0.0.1", "key="] {
        assert!(
            !output.contains(private),
            "CLI output exposed a private field"
        );
    }
}

async fn stalled_handshake(signal: Signal) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut command = command(&format!("https://{address}"));
    #[cfg(target_os = "linux")]
    let _roots = set_test_root(
        &mut command,
        &support::certificates("localhost", false).root.pem(),
    );
    let child = command.arg("check-api").spawn().unwrap();
    let (mut stream, _) = timeout(FIXTURE_DEADLINE, listener.accept())
        .await
        .expect("CLI did not connect to the loopback fixture")
        .unwrap();
    // Observe an actual TLS ClientHello before signalling. No server TLS reply
    // is sent, so this cannot accidentally test an already-finished request.
    let mut record = [0; 5];
    timeout(FIXTURE_DEADLINE, stream.read_exact(&mut record))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record[0], 22);
    let length = usize::from(u16::from_be_bytes([record[3], record[4]]));
    assert!((1..=16 * 1024).contains(&length));
    let mut hello = vec![0; length];
    timeout(FIXTURE_DEADLINE, stream.read_exact(&mut hello))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hello[0], 1);
    cancel_and_check(child, signal).await;
    let mut byte = [0];
    assert_eq!(
        timeout(CANCEL_DEADLINE, stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn sigterm_exits_during_real_tls_handshake() {
    stalled_handshake(Signal::TERM).await;
}

#[tokio::test]
async fn ctrl_c_exits_during_real_tls_handshake() {
    stalled_handshake(Signal::INT).await;
}

#[cfg(target_os = "linux")]
fn set_test_root(command: &mut Command, pem: &str) -> tempfile::TempDir {
    let root_dir = tempfile::tempdir().unwrap();
    let root_path = root_dir.path().join("synthetic-ca.pem");
    std::fs::write(&root_path, pem).unwrap();
    let empty_roots = root_dir.path().join("empty-roots");
    std::fs::create_dir(&empty_roots).unwrap();
    command
        .env("SSL_CERT_FILE", &root_path)
        .env("SSL_CERT_DIR", &empty_roots);
    root_dir
}

#[cfg(target_os = "linux")]
async fn stalled_tls_response(signal: Signal) {
    use tokio::io::AsyncWriteExt;
    use tokio_rustls::TlsAcceptor;

    let certificates = support::certificates("localhost", false);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // These are the TLS dependency's existing child-process environment
    // settings. No application trust bypass or system CA change is involved.
    let mut command = command(&format!("https://localhost:{port}"));
    let _roots = set_test_root(&mut command, &certificates.root.pem());
    let child = command.arg("check-api").spawn().unwrap();
    let (stream, _) = timeout(FIXTURE_DEADLINE, listener.accept())
        .await
        .unwrap()
        .unwrap();
    let acceptor = TlsAcceptor::from(certificates.server);
    let mut stream = timeout(FIXTURE_DEADLINE, acceptor.accept(stream))
        .await
        .expect("CLI TLS handshake did not finish")
        .expect("CLI did not trust the isolated fixture CA");
    let request = timeout(FIXTURE_DEADLINE, support::read_request(&mut stream))
        .await
        .unwrap()
        .unwrap();
    assert!(
        request.starts_with(b"GET /mod_mu/func/ping?key=cli-synthetic-private-key HTTP/1.1\r\n")
    );
    // Send response headers and a partial body, then leave the body unfinished.
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{")
        .await
        .unwrap();
    stream.flush().await.unwrap();
    cancel_and_check(child, signal).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn sigterm_exits_during_verified_tls_response_body() {
    stalled_tls_response(Signal::TERM).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn ctrl_c_exits_during_verified_tls_response_body() {
    stalled_tls_response(Signal::INT).await;
}

#[tokio::test]
async fn cli_configuration_error_is_bounded_and_redacted() {
    let child = command("https://localhost/private-sensitive-path")
        .arg("check-api")
        .spawn()
        .unwrap();
    let output = timeout(CANCEL_DEADLINE, child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(
        stderr.trim(),
        "stage=config reason=configuration_site_invalid"
    );
    assert_redacted(&stderr);
    assert!(!stderr.contains("private-sensitive-path"));
}

#[tokio::test]
async fn cli_argument_error_exits_without_echoing_arguments() {
    let child = command("https://localhost").arg(SECRET).spawn().unwrap();
    let output = timeout(CANCEL_DEADLINE, child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("Usage: jz-node-api check-api"));
    assert_redacted(&stderr);
}

#[tokio::test]
async fn cli_non_utf8_argument_does_not_panic_or_echo_input() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let mut argument = SECRET.as_bytes().to_vec();
    argument.push(0xff);
    let child = command("https://localhost")
        .arg(OsString::from_vec(argument))
        .spawn()
        .unwrap();
    let output = timeout(CANCEL_DEADLINE, child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("Usage: jz-node-api check-api"));
    assert!(!stderr.contains("panicked"));
    assert_redacted(&stderr);
}
