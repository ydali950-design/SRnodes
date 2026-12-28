//! One bounded SSR TCP connection. Listener admission and task tracking belong
//! to the caller. No logging, configuration loading or detached tasks.
mod connect;
mod queue;
mod tcp;
mod tcp_diagnostic;
mod udp;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use jz_node_config::header::{self, ConnectType, ParseResult, TargetHeader};
use jz_node_relay::TcpDownload;
use jz_runtime_session::{AuthTime, DecodedTcp, SessionCodec, SessionError, MAX_CONTROL_OUTPUT};
#[cfg(all(test, target_os = "linux"))]
use jz_runtime_transport::CONNECT_TIMEOUT;
use jz_runtime_transport::{
    ConnectionStage, DatagramFactory, ListenerView, ProxyProtocolMode, Services, SessionContext,
    TransportError, HANDSHAKE_TIMEOUT, STREAM_BUFFER,
};
use tokio::io::AsyncReadExt;
use tokio::net::{tcp::OwnedReadHalf, TcpStream};
use tokio::time::Instant;

use queue::Queue;

type BlockFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, TransportError>> + Send>>;

// A small internal seam lets socket/state tests use synthetic plaintext without
// duplicating protocol cryptography. The public entry always uses SessionCodec.
trait Codec: Send {
    fn receive(&mut self, wire: &[u8], now: AuthTime) -> Result<DecodedTcp, SessionError>;
    fn encode(&mut self, bytes: &[u8], now: u32) -> Result<Vec<u8>, SessionError>;
    fn finish(&mut self) -> Result<(), SessionError>;
}
impl Codec for SessionCodec {
    fn receive(&mut self, wire: &[u8], now: AuthTime) -> Result<DecodedTcp, SessionError> {
        SessionCodec::receive(self, wire, now)
    }
    fn encode(&mut self, bytes: &[u8], now: u32) -> Result<Vec<u8>, SessionError> {
        self.encode_target(bytes, now)
    }
    fn finish(&mut self) -> Result<(), SessionError> {
        self.finish_input()
    }
}

/// The caller owns the global TCP permit and tracks this entire future in both
/// global and listener-generation task trackers.
pub async fn run_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    view: Arc<ListenerView>,
    services: Arc<Services>,
    datagrams: Arc<dyn DatagramFactory>,
) -> Result<(), TransportError> {
    located(ConnectionStage::TcpSetup, async {
        if view.cancel.is_cancelled() {
            return Err(TransportError::Cancelled);
        }
        // Match the original accepted-client and remote-target TCP_NODELAY setup.
        stream.set_nodelay(true)?;
        Ok(())
    })
    .await?;
    // This address is forwarding metadata, not user authentication. No account
    // or traffic is recorded until the existing SSR handshake authenticates.
    // Optional detection is part of the existing handshake budget, rather
    // than an additional wait before a fresh ten-second handshake timeout.
    let auto_deadline = (services.proxy_protocol == ProxyProtocolMode::Auto)
        .then(|| Instant::now() + HANDSHAKE_TIMEOUT);
    if let Some(deadline) = auto_deadline {
        // A silent direct client retains the original handshake deadline and
        // diagnostic stage. Peek leaves the first byte for bounded detection.
        located(ConnectionStage::Handshake, async {
            let mut first = [0u8; 1];
            tokio::select! {
                biased;
                _ = view.cancel.cancelled() => Err(TransportError::Cancelled),
                result = tokio::time::timeout_at(deadline, stream.peek(&mut first)) => {
                    if view.cancel.is_cancelled() {
                        return Err(TransportError::Cancelled);
                    }
                    result.map_err(|_| TransportError::Timeout)??;
                    Ok(())
                },
            }
        })
        .await?;
    }
    let (peer, prefetched) = match services.proxy_protocol {
        ProxyProtocolMode::Off => (peer, Vec::new()),
        ProxyProtocolMode::Required => (
            located(ConnectionStage::ProxyHeader, async {
                jz_runtime_net::proxy_protocol::read_tcp(&mut stream, peer, &view.cancel)
                    .await
                    .map_err(TransportError::from)
            })
            .await?,
            Vec::new(),
        ),
        ProxyProtocolMode::Auto => {
            located(ConnectionStage::ProxyHeader, async {
                let result = tokio::time::timeout_at(
                    auto_deadline.ok_or(TransportError::State)?,
                    jz_runtime_net::proxy_protocol::read_tcp_optional(
                        &mut stream,
                        peer,
                        &view.cancel,
                    ),
                )
                .await;
                if view.cancel.is_cancelled() {
                    return Err(TransportError::Cancelled);
                }
                result
                    .map_err(|_| TransportError::Timeout)?
                    .map_err(TransportError::from)
            })
            .await?
        }
    };
    let mut codec = located(ConnectionStage::TcpSetup, async {
        let codec = view.security.new_tcp_session(tcp_mss(&stream))?;
        if codec.generation() != view.security.generation() {
            return Err(TransportError::State);
        }
        Ok(codec)
    })
    .await?;
    let (mut client_read, client_write) = stream.into_split();
    let mut client_write = TcpDownload::handshake(client_write);
    let mut output = Queue::default();
    let cancellation = view.cancel.clone();
    let handshake_deadline = auto_deadline.unwrap_or_else(|| Instant::now() + HANDSHAKE_TIMEOUT);
    let initial = located(ConnectionStage::Handshake, async {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => Err(TransportError::Cancelled),
            result = tokio::time::timeout_at(handshake_deadline, handshake(
                &mut client_read, &mut client_write, &mut output, &mut codec,
                view, services, (peer, prefetched),
            )) => result.map_err(|_| TransportError::Timeout)?,
        }
    })
    .await?;
    let context = initial.context;
    located(
        ConnectionStage::Audit,
        context.guard(while_writing(
            context.audit(&initial.audit),
            &mut output,
            &mut client_write,
            Some(&context),
        )),
    )
    .await?;
    drop(initial.audit);
    located(ConnectionStage::TcpSetup, async { context.record_alive() }).await?;
    match initial.header.connect_type {
        ConnectType::Tcp => {
            let trace = context.services.tcp_diagnostics.begin();
            let result = async {
                let target = located(
                    ConnectionStage::TargetConnect,
                    context.guard(while_writing(
                        connect::target(&context, &initial.header),
                        &mut output,
                        &mut client_write,
                        Some(&context),
                    )),
                )
                .await?;
                located(
                    ConnectionStage::TcpRelay,
                    context.guard(tcp::drive(
                        &mut codec,
                        client_read,
                        client_write,
                        target,
                        output,
                        tcp::ClientInput {
                            payload: initial.payload,
                            buffer: initial.wire,
                        },
                        &context,
                        trace.probe(),
                    )),
                )
                .await
            }
            .await;
            trace.finish(&result);
            result
        }
        ConnectType::UdpOverTcp => {
            drop(initial.wire);
            located(
                ConnectionStage::UdpRelay,
                context.guard(udp::drive(
                    &mut codec,
                    client_read,
                    client_write,
                    datagrams,
                    output,
                    initial.payload,
                    &context,
                )),
            )
            .await
        }
    }
}

fn tcp_mss(stream: &TcpStream) -> usize {
    #[cfg(all(unix, not(any(target_os = "redox", target_os = "wasi"))))]
    if let Ok(value) = socket2::SockRef::from(stream).tcp_mss() {
        if (501..=1500).contains(&value) {
            return value as usize;
        }
    }
    let _ = stream;
    1460
}

struct Initial {
    context: SessionContext,
    header: TargetHeader,
    payload: Vec<u8>,
    audit: Vec<u8>,
    wire: Vec<u8>,
}

async fn handshake<C: Codec>(
    client: &mut OwnedReadHalf,
    writer: &mut TcpDownload,
    output: &mut Queue,
    codec: &mut C,
    view: Arc<ListenerView>,
    services: Arc<Services>,
    (peer, mut prefetched): (SocketAddr, Vec<u8>),
) -> Result<Initial, TransportError> {
    let mut context: Option<SessionContext> = None;
    let mut initial = Vec::new();
    let mut wire = vec![0; STREAM_BUFFER];
    let mut received_input = false;
    loop {
        if let Some((header, payload, audit)) = initial_request(&initial)? {
            return Ok(Initial {
                context: context.ok_or(TransportError::Identity)?,
                header,
                payload,
                audit,
                wire,
            });
        }
        let read = if !prefetched.is_empty() {
            let prefix_len = prefetched.len();
            if prefix_len > wire.len() {
                return Err(TransportError::State);
            }
            wire[..prefix_len].copy_from_slice(&prefetched);
            prefetched.clear();
            // Merge bytes already available with the probed prefix. Splitting
            // one ready packet would add an artificial rate-limiter debt wait.
            let available = match client.try_read(&mut wire[prefix_len..]) {
                Ok(length) => length,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => 0,
                Err(error) => return Err(error.into()),
            };
            prefix_len + available
        } else {
            guarded(&view, context.as_ref(), async {
            loop {
                tokio::select! {
                    result = client.read(&mut wire), if output.room_for(MAX_CONTROL_OUTPUT) => return result.map_err(TransportError::from),
                    result = output.write(writer, context.as_ref().map(|value| &value.account)), if !output.is_empty() => { result?; }
                }
            }
            }).await?
        };
        if read == 0 {
            if !received_input {
                return Err(TransportError::EmptyInput);
            }
            codec.finish()?;
            return Err(TransportError::Header);
        }
        received_input = true;
        // The UID known before this read decides its user-rate debt. A block
        // that first establishes identity is never charged to that user later.
        let rate = async {
            if let Some(context) = &context {
                context.throttle(read, true).await
            } else {
                view.listener_rates
                    .upload
                    .wait_for(read, &view.cancel)
                    .await
                    .map_err(TransportError::from)
            }
        };
        guarded(
            &view,
            context.as_ref(),
            while_writing(rate, output, writer, context.as_ref()),
        )
        .await?;
        let decoded = codec.receive(&wire[..read], services.clock.now()?)?;
        if context.is_none() {
            if let Some(user_id) = decoded.user_id {
                let authenticated =
                    SessionContext::authenticated(view.clone(), services.clone(), user_id, peer)?;
                writer.bind_authenticated(&authenticated.account)?;
                context = Some(authenticated);
            }
        }
        output.push(decoded.control, false)?;
        append(&mut initial, &decoded.plaintext)?;
    }
}

type ParsedInitial = (TargetHeader, Vec<u8>, Vec<u8>);
fn initial_request(bytes: &[u8]) -> Result<Option<ParsedInitial>, TransportError> {
    let clear = match header::pre_parse_header(bytes).map_err(|_| TransportError::Header)? {
        ParseResult::NeedMore => return Ok(None),
        ParseResult::Complete { value, .. } => value,
    };
    match header::parse_target_header(&clear).map_err(|_| TransportError::Header)? {
        ParseResult::NeedMore => Ok(None),
        ParseResult::Complete { value, consumed } => {
            Ok(Some((value, clear[consumed..].to_vec(), clear)))
        }
    }
}

fn append(buffer: &mut Vec<u8>, bytes: &[u8]) -> Result<(), TransportError> {
    if buffer
        .len()
        .checked_add(bytes.len())
        .filter(|size| *size <= header::MAX_DECODE_BUFFER)
        .is_none()
    {
        return Err(TransportError::Limit);
    }
    buffer.extend_from_slice(bytes);
    Ok(())
}

async fn guarded<T>(
    view: &ListenerView,
    context: Option<&SessionContext>,
    operation: impl Future<Output = Result<T, TransportError>>,
) -> Result<T, TransportError> {
    if let Some(context) = context {
        return context.guard(operation).await;
    }
    tokio::select! {
        biased;
        _ = view.cancel.cancelled() => Err(TransportError::Cancelled),
        result = operation => { if view.cancel.is_cancelled() { Err(TransportError::Cancelled) } else { result } }
    }
}

async fn while_writing<T>(
    operation: impl Future<Output = Result<T, TransportError>>,
    output: &mut Queue,
    writer: &mut TcpDownload,
    context: Option<&SessionContext>,
) -> Result<T, TransportError> {
    tokio::pin!(operation);
    loop {
        tokio::select! {
            result = &mut operation => return result,
            // Control writes run beside audit/DNS/connect. Attribute a failed
            // write here before an outer operation can attach its own stage.
            result = located(ConnectionStage::TcpRelay, output.write(writer, context.map(|value| &value.account))), if !output.is_empty() => { result?; }
        }
    }
}

#[cfg(test)]
async fn connect(
    context: &SessionContext,
    targets: Vec<SocketAddr>,
) -> Result<TcpStream, TransportError> {
    connect::resolved(context, targets).await
}

async fn located<T>(
    stage: ConnectionStage,
    operation: impl Future<Output = Result<T, TransportError>>,
) -> Result<T, TransportError> {
    let started = Instant::now();
    operation
        .await
        .map_err(|error| error.at(stage, started.elapsed()))
}

fn rate_block(context: &SessionContext, bytes: Vec<u8>, upload: bool) -> BlockFuture {
    let context = context.clone();
    Box::pin(async move {
        context.throttle(bytes.len(), upload).await?;
        Ok(bytes)
    })
}

async fn pending_block(future: &mut Option<BlockFuture>) -> Result<Vec<u8>, TransportError> {
    match future {
        Some(future) => future.await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests;
