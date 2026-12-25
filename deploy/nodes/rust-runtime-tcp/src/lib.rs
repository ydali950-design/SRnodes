//! One bounded SSR TCP connection. Listener admission and task tracking belong
//! to the caller. No logging, configuration loading or detached tasks.
mod queue;
mod tcp;
mod udp;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use jz_node_config::header::{self, ConnectType, ParseResult, TargetHeader};
use jz_node_relay::TcpDownload;
use jz_runtime_session::{AuthTime, DecodedTcp, SessionCodec, SessionError, MAX_CONTROL_OUTPUT};
use jz_runtime_transport::{
    ConnectionStage, DatagramFactory, ListenerView, Services, SessionContext, TransportError,
    CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, STREAM_BUFFER,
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
    let peer = if services.proxy_protocol {
        located(ConnectionStage::ProxyHeader, async {
            jz_runtime_net::proxy_protocol::read_tcp(&mut stream, peer, &view.cancel)
                .await
                .map_err(TransportError::from)
        })
        .await?
    } else {
        peer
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
    let initial = located(ConnectionStage::Handshake, async {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => Err(TransportError::Cancelled),
            result = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(
                &mut client_read, &mut client_write, &mut output, &mut codec,
                view, services, peer,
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
    located(ConnectionStage::TcpSetup, async { context.record_alive() }).await?;
    match initial.header.connect_type {
        ConnectType::Tcp => {
            let targets = located(
                ConnectionStage::TargetDns,
                context.guard(while_writing(
                    context.targets(&initial.header, false),
                    &mut output,
                    &mut client_write,
                    Some(&context),
                )),
            )
            .await?;
            let target = located(
                ConnectionStage::TargetConnect,
                context.guard(while_writing(
                    connect(&context, targets),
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
                    initial.payload,
                    &context,
                )),
            )
            .await
        }
        ConnectType::UdpOverTcp => {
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
}

async fn handshake(
    client: &mut OwnedReadHalf,
    writer: &mut TcpDownload,
    output: &mut Queue,
    codec: &mut SessionCodec,
    view: Arc<ListenerView>,
    services: Arc<Services>,
    peer: SocketAddr,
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
            });
        }
        let read = guarded(&view, context.as_ref(), async {
            loop {
                tokio::select! {
                    result = client.read(&mut wire), if output.room_for(MAX_CONTROL_OUTPUT) => return result.map_err(TransportError::from),
                    result = output.write(writer, context.as_ref().map(|value| &value.account)), if !output.is_empty() => { result?; }
                }
            }
        }).await?;
        if read == 0 {
            if !received_input {
                return Err(TransportError::EmptyInput);
            }
            codec.finish_input()?;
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

async fn connect(
    context: &SessionContext,
    targets: Vec<SocketAddr>,
) -> Result<TcpStream, TransportError> {
    located(
        ConnectionStage::TargetConnect,
        context.guard(async {
            tokio::time::timeout(CONNECT_TIMEOUT, async {
                let mut last = TransportError::Policy;
                for target in targets {
                    context.ensure_active()?;
                    match context.account.connect_tcp(target).await {
                        Ok(stream) => {
                            stream.set_nodelay(true)?;
                            return Ok(stream);
                        }
                        Err(error) => last = error.into(),
                    }
                }
                Err(last)
            })
            .await
            .map_err(|_| TransportError::Timeout)?
        }),
    )
    .await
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
