use super::*;
use jz_node_relay::TcpUpload;
use jz_runtime_session::{MAX_ENCODED_OUTPUT, MAX_PLAINTEXT_OUTPUT};
use jz_runtime_transport::{TcpProbe, TcpWriteSide, TCP_IDLE_TIMEOUT};

#[path = "tcp_rate_wait.rs"]
pub(super) mod rate_wait;

pub(super) struct ClientInput {
    pub payload: Vec<u8>,
    /// The handshake's fixed-size read allocation becomes the relay buffer.
    pub buffer: Vec<u8>,
}

// Keep the established ownership boundary; the additional probe is passive
// and must not be bundled into the authenticated context or traffic payload.
#[allow(clippy::too_many_arguments)]
pub(super) async fn drive<C: Codec>(
    codec: &mut C,
    mut client_read: OwnedReadHalf,
    client_write: TcpDownload,
    target: TcpStream,
    mut output: Queue,
    input: ClientInput,
    context: &SessionContext,
    probe: TcpProbe,
) -> Result<(), TransportError> {
    let (mut target_read, target_write) = target.into_split();
    let mut target_write = TcpUpload::unauthenticated(target_write);
    target_write.bind_authenticated(&context.account)?;
    let mut target_write =
        tcp_diagnostic::Writer::new(target_write, probe.clone(), TcpWriteSide::Target);
    let mut client_write =
        tcp_diagnostic::Writer::new(client_write, probe.clone(), TcpWriteSide::Client);
    let mut upload = Queue::default();
    upload.push(input.payload, false)?;
    let mut client_buffer = input.buffer;
    let mut target_buffer = vec![0; STREAM_BUFFER];
    let unlimited_upload = context.throttle_is_unlimited(true)?;
    let unlimited_download = context.throttle_is_unlimited(false)?;
    // A pending throttle borrows only the context. Its payload remains in this
    // direction's read buffer, which cannot be read again until it completes.
    let upload_rate = None;
    let download_rate = None;
    tokio::pin!(upload_rate, download_rate);
    let mut upload_size = 0;
    let mut download_size = 0;
    let mut controls = queue::Controls::default();
    let mut client_eof = false;
    let mut target_eof = false;
    let mut upload_closed = false;
    let mut download_closed = false;
    let mut last_activity = Instant::now();
    let idle = tokio::time::sleep_until(last_activity + TCP_IDLE_TIMEOUT);
    tokio::pin!(idle);
    loop {
        context.ensure_active()?;
        controls.flush(&mut output)?;
        if upload_closed && download_closed {
            return Ok(());
        }
        let shutdown_upload = client_eof && upload_rate.is_none();
        let shutdown_download = target_eof && download_rate.is_none() && controls.is_empty();
        probe.flow(
            upload.remaining(),
            output.remaining(),
            !client_eof && !upload.room_for(MAX_PLAINTEXT_OUTPUT),
            !target_eof && (!controls.is_empty() || !output.room_for_target(MAX_ENCODED_OUTPUT)),
        );
        let activity = tokio::select! {
            _ = &mut idle => return Err(TransportError::Timeout.at(ConnectionStage::TcpIdle, last_activity.elapsed())),
            result = client_read.read(&mut client_buffer), if !client_eof && upload_rate.is_none()
                && upload.room_for(MAX_PLAINTEXT_OUTPUT) => {
                let size = result?;
                probe.client_read(size);
                if size == 0 {
                    codec.finish()?;
                    client_eof = true;
                } else if unlimited_upload {
                    receive_upload(codec, &client_buffer[..size], &mut upload, &mut output,
                        &mut controls, download_closed, context)?;
                } else {
                    upload_size = size;
                    upload_rate.set(Some(context.throttle(size, true)));
                }
                size > 0
            }
            result = rate_wait::wait(upload_rate.as_mut(), &probe, true), if upload_rate.is_some() => {
                result?;
                upload_rate.set(None);
                receive_upload(codec, &client_buffer[..upload_size], &mut upload, &mut output,
                    &mut controls, download_closed, context)?;
                false
            }
            result = queue::advance(&mut upload, &mut target_write, None, shutdown_upload), if !upload_closed => {
                match result? { Some(_) => true, None => { upload_closed = true; false } }
            }
            result = target_read.read(&mut target_buffer), if !target_eof && download_rate.is_none()
                && controls.is_empty() && output.room_for_target(MAX_ENCODED_OUTPUT) => {
                let size = result?;
                probe.target_read(size);
                if size == 0 { target_eof = true; }
                else if unlimited_download { encode_download(codec, &target_buffer[..size], &mut output, context)?; }
                else {
                    download_size = size;
                    download_rate.set(Some(context.throttle(size, false)));
                }
                size > 0
            }
            result = rate_wait::wait(download_rate.as_mut(), &probe, false), if download_rate.is_some()
                && controls.is_empty() && output.room_for_target(MAX_ENCODED_OUTPUT) => {
                result?;
                download_rate.set(None);
                encode_download(codec, &target_buffer[..download_size], &mut output, context)?;
                false
            }
            result = queue::advance(&mut output, &mut client_write, Some(&context.account), shutdown_download), if !download_closed => {
                match result? { Some(_) => true, None => { download_closed = true; false } }
            }
        };
        if activity {
            last_activity = Instant::now();
            idle.as_mut().reset(last_activity + TCP_IDLE_TIMEOUT);
        }
    }
}

fn receive_upload<C: Codec>(
    codec: &mut C,
    bytes: &[u8],
    upload: &mut Queue,
    output: &mut Queue,
    controls: &mut queue::Controls,
    download_closed: bool,
    context: &SessionContext,
) -> Result<(), TransportError> {
    context.ensure_active()?;
    let decoded = codec.receive(bytes, context.services.clock.now()?)?;
    if decoded.user_id != Some(context.user.config.id) {
        return Err(TransportError::Identity);
    }
    // Target EOF has already propagated FIN in this direction. Keep valid
    // upload, but discard a control response whose download is already closed.
    if !download_closed {
        controls.enqueue(output, decoded.control)?;
    }
    upload.push(decoded.plaintext, false)
}

fn encode_download<C: Codec>(
    codec: &mut C,
    bytes: &[u8],
    output: &mut Queue,
    context: &SessionContext,
) -> Result<(), TransportError> {
    context.ensure_active()?;
    let encoded = codec.encode(bytes, context.services.clock.now()?.unix_seconds)?;
    output.push(encoded, true)
}
