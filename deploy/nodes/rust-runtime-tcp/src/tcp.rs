use super::*;
use jz_node_relay::TcpUpload;
use jz_runtime_session::{MAX_ENCODED_OUTPUT, MAX_PLAINTEXT_OUTPUT};
use jz_runtime_transport::TCP_IDLE_TIMEOUT;

pub(super) async fn drive<C: Codec>(
    codec: &mut C,
    mut client_read: OwnedReadHalf,
    mut client_write: TcpDownload,
    target: TcpStream,
    mut output: Queue,
    initial: Vec<u8>,
    context: &SessionContext,
) -> Result<(), TransportError> {
    let (mut target_read, target_write) = target.into_split();
    let mut target_write = TcpUpload::unauthenticated(target_write);
    target_write.bind_authenticated(&context.account)?;
    let mut upload = Queue::default();
    upload.push(initial, false)?;
    let mut client_buffer = vec![0; STREAM_BUFFER];
    let mut target_buffer = vec![0; STREAM_BUFFER];
    let mut upload_rate = None;
    let mut download_rate = None;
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
        let activity = tokio::select! {
            _ = &mut idle => return Err(TransportError::Timeout.at(ConnectionStage::TcpIdle, last_activity.elapsed())),
            result = client_read.read(&mut client_buffer), if !client_eof && upload_rate.is_none()
                && upload.room_for(MAX_PLAINTEXT_OUTPUT) => {
                let size = result?;
                if size == 0 {
                    codec.finish()?;
                    client_eof = true;
                } else {
                    upload_rate = Some(rate_block(context, client_buffer[..size].to_vec(), true));
                }
                size > 0
            }
            result = pending_block(&mut upload_rate), if upload_rate.is_some() => {
                let bytes = result?;
                upload_rate = None;
                context.ensure_active()?;
                let decoded = codec.receive(&bytes, context.services.clock.now()?)?;
                if decoded.user_id != Some(context.user.config.id) { return Err(TransportError::Identity); }
                // Target EOF has already propagated FIN in this direction.
                // Authentication can still request a sendback while decoding
                // valid upload; discard only that now-unsendable control.
                if !download_closed {
                    controls.enqueue(&mut output, decoded.control)?;
                }
                upload.push(decoded.plaintext, false)?;
                false
            }
            result = queue::advance(&mut upload, &mut target_write, None, shutdown_upload), if !upload_closed => {
                match result? { Some(_) => true, None => { upload_closed = true; false } }
            }
            result = target_read.read(&mut target_buffer), if !target_eof && download_rate.is_none()
                && controls.is_empty() && output.room_for_target(MAX_ENCODED_OUTPUT) => {
                let size = result?;
                if size == 0 { target_eof = true; }
                else { download_rate = Some(rate_block(context, target_buffer[..size].to_vec(), false)); }
                size > 0
            }
            result = pending_block(&mut download_rate), if download_rate.is_some()
                && controls.is_empty() && output.room_for_target(MAX_ENCODED_OUTPUT) => {
                let bytes = result?;
                download_rate = None;
                context.ensure_active()?;
                let encoded = codec.encode(&bytes, context.services.clock.now()?.unix_seconds)?;
                output.push(encoded, true)?;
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
