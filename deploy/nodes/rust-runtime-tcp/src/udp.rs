use super::*;
use jz_node_config::header::{HeaderError, UdpDatagram, MAX_DECODE_BUFFER};
use jz_runtime_session::{MAX_ENCODED_OUTPUT, MAX_PLAINTEXT_OUTPUT};
use jz_runtime_transport::{DatagramChannel, UdpOutcome, UdpReason, UdpStage, TCP_IDLE_TIMEOUT};
use tokio::io::AsyncWriteExt;

pub(super) async fn drive<C: Codec>(
    codec: &mut C,
    mut client_read: OwnedReadHalf,
    mut client_write: TcpDownload,
    factory: Arc<dyn DatagramFactory>,
    mut output: Queue,
    mut frames: Vec<u8>,
    context: &SessionContext,
) -> Result<(), TransportError> {
    let mut input = vec![0; STREAM_BUFFER];
    let mut upload_rate = None;
    let mut download_rate = None;
    let mut controls = queue::Controls::default();
    let mut channel: Option<DatagramChannel> = None;
    let mut requests_closed = false;
    let mut request: Option<UdpDatagram> = None;
    let mut input_finished = false;
    let mut last_activity = Instant::now();
    let idle = tokio::time::sleep_until(last_activity + TCP_IDLE_TIMEOUT);
    tokio::pin!(idle);
    loop {
        context.ensure_active()?;
        controls.flush(&mut output)?;
        if request.is_none() {
            request = next_frame(&mut frames)?;
            if let Some(packet) = &request {
                context.services.udp_diagnostics.record(
                    UdpStage::Authenticated,
                    UdpOutcome::Accepted,
                    UdpReason::None,
                    1,
                    packet.payload.len() as u64,
                );
            }
        }
        if input_finished && request.is_none() && !frames.is_empty() {
            return Err(TransportError::Header);
        }
        if channel.is_none() && request.is_some() {
            context.ensure_active()?;
            channel = Some(factory.open(context.clone()).map_err(|error| {
                let reason = UdpReason::from_error(&error);
                context.services.udp_diagnostics.record(
                    UdpStage::SessionQueue,
                    reason.discarded(),
                    reason,
                    1,
                    request
                        .as_ref()
                        .map_or(0, |packet| packet.payload.len() as u64),
                );
                error
            })?);
            requests_closed = false;
        }
        // A factory's60s idle session is shorter than the TCP carrier lifetime.
        // A closed sender alone is not enough to reopen: wait until responses
        // reaches EOF, proving the old workers and permits have been released.
        let (request_sender, response_receiver) = match channel.as_mut() {
            Some(channel) => {
                requests_closed |= channel.requests.is_closed() || channel.cancel.is_cancelled();
                (Some(&channel.requests), Some(&mut channel.responses))
            }
            None => (None, None),
        };
        let mut retire_channel = false;
        let activity = tokio::select! {
            _ = &mut idle => {
                if input_finished && frames.is_empty() && request.is_none() && upload_rate.is_none()
                    && download_rate.is_none() && output.is_empty() && controls.is_empty() {
                    client_write.shutdown().await?;
                    return Ok(());
                }
                return Err(TransportError::Timeout.at(ConnectionStage::UdpIdle, last_activity.elapsed()));
            }
            result = client_read.read(&mut input), if !input_finished && upload_rate.is_none() && request.is_none()
                && frames.len() <= queue::QUEUE_LIMIT - MAX_PLAINTEXT_OUTPUT => {
                let size = result?;
                if size == 0 { codec.finish()?; input_finished = true; }
                else { upload_rate = Some(rate_block(context, input[..size].to_vec(), true)); }
                size > 0
            }
            result = pending_block(&mut upload_rate), if upload_rate.is_some() => {
                let bytes = result?;
                upload_rate = None;
                context.ensure_active()?;
                let decoded = codec.receive(&bytes, context.services.clock.now()?)?;
                if decoded.user_id != Some(context.user.config.id) { return Err(TransportError::Identity); }
                controls.enqueue(&mut output, decoded.control)?;
                append_frames(&mut frames, &decoded.plaintext)?;
                false
            }
            permit = async {
                match request_sender {
                    Some(sender) => sender.reserve().await,
                    None => std::future::pending().await,
                }
            }, if request.is_some() && !requests_closed => {
                context.ensure_active()?;
                match permit {
                    Ok(permit) => permit.send(request.take().ok_or(TransportError::State)?),
                    // This frame was never accepted by the factory. Preserve
                    // only this local request; sent frames are never retained.
                    Err(_) => requests_closed = true,
                }
                false
            }
            response = async {
                match response_receiver {
                    Some(receiver) => receiver.recv().await,
                    None => std::future::pending().await,
                }
            }, if download_rate.is_none()
                && controls.is_empty() && output.room_for_target(MAX_ENCODED_OUTPUT) => {
                match response {
                    None => { retire_channel = true; false }
                    Some(response) => {
                        let response = response?;
                        // Old tcprelay counts the complete UDP-over-TCP clear
                        // frame (length,frag,address,port,payload) for throttling.
                        match header::encode_udp_over_tcp_response(response.source, &response.payload) {
                            Ok(framed) => {
                                download_rate = Some(rate_block(context, framed, false));
                                true
                            }
                            // A valid target datagram can exceed the carrier's
                            // u16 frame length after its source header is added.
                            // Drop only this response, before throttle or billing.
                            Err(HeaderError::Limit) => {
                                context.services.udp_diagnostics.record(UdpStage::CarrierEncode, UdpOutcome::Dropped, UdpReason::FrameTooLarge, 1, response.payload.len() as u64);
                                false
                            },
                            Err(_) => {
                                context.services.udp_diagnostics.record(UdpStage::CarrierEncode, UdpOutcome::Dropped, UdpReason::Header, 1, response.payload.len() as u64);
                                return Err(TransportError::Header);
                            },
                        }
                    }
                }
            }
            result = pending_block(&mut download_rate), if download_rate.is_some()
                && controls.is_empty() && output.room_for_target(MAX_ENCODED_OUTPUT) => {
                let framed = result?;
                download_rate = None;
                context.ensure_active()?;
                let encoded = codec.encode(&framed, context.services.clock.now()?.unix_seconds)?;
                output.push(encoded, true)?;
                false
            }
            result = output.write(&mut client_write, Some(&context.account)), if !output.is_empty() => {
                let size = result?;
                // A stream write may cover only part of an encoded frame. Do
                // not invent a successful UDP packet count from a short write.
                context.services.udp_diagnostics.record(UdpStage::CarrierWrite, UdpOutcome::Accepted, UdpReason::None, 0, size as u64);
                true
            }
        };
        if retire_channel {
            channel = None;
            requests_closed = false;
        }
        if activity {
            last_activity = Instant::now();
            idle.as_mut().reset(last_activity + TCP_IDLE_TIMEOUT);
        }
    }
}

fn append_frames(buffer: &mut Vec<u8>, bytes: &[u8]) -> Result<(), TransportError> {
    if buffer
        .len()
        .checked_add(bytes.len())
        .filter(|size| *size <= queue::QUEUE_LIMIT)
        .is_none()
    {
        return Err(TransportError::Limit);
    }
    buffer.extend_from_slice(bytes);
    Ok(())
}

fn next_frame(buffer: &mut Vec<u8>) -> Result<Option<UdpDatagram>, TransportError> {
    loop {
        match header::parse_udp_over_tcp_frame(&buffer[..buffer.len().min(MAX_DECODE_BUFFER)])
            .map_err(|_| TransportError::Header)?
        {
            ParseResult::NeedMore => return Ok(None),
            ParseResult::Complete { value, consumed } => {
                buffer.drain(..consumed);
                if value.is_some() {
                    return Ok(value);
                }
            }
        }
    }
}
