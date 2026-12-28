use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use jz_node_config::header::{
    encode_udp_response, parse_target_header, ConnectType, ParseResult, TargetHeader, UdpDatagram,
    MAX_UDP_FRAME,
};
use jz_runtime_transport::{
    DatagramChannel, DatagramFactory, ListenerView, Services, SessionContext, TransportError,
    UdpOutcome, UdpReason, UdpStage, DATAGRAM_QUEUE, UDP_IDLE_TIMEOUT,
};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::{discard_queue, guarded, record, UdpFactory};

struct Packet {
    session: SessionContext,
    plaintext: Vec<u8>,
    header: TargetHeader,
    header_size: usize,
}

impl Packet {
    fn payload_len(&self) -> usize {
        self.plaintext.len() - self.header_size
    }
}

struct Peer {
    generation: u64,
    requests: mpsc::Sender<Packet>,
    cancel: CancellationToken,
}

// A proxy may multiplex several declared clients on one UDP socket. Keep the
// transport return path separate and never merge equal claims from two proxies.
type PeerKey = (SocketAddr, SocketAddr);

struct ReturnPath {
    socket: Arc<UdpSocket>,
    transport_peer: SocketAddr,
}

struct FinishedPeer {
    peer: PeerKey,
    generation: u64,
    requests: mpsc::WeakSender<Packet>,
}

fn remove_finished(peers: &mut BTreeMap<PeerKey, Peer>, finished: FinishedPeer) {
    let Some(requests) = finished.requests.upgrade() else {
        return;
    };
    if peers.get(&finished.peer).is_some_and(|entry| {
        entry.generation == finished.generation
            && entry.requests.is_closed()
            && entry.requests.same_channel(&requests)
    }) {
        peers.remove(&finished.peer);
    }
}

/// The physical socket survives a view replacement. Only explicit cancellation
/// or watch closure stops this loop; cancelled old views simply reject packets.
/// The daemon owns and awaits this long-lived task, not a listener-view tracker.
pub async fn run_listener(
    socket: Arc<UdpSocket>,
    mut views: watch::Receiver<Arc<ListenerView>>,
    services: Arc<Services>,
    factory: Arc<UdpFactory>,
    cancel: CancellationToken,
) -> Result<(), TransportError> {
    let children = cancel.child_token();
    let mut tasks = JoinSet::new();
    let mut peers: BTreeMap<PeerKey, Peer> = BTreeMap::new();
    let mut buffer =
        vec![0; MAX_UDP_FRAME + jz_runtime_net::proxy_protocol::MAX_PROXY_HEADER_BYTES + 1];
    let result = loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break Ok(()),
            changed = views.changed() => {
                if changed.is_err() { break Ok(()) }
                let generation = views.borrow_and_update().security.generation();
                peers.retain(|_, entry| {
                    if entry.generation != generation || entry.requests.is_closed() {
                        entry.cancel.cancel();
                        false
                    } else {
                        true
                    }
                });
            },
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                match result {
                    Ok(finished) => remove_finished(&mut peers, finished),
                    Err(_) => break Err(TransportError::State),
                }
            },
            received = socket.recv_from(&mut buffer) => {
                let (length, transport_peer) = match received {
                    Ok(result) => result,
                    Err(error) => {
                        services.udp_diagnostics.record(UdpStage::NativeReceive, UdpOutcome::Error, UdpReason::Io(error.kind()), 0, 0);
                        break Err(error.into());
                    },
                };
                services.udp_diagnostics.record(UdpStage::NativeReceive, UdpOutcome::Observed, UdpReason::None, 1, length as u64);
                let view = views.borrow().clone();
                if view.cancel.is_cancelled() {
                    services.udp_diagnostics.record(UdpStage::NativeReceive, UdpOutcome::Cancelled, UdpReason::Cancelled, 1, length as u64);
                    continue;
                }
                let parsed = match services.proxy_protocol {
                    jz_runtime_transport::ProxyProtocolMode::Off => Ok((transport_peer, &buffer[..length])),
                    jz_runtime_transport::ProxyProtocolMode::Auto =>
                        jz_runtime_net::proxy_protocol::parse_udp_optional(&buffer[..length], transport_peer),
                    jz_runtime_transport::ProxyProtocolMode::Required =>
                        jz_runtime_net::proxy_protocol::parse_udp(&buffer[..length], transport_peer),
                };
                let (source_peer, wire) = match parsed {
                    Ok(value) => value,
                    Err(_) => {
                        services.udp_diagnostics.record(UdpStage::NativeProxy, UdpOutcome::Dropped, UdpReason::ProxyInvalid, 1, length as u64);
                        continue;
                    },
                };
                let peer = (transport_peer, source_peer);
                let mut packet = match decode(view.clone(), services.clone(), source_peer, wire) {
                    Ok(packet) => packet,
                    Err(error) => {
                        let reason = UdpReason::from_error(&error);
                        services.udp_diagnostics.record(UdpStage::NativeDecode, reason.discarded(), reason, 1, wire.len() as u64);
                        continue;
                    },
                };
                record(&packet.session, UdpStage::Authenticated, UdpOutcome::Accepted, UdpReason::None, 1, packet.payload_len());
                if let Some(entry) = peers.get(&peer) {
                    if entry.generation == view.security.generation() && !entry.requests.is_closed() {
                        // Full ingress queues drop this datagram without
                        // delaying reads for another peer or account.
                        match entry.requests.try_send(packet) {
                            Ok(()) => continue,
                            Err(mpsc::error::TrySendError::Full(packet)) => {
                                record(&packet.session, UdpStage::NativeIngress, UdpOutcome::Dropped, UdpReason::QueueFull, 1, packet.payload_len());
                                continue;
                            },
                            Err(mpsc::error::TrySendError::Closed(unqueued)) => packet = unqueued,
                        }
                    }
                    entry.cancel.cancel();
                }
                peers.remove(&peer);
                let channel = match factory.open(packet.session.clone()) {
                    Ok(channel) => channel,
                    Err(error) => {
                        let reason = UdpReason::from_error(&error);
                        record(&packet.session, UdpStage::SessionQueue, reason.discarded(), reason, 1, packet.payload_len());
                        continue;
                    },
                };
                let (sender, receiver) = mpsc::channel(DATAGRAM_QUEUE);
                let task_cancel = children.child_token();
                let worker = peer_worker(
                    ReturnPath { socket: socket.clone(), transport_peer },
                    factory.clone(), packet.session.clone(), channel,
                    receiver, task_cancel.clone(),
                );
                let finished = FinishedPeer {
                    peer,
                    generation: view.security.generation(),
                    requests: sender.downgrade(),
                };
                let task = async move {
                    worker.await;
                    finished
                };
                let task = services.tasks.track_future(view.tasks.track_future(task));
                if view.cancel.is_cancelled() {
                    record(&packet.session, UdpStage::NativeIngress, UdpOutcome::Cancelled, UdpReason::Cancelled, 1, packet.payload_len());
                    drop(task);
                    continue;
                }
                tasks.spawn(task);
                if let Err(error) = sender.try_send(packet) {
                    let (packet, reason) = match error {
                        mpsc::error::TrySendError::Full(packet) => (packet, UdpReason::QueueFull),
                        mpsc::error::TrySendError::Closed(packet) => (packet, UdpReason::QueueClosed),
                    };
                    record(&packet.session, UdpStage::NativeIngress, reason.discarded(), reason, 1, packet.payload_len());
                }
                peers.insert(peer, Peer {
                    generation: view.security.generation(),
                    requests: sender,
                    cancel: task_cancel,
                });
            },
        }
    };
    children.cancel();
    peers.clear();
    while tasks.join_next().await.is_some() {}
    result
}

#[cfg(test)]
#[path = "native_cleanup_tests.rs"]
mod cleanup_tests;

fn decode(
    view: Arc<ListenerView>,
    services: Arc<Services>,
    peer: SocketAddr,
    wire: &[u8],
) -> Result<Packet, TransportError> {
    let decoded = view.security.decode_udp(wire)?;
    let session = SessionContext::authenticated(view, services, decoded.user_id, peer)?;
    let (header, consumed) =
        match parse_target_header(&decoded.plaintext).map_err(|_| TransportError::Header)? {
            ParseResult::Complete { value, consumed }
                if value.connect_type == ConnectType::Tcp && value.port != 0 =>
            {
                (value, consumed)
            }
            _ => return Err(TransportError::Header),
        };
    Ok(Packet {
        session,
        plaintext: decoded.plaintext,
        header,
        header_size: consumed,
    })
}

fn same_account(left: &SessionContext, right: &SessionContext) -> bool {
    left.user.config.id == right.user.config.id
        && left.user.meter.generation() == right.user.meter.generation()
        && left.view.security.generation() == right.view.security.generation()
        && left.peer == right.peer
}

async fn peer_worker(
    return_path: ReturnPath,
    factory: Arc<UdpFactory>,
    mut session: SessionContext,
    mut channel: DatagramChannel,
    mut packets: mpsc::Receiver<Packet>,
    cancel: CancellationToken,
) {
    let ended = loop {
        tokio::select! {
            _ = cancel.cancelled() => break UdpReason::Cancelled,
            _ = session.view.cancel.cancelled() => break UdpReason::Cancelled,
            packet = packets.recv() => {
                let Some(mut packet) = packet else { break UdpReason::QueueClosed };
                // Every received packet carries the exact published immutable
                // view used to authenticate it. Refresh never resets replay state.
                if let Err(error) = guarded(&packet.session, &cancel,
                    packet.session.audit(&packet.plaintext)).await {
                    let reason = UdpReason::from_error(&error);
                    record(&packet.session, UdpStage::NativeAudit, reason.discarded(), reason, 1, packet.payload_len());
                    continue;
                }
                if !same_account(&session, &packet.session) {
                    // Linearize a peer's ownership change in this worker. Stop
                    // and drain the old session before accepting another UID;
                    // its responses cannot be sent through the new account.
                    channel.cancel.cancel();
                    let drained = guarded(&packet.session, &cancel, async {
                        while let Some(response) = channel.responses.recv().await {
                            if let Ok(response) = response {
                                record(&session, UdpStage::ResponseQueue, UdpOutcome::Cancelled, UdpReason::Cancelled, 1, response.payload.len());
                            }
                        }
                        Ok(())
                    }).await;
                    if let Err(error) = drained {
                        let reason = UdpReason::from_error(&error);
                        record(&packet.session, UdpStage::SessionQueue, reason.discarded(), reason, 1, packet.payload_len());
                        break reason;
                    }
                    channel = match factory.open(packet.session.clone()) {
                        Ok(channel) => channel,
                        Err(error) => {
                            let reason = UdpReason::from_error(&error);
                            record(&packet.session, UdpStage::SessionQueue, reason.discarded(), reason, 1, packet.payload_len());
                            break reason;
                        },
                    };
                }
                session = packet.session;
                packet.plaintext.drain(..packet.header_size);
                let datagram = UdpDatagram {
                    header: packet.header,
                    payload: packet.plaintext,
                };
                match channel.requests.try_send(datagram) {
                    Ok(()) => {},
                    Err(mpsc::error::TrySendError::Full(datagram)) => {
                        record(&session, UdpStage::SessionQueue, UdpOutcome::Dropped, UdpReason::QueueFull, 1, datagram.payload.len());
                    },
                    Err(mpsc::error::TrySendError::Closed(datagram)) => {
                        record(&session, UdpStage::SessionQueue, UdpOutcome::Dropped, UdpReason::QueueClosed, 1, datagram.payload.len());
                        break UdpReason::QueueClosed;
                    },
                }
            },
            response = channel.responses.recv() => {
                let Some(response) = response else { break UdpReason::QueueClosed };
                let response = match response {
                    Ok(response) => response,
                    Err(error) => {
                        record(&session, UdpStage::ResponseQueue, UdpOutcome::Error, UdpReason::from_error(&error), 0, 0);
                        continue;
                    },
                };
                if let Err(error) = session.ensure_active() {
                    let reason = UdpReason::from_error(&error);
                    record(&session, UdpStage::ResponseQueue, reason.discarded(), reason, 1, response.payload.len());
                    break reason;
                }
                let plain = match encode_udp_response(response.source, &response.payload) {
                    Ok(plain) => plain,
                    Err(_) => {
                        record(&session, UdpStage::NativeEncode, UdpOutcome::Dropped, UdpReason::Encode, 1, response.payload.len());
                        continue;
                    },
                };
                let wire = match session.view.security.encode_udp(&plain) {
                    Ok(wire) => wire,
                    Err(_) => {
                        record(&session, UdpStage::NativeEncode, UdpOutcome::Dropped, UdpReason::Encode, 1, response.payload.len());
                        continue;
                    },
                };
                // This is the only downstream accounting boundary for native
                // UDP: exactly one full encoded response, even if send fails.
                let mut wrote = false;
                let sent = guarded(&session, &cancel, async {
                    let sent = tokio::time::timeout(UDP_IDLE_TIMEOUT,
                        session.account.send_encoded_datagram(&return_path.socket, &wire, return_path.transport_peer))
                        .await.map_err(|_| TransportError::Timeout)?
                        .map_err(TransportError::from)?;
                    wrote = true;
                    record(&session, UdpStage::NativeSend, UdpOutcome::Accepted, UdpReason::None, 1, sent);
                    Ok(sent)
                }).await;
                if let Err(error) = &sent {
                    let reason = UdpReason::from_error(error);
                    record(&session, UdpStage::NativeSend, if wrote { reason.failed() } else { reason.discarded() }, reason, u64::from(!wrote), if wrote { 0 } else { wire.len() });
                }
                if matches!(sent, Err(TransportError::Cancelled)) { break UdpReason::Cancelled }
            },
        }
    };
    record(
        &session,
        UdpStage::NativePeerEnd,
        ended.ended(),
        ended,
        0,
        0,
    );
    discard_queue(
        &session,
        &mut packets,
        UdpStage::NativeIngress,
        ended,
        Packet::payload_len,
    );
    channel.cancel.cancel();
    channel.responses.close();
    while let Ok(response) = channel.responses.try_recv() {
        if let Ok(response) = response {
            record(
                &session,
                UdpStage::ResponseQueue,
                ended.discarded(),
                ended,
                1,
                response.payload.len(),
            );
        }
    }
    // Closing the channel cancels the doubly tracked session and all targets.
}
