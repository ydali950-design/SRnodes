use std::collections::BTreeMap;
use std::net::IpAddr;

use jz_node_config::header::{TargetAddress, TargetHeader, UdpDatagram, MAX_UDP_FRAME};
use jz_runtime_transport::{
    DatagramChannel, DatagramFactory, DatagramResponse, SessionContext, TransportError,
    DATAGRAM_QUEUE, UDP_IDLE_TIMEOUT,
};
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit};
use tokio::task::JoinSet;
use tokio::time::{timeout_at, Instant};
use tokio_util::sync::CancellationToken;

use crate::guarded;

#[path = "factory_select.rs"]
mod select;

/// Every open creates an independent session. The limits live in Services so
/// additional factories cannot multiply the global socket or session budgets.
#[derive(Default)]
pub struct UdpFactory;

impl UdpFactory {
    pub fn new() -> Self {
        Self
    }
}

impl DatagramFactory for UdpFactory {
    fn open(&self, session: SessionContext) -> Result<DatagramChannel, TransportError> {
        session.ensure_active()?;
        let permit = session
            .services
            .udp_session_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| TransportError::Limit)?;
        let (requests, receiver) = mpsc::channel(DATAGRAM_QUEUE);
        let (sender, responses) = mpsc::channel(DATAGRAM_QUEUE);
        let cancel = CancellationToken::new();
        let task = session.view.tasks.track_future(session_worker(
            session.clone(),
            receiver,
            sender,
            cancel.clone(),
            permit,
        ));
        // Register before the final lifecycle check. A daemon that cancels and
        // waits this tracker cannot miss a task started from a stale view.
        session.ensure_active()?;
        session.services.tasks.spawn(task);
        Ok(DatagramChannel {
            requests,
            responses,
            cancel,
        })
    }
}

struct Association {
    requests: mpsc::Sender<Vec<u8>>,
}

// Preserve the caller's original spelling and address kind. Re-resolving a
// domain must not silently move a live UDP exchange to another socket/target.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum AssociationAddress {
    Ip(IpAddr),
    Domain(String),
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct AssociationKey {
    address: AssociationAddress,
    port: u16,
}

impl From<&TargetHeader> for AssociationKey {
    fn from(header: &TargetHeader) -> Self {
        Self {
            address: match &header.address {
                TargetAddress::Ip(ip) => AssociationAddress::Ip(*ip),
                TargetAddress::Domain(name) => AssociationAddress::Domain(name.clone()),
            },
            port: header.port,
        }
    }
}

struct FinishedAssociation {
    target: AssociationKey,
    requests: mpsc::WeakSender<Vec<u8>>,
}

fn remove_finished(
    associations: &mut BTreeMap<AssociationKey, Association>,
    finished: FinishedAssociation,
) {
    let Some(requests) = finished.requests.upgrade() else {
        return;
    };
    if associations
        .get(&finished.target)
        .is_some_and(|entry| entry.requests.is_closed() && entry.requests.same_channel(&requests))
    {
        associations.remove(&finished.target);
    }
}

fn drain_finished(
    associations: &mut BTreeMap<AssociationKey, Association>,
    tasks: &mut JoinSet<FinishedAssociation>,
) -> Result<(), TransportError> {
    while let Some(result) = tasks.try_join_next() {
        remove_finished(associations, result.map_err(|_| TransportError::State)?);
    }
    Ok(())
}

async fn session_worker(
    session: SessionContext,
    mut requests: mpsc::Receiver<UdpDatagram>,
    responses: mpsc::Sender<Result<DatagramResponse, TransportError>>,
    cancel: CancellationToken,
    _permit: OwnedSemaphorePermit,
) {
    let children = cancel.child_token();
    let mut tasks = JoinSet::new();
    let mut associations: BTreeMap<AssociationKey, Association> = BTreeMap::new();
    let (activity, mut activity_rx) = watch::channel(Instant::now());
    let mut deadline = Instant::now() + UDP_IDLE_TIMEOUT;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = session.view.cancel.cancelled() => break,
            _ = session.account.revoked() => break,
            _ = responses.closed() => break,
            _ = tokio::time::sleep_until(deadline) => break,
            Ok(()) = activity_rx.changed() => {
                deadline = deadline.max(*activity_rx.borrow_and_update() + UDP_IDLE_TIMEOUT);
            },
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                match result {
                    Ok(finished) => remove_finished(&mut associations, finished),
                    Err(_) => {
                        let _ = responses.try_send(Err(TransportError::State));
                        break;
                    }
                }
            },
            request = requests.recv() => {
                let Some(request) = request else { break };
                deadline = Instant::now() + UDP_IDLE_TIMEOUT;
                let result = route_request(
                    &session, &cancel, &children, request, &responses,
                    &activity, &mut associations, &mut tasks,
                );
                if let Err(error) = result {
                    if matches!(error, TransportError::Cancelled) {
                        break;
                    }
                    if matches!(error, TransportError::State) {
                        let _ = responses.try_send(Err(error));
                        break;
                    }
                    // DNS, policy, capacity and target I/O failures drop this
                    // datagram. An Err response is fatal to the TCP carrier, so
                    // it is reserved for a damaged session, not a target failure.
                }
            },
        }
    }

    children.cancel();
    requests.close();
    associations.clear();
    while tasks.join_next().await.is_some() {}
    // The session permit and final response sender are released only after
    // every target worker has stopped and released its socket permit.
    drop(_permit);
    drop(responses);
}

#[allow(clippy::too_many_arguments)]
fn route_request(
    session: &SessionContext,
    cancel: &CancellationToken,
    children: &CancellationToken,
    request: UdpDatagram,
    responses: &mpsc::Sender<Result<DatagramResponse, TransportError>>,
    activity: &watch::Sender<Instant>,
    associations: &mut BTreeMap<AssociationKey, Association>,
    tasks: &mut JoinSet<FinishedAssociation>,
) -> Result<(), TransportError> {
    session.ensure_active()?;
    if cancel.is_cancelled() {
        return Err(TransportError::Cancelled);
    }
    if request.header.port == 0 || request.payload.len() > MAX_UDP_FRAME {
        return Err(TransportError::Header);
    }
    let target = AssociationKey::from(&request.header);
    // Consume finished work before admitting another socket. This is bounded
    // by actual completions, not by the number of still-live associations.
    drain_finished(associations, tasks)?;
    let payload = if let Some(association) = associations.get(&target) {
        if association.requests.is_closed() {
            request.payload
        } else {
            match association.requests.try_send(request.payload) {
                Ok(()) => return Ok(()),
                Err(mpsc::error::TrySendError::Full(_)) => return Err(TransportError::Limit),
                // The receiver ended between lookup and enqueue. This packet
                // was never accepted, so open one replacement without replay.
                Err(mpsc::error::TrySendError::Closed(payload)) => payload,
            }
        }
    } else {
        request.payload
    };
    associations.remove(&target);

    let permit = session
        .services
        .udp_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| TransportError::Limit)?;
    let (sender, receiver) = mpsc::channel(DATAGRAM_QUEUE);
    sender
        .try_send(payload)
        .map_err(|_| TransportError::State)?;
    let worker = association_worker(
        session.clone(),
        request.header,
        Instant::now(),
        receiver,
        responses.clone(),
        activity.clone(),
        children.child_token(),
        permit,
    );
    let finished = FinishedAssociation {
        target: target.clone(),
        requests: sender.downgrade(),
    };
    let task = async move {
        worker.await;
        finished
    };
    let task = session
        .services
        .tasks
        .track_future(session.view.tasks.track_future(task));
    // Register first, then recheck retirement/cancellation before spawning.
    // Dropping a rejected tracked future also releases its reserved slot.
    session.ensure_active()?;
    if cancel.is_cancelled() || children.is_cancelled() {
        return Err(TransportError::Cancelled);
    }
    tasks.spawn(task);
    associations.insert(target, Association { requests: sender });
    Ok(())
}

#[cfg(test)]
#[path = "factory_cleanup_tests.rs"]
mod cleanup_tests;

#[allow(clippy::too_many_arguments)]
async fn association_worker(
    session: SessionContext,
    header: TargetHeader,
    started: Instant,
    mut requests: mpsc::Receiver<Vec<u8>>,
    responses: mpsc::Sender<Result<DatagramResponse, TransportError>>,
    activity: watch::Sender<Instant>,
    cancel: CancellationToken,
    _permit: OwnedSemaphorePermit,
) {
    // The slot and bounded queue already exist, so slow DNS cannot block the
    // session dispatcher or create an unbounded population of pending lookups.
    let Ok(first_payload) = requests.try_recv() else {
        return;
    };
    let selected = guarded(&session, &cancel, async {
        select::first(&session, &header, &first_payload, &cancel, started).await
    });
    let (upload, target) = tokio::select! {
        biased;
        _ = responses.closed() => return,
        selected = selected => match selected {
            Ok(selected) => selected,
            Err(_) => return,
        },
    };
    drop(first_payload);
    drop(header);
    // A successful empty datagram is also a completed first send. Never keep
    // lookup state here: every subsequent packet uses this same target/socket.
    if cancel.is_cancelled() || session.record_alive().is_err() {
        return;
    }
    activity.send_replace(Instant::now());
    let mut buffer = vec![0; MAX_UDP_FRAME + 1];
    let mut deadline = Instant::now() + UDP_IDLE_TIMEOUT;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = session.view.cancel.cancelled() => break,
            _ = session.account.revoked() => break,
            _ = responses.closed() => break,
            _ = tokio::time::sleep_until(deadline) => break,
            received = upload.recv_from(&mut buffer) => {
                let (length, source) = match received {
                    Ok(result) => result,
                    Err(_) => break,
                };
                if source != target {
                    // Unsolicited sources do not refresh idle time or bill.
                    continue;
                }
                if session.ensure_active().is_err() || cancel.is_cancelled() {
                    break;
                }
                deadline = Instant::now() + UDP_IDLE_TIMEOUT;
                activity.send_replace(Instant::now());
                let response = DatagramResponse {
                    source,
                    payload: buffer[..length].to_vec(),
                };
                // Backpressure drops one response; it does not block another
                // target or invoke a downstream accounting operation here.
                if let Err(mpsc::error::TrySendError::Closed(_)) =
                    responses.try_send(Ok(response))
                {
                    break;
                }
            },
            payload = requests.recv() => {
                let Some(payload) = payload else { break };
                let sent = guarded(&session, &cancel, async {
                    if !session.allow_udp_target(target)? {
                        return Err(TransportError::Policy);
                    }
                    timeout_at(deadline, upload.send_to(&payload, target))
                        .await
                        .map_err(|_| TransportError::Timeout)?
                        .map_err(TransportError::from)
                }).await;
                if sent.is_err() {
                    break;
                }
                if session.record_alive().is_err() {
                    break;
                }
                deadline = Instant::now() + UDP_IDLE_TIMEOUT;
                activity.send_replace(Instant::now());
            },
        }
    }
}
