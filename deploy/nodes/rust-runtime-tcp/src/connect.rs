//! Ordered target resolution and one bounded TCP socket attempt at a time.
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use jz_node_config::header::TargetHeader;
use jz_runtime_net::{RuntimeNetError, TcpLookup};
use jz_runtime_transport::{
    ConnectAttemptOutcome, ConnectDiagnostics, ConnectionStage, SessionContext, TcpAddressHistory,
    TransportError, CONNECT_TIMEOUT,
};
use tokio::net::TcpStream;
use tokio::time::Instant;

const FAMILY_BUDGET: Duration = Duration::from_secs(5);
const ROTATE_AFTER: Duration = Duration::from_secs(3);
const MAX_ADDRESSES: usize = 32;

type Dial<'a> = Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + 'a>>;

// Test seams exercise ordering and cancellation without depending on WAN faults.
trait AddressLookup {
    fn has_pending_family(&self) -> bool;
    fn next(
        &mut self,
    ) -> impl Future<Output = Option<Result<Vec<SocketAddr>, RuntimeNetError>>> + Send;
}
impl AddressLookup for TcpLookup {
    fn has_pending_family(&self) -> bool {
        TcpLookup::has_pending_family(self)
    }

    async fn next(&mut self) -> Option<Result<Vec<SocketAddr>, RuntimeNetError>> {
        TcpLookup::next(self).await
    }
}

struct Attempt<'a> {
    started: Instant,
    ipv6: bool,
    diagnostics: Option<&'a ConnectDiagnostics>,
}
impl Attempt<'_> {
    fn finish(&mut self, outcome: ConnectAttemptOutcome) {
        if let Some(diagnostics) = self.diagnostics.take() {
            diagnostics.record(self.ipv6, outcome, self.started.elapsed());
        }
    }
}
impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        // Parent cancellation drops the socket future and permit in place.
        self.finish(ConnectAttemptOutcome::Abandoned);
    }
}

pub(super) async fn target(
    context: &SessionContext,
    header: &TargetHeader,
) -> Result<TcpStream, TransportError> {
    let started = Instant::now();
    context.ensure_active()?;
    let lookup = context
        .services
        .resolver
        .tcp_lookup(&header.address, header.port, &context.view.cancel)
        .map_err(|error| {
            TransportError::from(error).at(ConnectionStage::TargetDns, started.elapsed())
        })?;
    let history = context.tcp_address_history(header)?;
    run(context, lookup, started, history).await
}

#[cfg(test)]
pub(super) async fn resolved(
    context: &SessionContext,
    addresses: Vec<SocketAddr>,
) -> Result<TcpStream, TransportError> {
    run(
        context,
        TcpLookup::from_addresses(addresses),
        Instant::now(),
        None,
    )
    .await
}

async fn run(
    context: &SessionContext,
    lookup: TcpLookup,
    started: Instant,
    history: Option<TcpAddressHistory<'_>>,
) -> Result<TcpStream, TransportError> {
    let mut dial_started = None;
    let result = context
        .guard(schedule(
            context,
            lookup,
            started,
            &mut dial_started,
            history,
            |address| Box::pin(context.account.connect_tcp(address)),
        ))
        .await;
    result.map_err(|error| match dial_started {
        Some(started) => error.at(ConnectionStage::TargetConnect, started.elapsed()),
        None => error.at(ConnectionStage::TargetDns, started.elapsed()),
    })
}

#[cfg(test)]
async fn sequence<'a>(
    context: &'a SessionContext,
    lookup: impl AddressLookup,
    started: Instant,
    dial: impl FnMut(SocketAddr) -> Dial<'a>,
) -> Result<TcpStream, TransportError> {
    context
        .guard(schedule(context, lookup, started, &mut None, None, dial))
        .await
}

async fn schedule<'a>(
    context: &'a SessionContext,
    mut lookup: impl AddressLookup,
    started: Instant,
    dial_started: &mut Option<Instant>,
    history: Option<TcpAddressHistory<'_>>,
    mut dial: impl FnMut(SocketAddr) -> Dial<'a>,
) -> Result<TcpStream, TransportError> {
    // DNS, global admission and every socket share this absolute deadline.
    let deadline = started + CONNECT_TIMEOUT;
    let preferred_deadline = started + FAMILY_BUDGET;
    let mut first_family = true;
    let mut seen = Vec::new();
    let mut attempted = false;
    let mut denied = false;
    let mut last_dns = None;
    let mut last = TransportError::Policy;

    while lookup.has_pending_family() {
        context.ensure_active()?;
        if Instant::now() >= deadline {
            return Err(TransportError::Timeout);
        }
        let query_deadline = if first_family {
            preferred_deadline
        } else {
            deadline
        };
        let batch = tokio::time::timeout_at(query_deadline, lookup.next()).await;
        context.ensure_active()?;
        if Instant::now() >= deadline {
            return Err(TransportError::Timeout);
        }
        let has_fallback = lookup.has_pending_family();
        let family_deadline = if first_family && has_fallback {
            preferred_deadline
        } else {
            deadline
        };
        first_family = false;
        let addresses = match batch {
            Ok(Some(Ok(addresses))) => addresses,
            Ok(Some(Err(RuntimeNetError::Cancelled))) => return Err(TransportError::Cancelled),
            Ok(Some(Err(error))) => {
                last_dns = Some(TransportError::from(error));
                continue;
            }
            Err(_) => {
                last_dns = Some(TransportError::Network(RuntimeNetError::Timeout));
                continue;
            }
            Ok(None) => break,
        };
        let mut queued = VecDeque::new();
        for address in addresses {
            if seen.contains(&address) || seen.len() >= MAX_ADDRESSES {
                continue;
            }
            seen.push(address);
            if context.allow_tcp_target(address)? {
                queued.push_back(address);
            } else {
                if let Some(history) = &history {
                    history.failed(address);
                }
                denied = true;
            }
        }
        // A history hint may reorder this family only. It cannot skip the
        // preferred family, inject an old address, or start the other query.
        if let Some(index) = history
            .as_ref()
            .and_then(TcpAddressHistory::preferred)
            .and_then(|preferred| queued.iter().position(|address| *address == preferred))
        {
            let address = queued.remove(index).ok_or(TransportError::State)?;
            queued.push_front(address);
        }
        while let Some(address) = queued.pop_front() {
            context.ensure_active()?;
            if Instant::now() >= family_deadline {
                last = TransportError::Timeout;
                break;
            }
            if !context.allow_tcp_target(address)? {
                if let Some(history) = &history {
                    history.failed(address);
                }
                denied = true;
                continue;
            }
            let attempt_started = Instant::now();
            dial_started.get_or_insert(attempt_started);
            attempted = true;
            let mut attempt = Attempt {
                started: attempt_started,
                ipv6: address.is_ipv6(),
                diagnostics: Some(&context.services.connect_diagnostics),
            };
            let permit = match tokio::time::timeout_at(
                family_deadline,
                context.services.tcp_dial_slots.acquire(),
            )
            .await
            {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) => {
                    attempt.finish(ConnectAttemptOutcome::Io(io::ErrorKind::Other));
                    return Err(TransportError::Io(io::ErrorKind::Other));
                }
                Err(_) => {
                    // No socket ran: admission pressure is not target failure.
                    attempt.finish(ConnectAttemptOutcome::TimedOut);
                    last = TransportError::Timeout;
                    break;
                }
            };
            context.ensure_active()?;
            if Instant::now() >= family_deadline {
                attempt.finish(ConnectAttemptOutcome::TimedOut);
                last = TransportError::Timeout;
                break;
            }
            if !context.allow_tcp_target(address)? {
                if let Some(history) = &history {
                    history.failed(address);
                }
                denied = true;
                continue;
            }
            let socket_deadline = if !queued.is_empty() || has_fallback {
                family_deadline.min(Instant::now() + ROTATE_AFTER)
            } else {
                family_deadline
            };
            // timeout owns the only socket future. It is fully dropped before
            // the next address can acquire a permit or construct a new future.
            let result = tokio::time::timeout_at(socket_deadline, dial(address)).await;
            drop(permit);
            context.ensure_active()?;
            match result {
                Ok(Ok(stream)) if Instant::now() < family_deadline => {
                    if let Err(error) = stream.set_nodelay(true) {
                        if let Some(history) = &history {
                            history.failed(address);
                        }
                        attempt.finish(ConnectAttemptOutcome::Io(error.kind()));
                        last = error.into();
                        continue;
                    }
                    if let Some(history) = &history {
                        history.succeeded(address)?;
                    }
                    attempt.finish(ConnectAttemptOutcome::Connected);
                    return Ok(stream);
                }
                Ok(Err(error)) => {
                    if let Some(history) = &history {
                        history.failed(address);
                    }
                    attempt.finish(ConnectAttemptOutcome::Io(error.kind()));
                    last = error.into();
                }
                Err(_) | Ok(Ok(_)) => {
                    if let Some(history) = &history {
                        history.failed(address);
                    }
                    attempt.finish(ConnectAttemptOutcome::TimedOut);
                    last = TransportError::Timeout;
                }
            }
        }
    }
    context.ensure_active()?;
    if Instant::now() >= deadline {
        Err(TransportError::Timeout)
    } else if attempted {
        Err(last)
    } else if denied {
        Err(TransportError::Policy)
    } else {
        Err(last_dns
            .unwrap_or(TransportError::Policy)
            .at(ConnectionStage::TargetDns, started.elapsed()))
    }
}

#[cfg(test)]
#[path = "connect_tests.rs"]
mod tests;
