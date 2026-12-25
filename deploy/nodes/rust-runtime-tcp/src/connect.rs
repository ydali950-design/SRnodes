//! TCP-only streaming resolution and bounded staggered connection attempts.
use std::collections::VecDeque;
use std::future::{pending, poll_fn, Future};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use jz_node_config::header::TargetHeader;
use jz_runtime_net::{RuntimeNetError, TcpLookup};
use jz_runtime_transport::{
    ConnectAttemptOutcome, ConnectDiagnostics, ConnectionStage, SessionContext, TcpAddressHistory,
    TransportError, CONNECT_TIMEOUT,
};
use tokio::net::TcpStream;
use tokio::sync::SemaphorePermit;
use tokio::time::Instant;

const STAGGER: Duration = Duration::from_millis(250);
const ROTATE_AFTER: Duration = Duration::from_secs(3);
const MAX_IN_FLIGHT: usize = 4;
const MAX_ADDRESSES: usize = 32;

type Dial<'a> = Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + 'a>>;
type Admission<'a> = Pin<Box<dyn Future<Output = io::Result<SemaphorePermit<'a>>> + Send + 'a>>;

// Test seams exercise scheduling/cancellation without relying on WAN failures.
trait AddressLookup {
    fn next(
        &mut self,
    ) -> impl Future<Output = Option<Result<Vec<SocketAddr>, RuntimeNetError>>> + Send;
}
impl AddressLookup for TcpLookup {
    async fn next(&mut self) -> Option<Result<Vec<SocketAddr>, RuntimeNetError>> {
        TcpLookup::next(self).await
    }
}

struct Attempt<'a> {
    future: Dial<'a>,
    admission: Admission<'a>,
    permit: Option<SemaphorePermit<'a>>,
    started: Instant,
    dial_started: Option<Instant>,
    ipv6: bool,
    address: SocketAddr,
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
        // Includes losing races and parent cancellation. No task/socket is detached.
        self.finish(ConnectAttemptOutcome::Abandoned);
    }
}

enum AttemptEvent {
    Admitted,
    Completed(usize, io::Result<TcpStream>),
}

fn poll_attempts(attempts: &mut [Attempt<'_>], cx: &mut Context<'_>) -> Poll<AttemptEvent> {
    let mut admitted = false;
    for (index, attempt) in attempts.iter_mut().enumerate() {
        if attempt.dial_started.is_none() {
            match attempt.admission.as_mut().poll(cx) {
                Poll::Ready(Ok(permit)) => {
                    attempt.permit = Some(permit);
                    attempt.dial_started = Some(Instant::now());
                    admitted = true;
                }
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(AttemptEvent::Completed(index, Err(error)));
                }
                Poll::Pending => continue,
            }
        }
        if let Poll::Ready(result) = attempt.future.as_mut().poll(cx) {
            return Poll::Ready(AttemptEvent::Completed(index, result));
        }
    }
    if admitted {
        // Recompute rotation timers after admission, even when every socket is
        // still pending and no DNS result or stagger timer will wake the loop.
        Poll::Ready(AttemptEvent::Admitted)
    } else {
        Poll::Pending
    }
}

pub(super) async fn target(
    context: &SessionContext,
    header: &TargetHeader,
) -> Result<TcpStream, TransportError> {
    let dns_started = Instant::now();
    context.ensure_active()?;
    let lookup = context
        .services
        .resolver
        .tcp_lookup(&header.address, header.port, &context.view.cancel)
        .map_err(|error| {
            TransportError::from(error).at(ConnectionStage::TargetDns, dns_started.elapsed())
        })?;
    let history = context.tcp_address_history(header)?;
    run(context, lookup, dns_started, history).await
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
async fn race<'a>(
    context: &'a SessionContext,
    lookup: impl AddressLookup,
    started: Instant,
    dial: impl FnMut(SocketAddr) -> Dial<'a>,
) -> Result<TcpStream, TransportError> {
    schedule(context, lookup, started, &mut None, None, dial).await
}

async fn schedule<'a>(
    context: &'a SessionContext,
    mut lookup: impl AddressLookup,
    started: Instant,
    dial_started: &mut Option<Instant>,
    history: Option<TcpAddressHistory<'_>>,
    mut dial: impl FnMut(SocketAddr) -> Dial<'a>,
) -> Result<TcpStream, TransportError> {
    let mut deadline = None;
    let mut next_start = started;
    let mut queued = VecDeque::new();
    let mut seen = Vec::new();
    let mut attempts: Vec<Attempt<'a>> = Vec::new();
    let mut dns_done = false;
    let mut last_dns = None;
    let mut attempted = false;
    let mut first_selection = true;
    let mut last_family = None;
    let mut denied = false;
    let mut last = TransportError::Policy;
    let mut event = None;
    loop {
        context.ensure_active()?;
        let now = Instant::now();
        if deadline.is_some_and(|deadline| now >= deadline) {
            for attempt in &mut attempts {
                if attempt.dial_started.is_some() {
                    if let Some(history) = &history {
                        history.failed(attempt.address);
                    }
                }
                attempt.finish(ConnectAttemptOutcome::TimedOut);
            }
            return Err(TransportError::Timeout);
        }
        if let Some(AttemptEvent::Completed(index, result)) = event.take() {
            let mut attempt: Attempt<'a> = attempts.remove(index);
            match result {
                Ok(stream) => {
                    context.ensure_active()?;
                    stream.set_nodelay(true)?;
                    if let Some(history) = &history {
                        history.succeeded(attempt.address)?;
                    }
                    attempt.finish(ConnectAttemptOutcome::Connected);
                    return Ok(stream);
                }
                Err(error) => {
                    if attempt.dial_started.is_some() {
                        if let Some(history) = &history {
                            history.failed(attempt.address);
                        }
                    }
                    attempt.finish(ConnectAttemptOutcome::Io(error.kind()));
                    last = error.into();
                    next_start = now;
                }
            }
        }
        // Approved addresses waiting for global admission are alternatives too.
        // They must be able to displace a slow permit holder when the address
        // queue is empty. Admission wait itself never consumes a socket's slice.
        // A single address, or the final live group, keeps the full ten-second budget.
        if !queued.is_empty()
            || attempts
                .iter()
                .any(|attempt| attempt.dial_started.is_none())
        {
            // A wakeup at the rotation boundary may also have made a socket
            // successful. Poll it before discarding any slow attempt.
            event = poll_fn(|cx| {
                Poll::Ready(match poll_attempts(&mut attempts, cx) {
                    Poll::Ready(result) => Some(result),
                    Poll::Pending => None,
                })
            })
            .await;
            if event.is_some() {
                continue;
            }
            // Fill one released slot before considering another rotation. Several
            // admissions can complete together; one remaining address must not
            // displace every socket that reaches its slice at the same instant.
            if let Some((index, _)) = attempts
                .iter()
                .enumerate()
                .filter_map(|(index, attempt)| attempt.dial_started.map(|started| (index, started)))
                .filter(|(_, started)| now >= *started + ROTATE_AFTER)
                .min_by_key(|(_, started)| *started)
            {
                let mut attempt = attempts.remove(index);
                if let Some(history) = &history {
                    history.failed(attempt.address);
                }
                attempt.finish(ConnectAttemptOutcome::TimedOut);
                last = TransportError::Timeout;
            }
        }
        if !queued.is_empty()
            && attempts.len() < MAX_IN_FLIGHT
            && (attempts.is_empty() || now >= next_start)
        {
            let preferred = if first_selection {
                first_selection = false;
                history.as_ref().and_then(TcpAddressHistory::preferred)
            } else {
                None
            };
            let index = preferred
                .and_then(|preferred| queued.iter().position(|address| *address == preferred))
                .or_else(|| {
                    queued
                        .iter()
                        .position(|address: &SocketAddr| Some(address.is_ipv6()) != last_family)
                })
                .unwrap_or(0);
            let address = queued.remove(index).ok_or(TransportError::State)?;
            // Recheck both ACL and account immediately before each socket operation.
            if !context.allow_tcp_target(address)? {
                if let Some(history) = &history {
                    history.failed(address);
                }
                denied = true;
                continue;
            }
            let admission = Box::pin(async move {
                let permit = context
                    .services
                    .tcp_dial_slots
                    .acquire()
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::Other))?;
                context.account.ensure_active()?;
                Ok(permit)
            });
            attempts.push(Attempt {
                future: dial(address),
                admission,
                permit: None,
                started: now,
                dial_started: None,
                ipv6: address.is_ipv6(),
                address,
                diagnostics: Some(&context.services.connect_diagnostics),
            });
            // DNS owns its separate five-second bound. A late first DNS answer
            // never consumes the single-address ten-second connection budget.
            deadline.get_or_insert(now + CONNECT_TIMEOUT);
            dial_started.get_or_insert(now);
            attempted = true;
            last_family = Some(address.is_ipv6());
            next_start = now + STAGGER;
        }
        if dns_done && queued.is_empty() && attempts.is_empty() {
            return Err(if attempted {
                last
            } else if denied {
                TransportError::Policy
            } else {
                last_dns
                    .unwrap_or(TransportError::Policy)
                    .at(ConnectionStage::TargetDns, started.elapsed())
            });
        }
        let mut wake = deadline;
        if !queued.is_empty() && attempts.len() < MAX_IN_FLIGHT {
            wake = Some(wake.map_or(next_start, |wake| wake.min(next_start)));
        }
        if !queued.is_empty()
            || attempts
                .iter()
                .any(|attempt| attempt.dial_started.is_none())
        {
            for attempt in &attempts {
                if let Some(started) = attempt.dial_started {
                    let rotate = started + ROTATE_AFTER;
                    wake = Some(wake.map_or(rotate, |wake| wake.min(rotate)));
                }
            }
        }
        tokio::select! {
            biased;
            result = poll_fn(|cx| poll_attempts(&mut attempts, cx)), if !attempts.is_empty() => {
                event = Some(result);
            }
            batch = lookup.next(), if !dns_done => {
                match batch {
                    None => dns_done = true,
                    Some(Err(error)) => last_dns = Some(error.into()),
                    Some(Ok(addresses)) => {
                        for address in addresses {
                            if seen.contains(&address) || seen.len() >= MAX_ADDRESSES { continue; }
                            seen.push(address);
                            if context.allow_tcp_target(address)? { queued.push_back(address); }
                            else {
                                if let Some(history) = &history { history.failed(address); }
                                denied = true;
                            }
                        }
                    }
                }
            }
            _ = async { if let Some(wake) = wake { tokio::time::sleep_until(wake).await } else { pending::<()>().await } } => {}
        }
    }
}

#[cfg(test)]
#[path = "connect_tests.rs"]
mod tests;
