//! One first packet, one socket at a time, and one absolute target deadline.
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use crate::record;
use jz_node_config::header::TargetHeader;
use jz_node_relay::{UdpSendErrorOrigin, UdpUpload};
use jz_runtime_net::{RuntimeNetError, TcpLookup};
use jz_runtime_transport::{
    SessionContext, TransportError, UdpOutcome, UdpReason, UdpStage, CONNECT_TIMEOUT,
};
use tokio::net::UdpSocket;
use tokio::time::{timeout_at, Instant};
use tokio_util::sync::CancellationToken;

const FAMILY_BUDGET: Duration = Duration::from_secs(5);

type Bind<'a> = Pin<Box<dyn Future<Output = io::Result<UdpSocket>> + Send + 'a>>;

// The private seams preserve the real send/accounting path in ordering and
// deadline tests. They do not add a runtime configuration or another resolver.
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

pub(super) async fn first(
    session: &SessionContext,
    header: &TargetHeader,
    payload: &[u8],
    cancel: &CancellationToken,
    started: Instant,
    sent: &mut bool,
) -> Result<(UdpUpload, SocketAddr), TransportError> {
    ensure_active(session, cancel)?;
    let lookup = session
        .services
        .resolver
        .ordered_lookup(&header.address, header.port, &session.view.cancel)
        .map_err(|error| {
            let error = TransportError::from(error);
            record(
                session,
                UdpStage::TargetLookup,
                UdpOutcome::Error,
                UdpReason::from_error(&error),
                0,
                0,
            );
            error
        })?;
    schedule_observed(
        session,
        lookup,
        payload,
        cancel,
        started,
        |address| Box::pin(UdpSocket::bind(address)),
        sent,
    )
    .await
}

fn ensure_active(
    session: &SessionContext,
    cancel: &CancellationToken,
) -> Result<(), TransportError> {
    if cancel.is_cancelled() {
        return Err(TransportError::Cancelled);
    }
    session.ensure_active()
}

// Bind errors have their own origin. Never classify a send/readiness/account
// error here, and never interpret ErrorKind as proof that nothing was written.
struct BindFailure {
    error: io::Error,
    can_retry_target: bool,
}

impl BindFailure {
    fn from_bind(error: io::Error) -> Self {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let can_retry_target = {
            // Same verified Linux x86_64/aarch64 UAPI values as the relay's
            // send classification; other architectures/platforms fail closed.
            const EAFNOSUPPORT: i32 = 97;
            const EADDRNOTAVAIL: i32 = 99;
            const ENETUNREACH: i32 = 101;
            matches!(
                error.raw_os_error(),
                Some(EAFNOSUPPORT | EADDRNOTAVAIL | ENETUNREACH)
            )
        };
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        let can_retry_target = false;
        Self {
            error,
            can_retry_target,
        }
    }
}

#[cfg(test)]
async fn schedule<'a>(
    session: &SessionContext,
    lookup: impl AddressLookup,
    payload: &[u8],
    cancel: &CancellationToken,
    started: Instant,
    bind: impl FnMut(SocketAddr) -> Bind<'a>,
) -> Result<(UdpUpload, SocketAddr), TransportError> {
    schedule_observed(session, lookup, payload, cancel, started, bind, &mut false).await
}

#[allow(clippy::too_many_arguments)]
async fn schedule_observed<'a>(
    session: &SessionContext,
    mut lookup: impl AddressLookup,
    payload: &[u8],
    cancel: &CancellationToken,
    started: Instant,
    mut bind: impl FnMut(SocketAddr) -> Bind<'a>,
    sent_first: &mut bool,
) -> Result<(UdpUpload, SocketAddr), TransportError> {
    let deadline = started + CONNECT_TIMEOUT;
    let preferred_deadline = started + FAMILY_BUDGET;
    let mut first_family = true;
    let mut last = TransportError::Policy;

    while lookup.has_pending_family() {
        ensure_active(session, cancel)?;
        if Instant::now() >= deadline {
            return Err(TransportError::Timeout);
        }
        let query_deadline = if first_family {
            preferred_deadline
        } else {
            deadline
        };
        // Do not recreate this future in a response-select loop: dropping next
        // intentionally abandons this family only at its absolute deadline.
        let batch = timeout_at(query_deadline, lookup.next()).await;
        ensure_active(session, cancel)?;
        if Instant::now() >= deadline {
            return Err(TransportError::Timeout);
        }
        let family_deadline = if first_family && lookup.has_pending_family() {
            preferred_deadline
        } else {
            deadline
        };
        first_family = false;
        let addresses = match batch {
            Ok(Some(Ok(addresses))) => addresses,
            Ok(Some(Err(RuntimeNetError::Cancelled))) => return Err(TransportError::Cancelled),
            Ok(Some(Err(error))) => {
                last = error.into();
                record(
                    session,
                    UdpStage::TargetLookup,
                    UdpOutcome::Error,
                    UdpReason::from_error(&last),
                    0,
                    0,
                );
                continue;
            }
            Err(_) => {
                record(
                    session,
                    UdpStage::TargetLookup,
                    UdpOutcome::Error,
                    UdpReason::Timeout,
                    0,
                    0,
                );
                last = TransportError::Timeout;
                continue;
            }
            Ok(None) => break,
        };
        for target in addresses {
            ensure_active(session, cancel)?;
            if Instant::now() >= family_deadline {
                last = TransportError::Timeout;
                break;
            }
            if !session.allow_udp_target(target)? {
                record(
                    session,
                    UdpStage::TargetAttempt,
                    UdpOutcome::Error,
                    UdpReason::Policy,
                    0,
                    0,
                );
                last = TransportError::Policy;
                continue;
            }
            let local = if target.is_ipv4() {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            } else {
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
            };
            let bound = timeout_at(family_deadline, bind(local)).await;
            ensure_active(session, cancel)?;
            let socket = match bound {
                Ok(Ok(socket)) => socket,
                Ok(Err(error)) => {
                    record(
                        session,
                        UdpStage::TargetBind,
                        UdpOutcome::Error,
                        UdpReason::Io(error.kind()),
                        0,
                        0,
                    );
                    let failure = BindFailure::from_bind(error);
                    if !failure.can_retry_target {
                        return Err(failure.error.into());
                    }
                    last = failure.error.into();
                    continue;
                }
                // A timeout is not one of the explicitly allowed bind errors.
                Err(_) => {
                    record(
                        session,
                        UdpStage::TargetBind,
                        UdpOutcome::Error,
                        UdpReason::Timeout,
                        0,
                        0,
                    );
                    return Err(TransportError::Timeout);
                }
            };
            if Instant::now() >= family_deadline {
                return Err(TransportError::Timeout);
            }
            if !session.allow_udp_target(target)? {
                record(
                    session,
                    UdpStage::TargetAttempt,
                    UdpOutcome::Error,
                    UdpReason::Policy,
                    0,
                    0,
                );
                last = TransportError::Policy;
                continue;
            }
            let mut upload = UdpUpload::unauthenticated(socket);
            upload.bind_authenticated(&session.account)?;
            ensure_active(session, cancel)?;
            let sent =
                timeout_at(family_deadline, upload.send_to_classified(payload, target)).await;
            match &sent {
                Ok(Ok(size)) => {
                    *sent_first = true;
                    record(
                        session,
                        UdpStage::TargetSend,
                        UdpOutcome::Accepted,
                        UdpReason::None,
                        1,
                        *size,
                    );
                }
                Ok(Err(error)) => {
                    let stage = match error.origin() {
                        UdpSendErrorOrigin::SocketSend => UdpStage::TargetAttempt,
                        UdpSendErrorOrigin::SocketReadiness => UdpStage::TargetReadiness,
                        UdpSendErrorOrigin::AccountOrState => UdpStage::TargetAccount,
                        UdpSendErrorOrigin::WriteResult => UdpStage::TargetWriteResult,
                    };
                    record(
                        session,
                        stage,
                        UdpOutcome::Error,
                        UdpReason::Io(error.kind()),
                        0,
                        0,
                    );
                }
                Err(_) => record(
                    session,
                    UdpStage::TargetAttempt,
                    UdpOutcome::Error,
                    UdpReason::Timeout,
                    0,
                    0,
                ),
            }
            ensure_active(session, cancel)?;
            match sent {
                Ok(Ok(_)) => {
                    // This includes Ok(0). Even if a deadline or retirement
                    // occurs now, the caller must not resend this packet.
                    if Instant::now() >= family_deadline {
                        return Err(TransportError::Timeout);
                    }
                    return Ok((upload, target));
                }
                Ok(Err(error)) if error.can_retry_target() => {
                    last = error.into_io().into();
                    // The old socket is destroyed before another address/family
                    // is considered. No receive/send runs concurrently here.
                    drop(upload);
                }
                Ok(Err(error)) => return Err(error.into_io().into()),
                // No reply/timeout/readiness inference authorizes replay.
                Err(_) => return Err(TransportError::Timeout),
            }
        }
    }
    ensure_active(session, cancel)?;
    Err(last)
}

#[cfg(test)]
#[path = "factory_select_tests.rs"]
mod tests;
