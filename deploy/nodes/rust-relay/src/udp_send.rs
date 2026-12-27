use std::{fmt, io};

use super::UploadState;
use crate::account::fixed_io;

/// The exact operation that produced a UDP send failure, not an ErrorKind guess.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpSendErrorOrigin {
    SocketSend,
    SocketReadiness,
    AccountOrState,
    WriteResult,
}

/// Contains only sanitized error metadata; never a target address or payload.
#[derive(Debug)]
pub struct UdpSendError {
    error: io::Error,
    origin: UdpSendErrorOrigin,
    raw_os_error: Option<i32>,
    can_retry_target: bool,
}

impl UdpSendError {
    pub fn origin(&self) -> UdpSendErrorOrigin {
        self.origin
    }

    pub fn kind(&self) -> io::ErrorKind {
        self.error.kind()
    }

    pub fn raw_os_error(&self) -> Option<i32> {
        self.raw_os_error
    }

    /// True only for an allowed synchronous send error before any socket send
    /// returned Ok. The caller must serialize selection on an exclusively owned
    /// new socket, discard that socket, and recheck its account/cancellation gate.
    pub fn can_retry_target(&self) -> bool {
        self.can_retry_target
    }

    /// Retains the existing public send_to error kind and fixed message.
    pub fn into_io(self) -> io::Error {
        self.error
    }

    pub(super) fn account(error: io::Error) -> Self {
        Self {
            error,
            origin: UdpSendErrorOrigin::AccountOrState,
            raw_os_error: None,
            can_retry_target: false,
        }
    }

    pub(super) fn readiness(error: io::Error) -> Self {
        Self {
            error: fixed_io(error.kind(), "relay_target_write_failed"),
            origin: UdpSendErrorOrigin::SocketReadiness,
            raw_os_error: error.raw_os_error(),
            can_retry_target: false,
        }
    }
}

impl fmt::Display for UdpSendError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, formatter)
    }
}

impl std::error::Error for UdpSendError {}

#[derive(Default)]
pub(super) struct UdpSendState {
    pub(super) upload: UploadState,
    succeeded: bool,
}

impl UdpSendState {
    pub(super) fn try_send(
        &mut self,
        payload: &[u8],
        send: impl FnOnce(&[u8]) -> io::Result<usize>,
    ) -> Result<usize, UdpSendError> {
        // Capture at the actual syscall callback, before AccountMeter sanitizes
        // its error. If an account gate rejects, this callback never runs.
        let mut outcome = None;
        let result = self.upload.try_datagram(payload, |allowed| {
            let result = send(allowed);
            outcome = Some(match &result {
                Ok(_) => Ok(()),
                Err(error) => Err(error.raw_os_error()),
            });
            result
        });
        if matches!(outcome, Some(Ok(()))) {
            // Even Ok(0), a partial return, or an invalid count forbids replay.
            // The original upload state alone decides billing and validity.
            self.succeeded = true;
        }
        result.map_err(|error| {
            let (origin, raw_os_error) = match outcome {
                Some(Err(errno)) => (UdpSendErrorOrigin::SocketSend, errno),
                Some(Ok(())) => (UdpSendErrorOrigin::WriteResult, None),
                None => (UdpSendErrorOrigin::AccountOrState, None),
            };
            UdpSendError {
                error,
                origin,
                raw_os_error,
                can_retry_target: origin == UdpSendErrorOrigin::SocketSend
                    && !self.succeeded
                    && local_route_error(raw_os_error),
            }
        })
    }
}

fn local_route_error(errno: Option<i32>) -> bool {
    // Linux x86_64/aarch64 UAPI values, verified against the locked libc 0.2.192
    // GNU and musl definitions. Do not apply these numbers to other platforms.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        const EAFNOSUPPORT: i32 = 97;
        const EADDRNOTAVAIL: i32 = 99;
        const ENETUNREACH: i32 = 101;
        matches!(errno, Some(EAFNOSUPPORT | EADDRNOTAVAIL | ENETUNREACH))
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = errno;
        false
    }
}

#[cfg(test)]
#[path = "udp_send_tests.rs"]
mod tests;
