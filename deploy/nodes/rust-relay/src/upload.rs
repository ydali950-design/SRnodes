use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};

use tokio::io::AsyncWrite;
use tokio::net::{tcp::OwnedWriteHalf, UdpSocket};
use tokio_util::sync::WaitForCancellationFutureOwned;

use crate::account::{fixed_io, UploadFailure};
use crate::{AccountMeter, AuthenticatedAccount};

#[path = "udp_send.rs"]
mod udp_send;
use udp_send::UdpSendState;
pub use udp_send::{UdpSendError, UdpSendErrorOrigin};

struct Binding {
    meter: AccountMeter,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
}

#[derive(Default)]
pub(crate) struct UploadState {
    binding: Option<Binding>,
    closed: bool,
}

impl UploadState {
    pub(crate) fn bind(&mut self, account: &AuthenticatedAccount) -> io::Result<()> {
        if self.closed {
            return Err(fixed_io(io::ErrorKind::BrokenPipe, "relay_upload_closed"));
        }
        if self.binding.is_some() {
            return Err(fixed_io(
                io::ErrorKind::PermissionDenied,
                "relay_upload_already_bound",
            ));
        }
        let meter = account.meter();
        meter.check_active()?;
        self.binding = Some(Binding {
            meter: meter.clone(),
            cancelled: Box::pin(meter.revocation().cancelled_owned()),
        });
        Ok(())
    }

    fn receive_meter(&self) -> io::Result<&AccountMeter> {
        if self.closed {
            return Err(fixed_io(io::ErrorKind::BrokenPipe, "relay_upload_closed"));
        }
        self.binding
            .as_ref()
            .map(|binding| &binding.meter)
            .ok_or_else(|| {
                fixed_io(
                    io::ErrorKind::PermissionDenied,
                    "relay_upload_not_authenticated",
                )
            })
    }

    pub(crate) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        datagram: bool,
        write: impl FnOnce(&[u8]) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(fixed_io(
                io::ErrorKind::BrokenPipe,
                "relay_upload_closed",
            )));
        }
        let Some(binding) = self.binding.as_mut() else {
            return Poll::Ready(Err(fixed_io(
                io::ErrorKind::PermissionDenied,
                "relay_upload_not_authenticated",
            )));
        };
        if binding.cancelled.as_mut().poll(cx).is_ready() {
            self.closed = true;
            return Poll::Ready(Err(fixed_io(
                io::ErrorKind::PermissionDenied,
                "relay_account_revoked",
            )));
        }
        match binding.meter.poll_upload(bytes, datagram, write) {
            Poll::Ready(result) => Poll::Ready(self.finish_write(bytes.len(), datagram, result)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
        write: impl FnOnce(&[io::IoSlice<'_>]) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(fixed_io(
                io::ErrorKind::BrokenPipe,
                "relay_upload_closed",
            )));
        }
        let Some(binding) = self.binding.as_mut() else {
            return Poll::Ready(Err(fixed_io(
                io::ErrorKind::PermissionDenied,
                "relay_upload_not_authenticated",
            )));
        };
        if binding.cancelled.as_mut().poll(cx).is_ready() {
            self.closed = true;
            return Poll::Ready(Err(fixed_io(
                io::ErrorKind::PermissionDenied,
                "relay_account_revoked",
            )));
        }
        match binding.meter.poll_upload_vectored(bytes, write) {
            Poll::Ready(result) => {
                // TCP only needs empty/nonempty here; actual n was bounded and
                // counted by the meter under the raw socket poll's lock.
                Poll::Ready(self.finish_write(
                    usize::from(bytes.iter().any(|bytes| !bytes.is_empty())),
                    false,
                    result,
                ))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn try_datagram(
        &mut self,
        bytes: &[u8],
        write: impl FnOnce(&[u8]) -> io::Result<usize>,
    ) -> io::Result<usize> {
        let meter = self.receive_meter()?;
        match meter.poll_upload(bytes, true, |allowed| Poll::Ready(write(allowed))) {
            Poll::Ready(result) => self.finish_write(bytes.len(), true, result),
            Poll::Pending => unreachable!("synchronous datagram operation cannot be pending"),
        }
    }

    fn finish_write(
        &mut self,
        length: usize,
        datagram: bool,
        result: Result<usize, UploadFailure>,
    ) -> io::Result<usize> {
        match result {
            Ok(0) if length != 0 => {
                self.closed = true;
                Err(fixed_io(
                    io::ErrorKind::WriteZero,
                    "relay_target_write_zero",
                ))
            }
            Ok(n) if datagram && n != length => {
                // The actual n has been charged exactly once. A datagram tail
                // is never automatically emitted as a second UDP message.
                self.closed = true;
                Err(fixed_io(
                    io::ErrorKind::InvalidData,
                    "relay_datagram_partial_write",
                ))
            }
            Err(error) => {
                if error.closes_upload(datagram) {
                    self.closed = true;
                }
                Err(error.into_io())
            }
            Ok(n) => Ok(n),
        }
    }
}

/// Only wraps an actual Tokio TCP target write half, not a buffered writer.
/// SSR/authentication, address parsing and access checks must finish upstream.
pub struct TcpUpload {
    socket: OwnedWriteHalf,
    state: UploadState,
}

impl TcpUpload {
    pub fn unauthenticated(socket: OwnedWriteHalf) -> Self {
        Self {
            socket,
            state: UploadState::default(),
        }
    }

    /// The caller must first verify the protocol and resolve its logical billing
    /// account. This method does not perform protocol authentication itself.
    pub fn bind_authenticated(&mut self, account: &AuthenticatedAccount) -> io::Result<()> {
        self.state.bind(account)
    }
}

impl AsyncWrite for TcpUpload {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Polling cancellation registers this task before touching the socket.
        // The context is shared sequentially, never borrowed across an await.
        let mut socket_context = Context::from_waker(cx.waker());
        this.state.poll(cx, buf, false, |allowed| {
            Pin::new(&mut this.socket).poll_write(&mut socket_context, allowed)
        })
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut socket_context = Context::from_waker(cx.waker());
        this.state.poll_vectored(cx, bytes, |allowed| {
            Pin::new(&mut this.socket).poll_write_vectored(&mut socket_context, allowed)
        })
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // OwnedWriteHalf has no userspace output buffer; flushing cannot send
        // previously uncounted data and never changes either counter.
        Pin::new(&mut self.get_mut().socket)
            .poll_flush(cx)
            .map_err(|error| fixed_io(error.kind(), "relay_target_flush_failed"))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.state.closed = true;
        Pin::new(&mut this.socket)
            .poll_shutdown(cx)
            .map_err(|error| fixed_io(error.kind(), "relay_target_shutdown_failed"))
    }
}

/// One UDP association has one immutable authenticated account/generation.
/// Create a new association for another user even if its source address matches.
pub struct UdpUpload {
    socket: UdpSocket,
    state: Mutex<UdpSendState>,
}

impl UdpUpload {
    pub fn unauthenticated(socket: UdpSocket) -> Self {
        Self {
            socket,
            state: Mutex::new(UdpSendState::default()),
        }
    }

    pub fn bind_authenticated(&mut self, account: &AuthenticatedAccount) -> io::Result<()> {
        self.state
            .get_mut()
            .map_err(|_| fixed_io(io::ErrorKind::Other, "relay_upload_lock_poisoned"))?
            .upload
            .bind(account)
    }

    /// `payload` contains target application data after SSR address removal.
    /// Every call owns its cancellation waiter and readiness registration.
    /// Only a successful nonblocking send is counted before the call completes.
    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        self.send_to_classified(payload, target)
            .await
            .map_err(UdpSendError::into_io)
    }

    /// Preserves the exact nonblocking send's outcome without exposing its data.
    /// A caller selecting a target must exclusively own this new socket and
    /// serialize first-packet attempts. Error evidence is a snapshot, not a
    /// reservation against another concurrent sender. Any successful send,
    /// including an empty datagram, disables fallback for all later calls.
    pub async fn send_to_classified(
        &self,
        payload: &[u8],
        target: SocketAddr,
    ) -> Result<usize, UdpSendError> {
        let meter = self.meter().map_err(UdpSendError::account)?;
        let cancelled = meter.revocation().cancelled_owned();
        tokio::pin!(cancelled);
        loop {
            tokio::select! {
                biased;
                _ = &mut cancelled => return Err(UdpSendError::account(fixed_io(
                    io::ErrorKind::PermissionDenied, "relay_account_revoked"))),
                ready = self.socket.writable() => {
                    ready.map_err(UdpSendError::readiness)?;
                }
            }
            let result = self
                .state
                .lock()
                .map_err(|_| {
                    UdpSendError::account(fixed_io(
                        io::ErrorKind::Other,
                        "relay_upload_lock_poisoned",
                    ))
                })?
                .try_send(payload, |allowed| self.socket.try_send_to(allowed, target));
            match result {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => return result,
            }
        }
    }

    /// Receive only for this association's authenticated, active account. A
    /// pending receive is woken on retirement; it cannot publish late data after
    /// that gate closes. Encode accepted replies, then record_encoded_download
    /// once through the authenticated account at the client send boundary.
    pub async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let meter = self.meter()?;
        let cancelled = meter.revocation().cancelled_owned();
        tokio::pin!(cancelled);
        loop {
            tokio::select! {
                biased;
                _ = &mut cancelled => return Err(fixed_io(
                    io::ErrorKind::PermissionDenied, "relay_account_revoked")),
                ready = self.socket.readable() => {
                    ready.map_err(|error| fixed_io(error.kind(), "relay_target_receive_failed"))?;
                }
            }
            let result = meter.try_authorized("relay_target_receive_failed", || {
                self.socket.try_recv_from(buffer)
            });
            match result {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => return result,
            }
        }
    }

    fn meter(&self) -> io::Result<AccountMeter> {
        Ok(self
            .state
            .lock()
            .map_err(|_| fixed_io(io::ErrorKind::Other, "relay_upload_lock_poisoned"))?
            .upload
            .receive_meter()?
            .clone())
    }
}

#[cfg(test)]
#[path = "udp_concurrency_tests.rs"]
mod concurrency_tests;

#[cfg(test)]
#[path = "upload_vectored_tests.rs"]
mod vectored_tests;
