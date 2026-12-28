use std::future::{poll_fn, Future};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::AsyncWrite;
use tokio::net::{tcp::OwnedWriteHalf, TcpStream, UdpSocket};
use tokio_util::sync::WaitForCancellationFutureOwned;

use crate::account::fixed_io;
use crate::AuthenticatedAccount;

struct DownloadBinding {
    account: AuthenticatedAccount,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
}

#[derive(Default)]
struct DownloadState {
    binding: Option<DownloadBinding>,
    closed: bool,
}

impl DownloadState {
    fn bind(&mut self, account: &AuthenticatedAccount) -> io::Result<()> {
        if self.closed || self.binding.is_some() {
            return Err(fixed_io(
                io::ErrorKind::PermissionDenied,
                "relay_download_already_bound",
            ));
        }
        account.ensure_active()?;
        self.binding = Some(DownloadBinding {
            account: account.clone(),
            cancelled: Box::pin(account.meter().revocation().cancelled_owned()),
        });
        Ok(())
    }

    fn check(&mut self, cx: &mut Context<'_>, target: bool) -> io::Result<()> {
        if self.closed {
            return Err(fixed_io(io::ErrorKind::BrokenPipe, "relay_download_closed"));
        }
        if let Some(binding) = &mut self.binding {
            if binding.cancelled.as_mut().poll(cx).is_ready() {
                self.closed = true;
                return Err(fixed_io(
                    io::ErrorKind::PermissionDenied,
                    "relay_account_revoked",
                ));
            }
        } else if target {
            return Err(fixed_io(
                io::ErrorKind::PermissionDenied,
                "relay_download_not_authenticated",
            ));
        }
        Ok(())
    }

    // Closures directly poll the raw socket once, never another account-guarded
    // writer. Both scalar and vectored paths share revocation and final state.
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        target: bool,
        write: impl FnOnce(&[u8]) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if let Err(error) = self.check(cx, target) {
            return Poll::Ready(Err(error));
        }
        let result = if let Some(binding) = &self.binding {
            if target {
                binding.account.meter().poll_download(bytes, write)
            } else {
                binding
                    .account
                    .meter()
                    .poll_authorized("relay_client_write_failed", || write(bytes))
            }
        } else {
            write(bytes)
                .map_err(|error| fixed_io(error.kind(), "relay_client_handshake_write_failed"))
        };
        self.finish(!bytes.is_empty(), result)
    }

    fn poll_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
        target: bool,
        write: impl FnOnce(&[io::IoSlice<'_>]) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if let Err(error) = self.check(cx, target) {
            return Poll::Ready(Err(error));
        }
        let result = if let Some(binding) = &self.binding {
            if target {
                binding.account.meter().poll_download_vectored(bytes, write)
            } else {
                binding
                    .account
                    .meter()
                    .poll_authorized("relay_client_write_failed", || write(bytes))
            }
        } else {
            write(bytes)
                .map_err(|error| fixed_io(error.kind(), "relay_client_handshake_write_failed"))
        };
        self.finish(bytes.iter().any(|bytes| !bytes.is_empty()), result)
    }

    fn finish(
        &mut self,
        nonempty: bool,
        result: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        match result {
            Poll::Ready(Ok(0)) if nonempty => {
                self.closed = true;
                Poll::Ready(Err(fixed_io(
                    io::ErrorKind::WriteZero,
                    "relay_client_write_zero",
                )))
            }
            Poll::Ready(Err(error)) => {
                if !matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) {
                    self.closed = true;
                }
                Poll::Ready(Err(error))
            }
            other => other,
        }
    }
}

/// One concrete client write half. AsyncWrite carries handshake/control or
/// already-counted legacy UDP carrier data. Ordinary TCP target responses use
/// poll_write_target, which counts only the socket's successful encoded bytes.
pub struct TcpDownload {
    socket: OwnedWriteHalf,
    state: DownloadState,
}

impl TcpDownload {
    pub fn handshake(socket: OwnedWriteHalf) -> Self {
        Self {
            socket,
            state: DownloadState::default(),
        }
    }

    pub fn bind_authenticated(&mut self, account: &AuthenticatedAccount) -> io::Result<()> {
        self.state.bind(account)
    }

    /// Ordinary TCP target data only; unbound writers cannot use this entry.
    /// The immutable bound account owns every successful byte, including a
    /// short prefix before later cancellation, failure or retirement.
    pub fn poll_write_target(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut socket_context = Context::from_waker(cx.waker());
        this.state.poll(cx, bytes, true, |allowed| {
            Pin::new(&mut this.socket).poll_write(&mut socket_context, allowed)
        })
    }
    /// Vectored equivalent of poll_write_target; all slices are target data.
    pub fn poll_write_target_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut socket_context = Context::from_waker(cx.waker());
        this.state.poll_vectored(cx, bytes, true, |allowed| {
            Pin::new(&mut this.socket).poll_write_vectored(&mut socket_context, allowed)
        })
    }
}

impl AsyncWrite for TcpDownload {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut socket_context = Context::from_waker(cx.waker());
        this.state.poll(cx, bytes, false, |allowed| {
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
        this.state.poll_vectored(cx, bytes, false, |allowed| {
            Pin::new(&mut this.socket).poll_write_vectored(&mut socket_context, allowed)
        })
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket)
            .poll_flush(cx)
            .map_err(|error| fixed_io(error.kind(), "relay_client_flush_failed"))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.state.closed = true;
        Pin::new(&mut this.socket)
            .poll_shutdown(cx)
            .map_err(|error| fixed_io(error.kind(), "relay_client_shutdown_failed"))
    }
}

#[cfg(test)]
#[path = "download_tests.rs"]
mod tests;

impl AuthenticatedAccount {
    /// Account revocation is checked inside each target connection poll; a
    /// pending connect is cancelled promptly on retirement.
    pub async fn connect_tcp(&self, target: SocketAddr) -> io::Result<TcpStream> {
        let mut connect = Box::pin(TcpStream::connect(target));
        let mut cancelled = Box::pin(self.meter().revocation().cancelled_owned());
        poll_fn(|cx| {
            if cancelled.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(fixed_io(
                    io::ErrorKind::PermissionDenied,
                    "relay_account_revoked",
                )));
            }
            self.meter()
                .poll_authorized("relay_target_connect_failed", || connect.as_mut().poll(cx))
        })
        .await
    }

    /// Charge a fully encoded target response once, then attempt one client
    /// datagram. Failure does not roll back the legacy downstream boundary.
    /// Each nonblocking attempt checks revocation under the accounting lock.
    /// Readiness waits are independent for every caller of a shared listener.
    pub async fn send_encoded_datagram(
        &self,
        socket: &UdpSocket,
        wire: &[u8],
        peer: SocketAddr,
    ) -> io::Result<usize> {
        if wire.len() > usize::from(u16::MAX) {
            return Err(fixed_io(
                io::ErrorKind::InvalidInput,
                "relay_datagram_too_large",
            ));
        }
        self.record_encoded_download(wire.len())?;
        let cancelled = self.meter().revocation().cancelled_owned();
        tokio::pin!(cancelled);
        let size = loop {
            tokio::select! {
                biased;
                _ = &mut cancelled => return Err(fixed_io(
                    io::ErrorKind::PermissionDenied, "relay_account_revoked")),
                ready = socket.writable() => {
                    ready.map_err(|error| fixed_io(error.kind(), "relay_client_datagram_failed"))?;
                }
            }
            match self
                .meter()
                .try_authorized("relay_client_datagram_failed", || {
                    socket.try_send_to(wire, peer)
                }) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => break result?,
            }
        };
        if size != wire.len() {
            return Err(fixed_io(
                io::ErrorKind::InvalidData,
                "relay_client_datagram_partial_write",
            ));
        }
        Ok(size)
    }
}
