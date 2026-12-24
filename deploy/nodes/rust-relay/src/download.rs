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

/// One concrete client write half. Before binding it can carry only the
/// caller's protocol handshake replies. After binding every socket write poll
/// shares the account retirement gate. Encoding/billing remains once per whole
/// target response, outside short-write retries.
pub struct TcpDownload {
    socket: OwnedWriteHalf,
    binding: Option<DownloadBinding>,
    closed: bool,
}

impl TcpDownload {
    pub fn handshake(socket: OwnedWriteHalf) -> Self {
        Self {
            socket,
            binding: None,
            closed: false,
        }
    }

    pub fn bind_authenticated(&mut self, account: &AuthenticatedAccount) -> io::Result<()> {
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
}

impl AsyncWrite for TcpDownload {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Err(fixed_io(
                io::ErrorKind::BrokenPipe,
                "relay_download_closed",
            )));
        }
        let result = if let Some(binding) = &mut this.binding {
            if binding.cancelled.as_mut().poll(cx).is_ready() {
                this.closed = true;
                return Poll::Ready(Err(fixed_io(
                    io::ErrorKind::PermissionDenied,
                    "relay_account_revoked",
                )));
            }
            binding
                .account
                .meter()
                .poll_authorized("relay_client_write_failed", || {
                    Pin::new(&mut this.socket).poll_write(cx, bytes)
                })
        } else {
            Pin::new(&mut this.socket)
                .poll_write(cx, bytes)
                .map_err(|error| fixed_io(error.kind(), "relay_client_handshake_write_failed"))
        };
        match result {
            Poll::Ready(Ok(0)) if !bytes.is_empty() => {
                this.closed = true;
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
                    this.closed = true;
                }
                Poll::Ready(Err(error))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket)
            .poll_flush(cx)
            .map_err(|error| fixed_io(error.kind(), "relay_client_flush_failed"))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.closed = true;
        Pin::new(&mut this.socket)
            .poll_shutdown(cx)
            .map_err(|error| fixed_io(error.kind(), "relay_client_shutdown_failed"))
    }
}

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
