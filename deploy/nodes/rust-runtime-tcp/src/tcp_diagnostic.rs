//! The writer object survives a cancelled select branch. A pending write span
//! therefore begins at the first Pending poll and ends at its actual result.
#[cfg(test)]
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use jz_runtime_transport::{TcpProbe, TcpWriteSide};
use tokio::io::AsyncWrite;

#[cfg(test)]
use crate::{BlockFuture, TransportError};

#[cfg(test)]
pub(super) async fn rate(
    future: &mut Option<BlockFuture>,
    probe: &TcpProbe,
    upload: bool,
) -> Result<Vec<u8>, TransportError> {
    std::future::poll_fn(|cx| {
        let Some(future) = future.as_mut() else {
            return Poll::Pending;
        };
        // Poll the persistent allocation directly: neither a cancelled select
        // branch nor diagnostic sampling recreates its rate reservation.
        let result = Future::poll(future.as_mut(), cx);
        probe.rate_pending(upload, result.is_pending());
        result
    })
    .await
}

pub(super) struct Writer<W> {
    inner: W,
    probe: TcpProbe,
    side: TcpWriteSide,
}

impl<W> Writer<W> {
    pub fn new(inner: W, probe: TcpProbe, side: TcpWriteSide) -> Self {
        Self { inner, probe, side }
    }
    fn observe(&self, result: &Poll<io::Result<usize>>) {
        match result {
            Poll::Pending => self.probe.write_pending(self.side),
            Poll::Ready(result) => self
                .probe
                .write_ready(self.side, result.as_ref().copied().unwrap_or(0)),
        }
    }
}

impl<W: crate::queue::TargetWrite + Unpin> crate::queue::TargetWrite for Writer<W> {
    fn poll_write_target(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write_target(cx, bytes);
        self.observe(&result);
        result
    }
    fn poll_write_target_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write_target_vectored(cx, bytes);
        self.observe(&result);
        result
    }
    fn is_target_write_vectored(&self) -> bool {
        self.inner.is_target_write_vectored()
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Writer<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, bytes);
        self.observe(&result);
        result
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bytes);
        self.observe(&result);
        result
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "tcp_diagnostic_tests.rs"]
mod tests;
