use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use jz_node_relay::{AuthenticatedAccount, TcpDownload};
use jz_runtime_session::{MAX_CONTROL_OUTPUT, MAX_ENCODED_OUTPUT};
use jz_runtime_transport::TransportError;
use tokio::io::{AsyncWrite, AsyncWriteExt};

pub(crate) const QUEUE_LIMIT: usize = MAX_ENCODED_OUTPUT * 2;
const MAX_BLOCKS: usize = 32;
const MAX_WRITE_BYTES: usize = MAX_ENCODED_OUTPUT;

/// Separates ordinary TCP target responses from unbilled control output.
/// Implementations own their authenticated account; the queue cannot supply it.
pub(crate) trait TargetWrite: AsyncWrite {
    fn poll_write_target(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>>;

    fn poll_write_target_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let first = bytes
            .iter()
            .find(|bytes| !bytes.is_empty())
            .map_or(&[][..], |bytes| &**bytes);
        self.poll_write_target(cx, first)
    }
    fn is_target_write_vectored(&self) -> bool {
        false
    }
}

impl TargetWrite for TcpDownload {
    fn poll_write_target(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        TcpDownload::poll_write_target(self, cx, bytes)
    }
    fn poll_write_target_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        TcpDownload::poll_write_target_vectored(self, cx, bytes)
    }
    fn is_target_write_vectored(&self) -> bool {
        self.is_write_vectored()
    }
}

struct Block {
    bytes: Vec<u8>,
    offset: usize,
    target: bool,
    charged: bool,
}

#[derive(Default)]
pub(crate) struct Queue {
    blocks: VecDeque<Block>,
    allocated: usize,
}

impl Queue {
    pub fn room_for(&self, bytes: usize) -> bool {
        self.blocks.len() < MAX_BLOCKS && bytes <= QUEUE_LIMIT.saturating_sub(self.allocated)
    }
    /// Target responses leave one whole bounded control output and a block
    /// slot available. Upstream decoding never depends on this reservation.
    pub fn room_for_target(&self, bytes: usize) -> bool {
        self.blocks.len() < MAX_BLOCKS - 1
            && self
                .allocated
                .checked_add(bytes)
                .and_then(|size| size.checked_add(MAX_CONTROL_OUTPUT))
                .is_some_and(|size| size <= QUEUE_LIMIT)
    }
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }
    pub fn remaining(&self) -> usize {
        self.allocated - self.blocks.front().map_or(0, |block| block.offset)
    }
    pub fn push(&mut self, bytes: Vec<u8>, target: bool) -> Result<(), TransportError> {
        if bytes.is_empty() {
            return Ok(());
        }
        if !self.room_for(bytes.len()) {
            return Err(TransportError::Limit);
        }
        self.allocated += bytes.len();
        self.blocks.push_back(Block {
            bytes,
            offset: 0,
            target,
            charged: false,
        });
        Ok(())
    }
    /// Ordinary TCP only. Group adjacent blocks with the same billing class;
    /// the bound writer counts successful target bytes, never control bytes.
    pub async fn write_download<W: TargetWrite + Unpin>(
        &mut self,
        writer: &mut W,
    ) -> Result<usize, TransportError> {
        let vectored = if self.blocks.front().is_some_and(|block| block.target) {
            writer.is_target_write_vectored()
        } else {
            writer.is_write_vectored()
        };
        let size = poll_fn(|cx| {
            self.poll_tcp(cx, vectored, |cx, bytes, target| {
                if target {
                    if bytes.len() > 1 {
                        Pin::new(&mut *writer).poll_write_target_vectored(cx, bytes)
                    } else {
                        Pin::new(&mut *writer).poll_write_target(cx, &bytes[0])
                    }
                } else if bytes.len() > 1 {
                    Pin::new(&mut *writer).poll_write_vectored(cx, bytes)
                } else {
                    Pin::new(&mut *writer).poll_write(cx, &bytes[0])
                }
            })
        })
        .await?;
        self.consume(size);
        Ok(size)
    }

    /// Upload payloads are already authenticated plaintext. This path is used
    /// only by ordinary TCP; legacy UDP carrier output retains write below.
    async fn write_upload<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
    ) -> Result<usize, TransportError> {
        if self.blocks.front().is_some_and(|block| block.target) {
            return Err(TransportError::Identity);
        }
        let vectored = writer.is_write_vectored();
        let size = poll_fn(|cx| {
            self.poll_tcp(cx, vectored, |cx, bytes, _| {
                if bytes.len() > 1 {
                    Pin::new(&mut *writer).poll_write_vectored(cx, bytes)
                } else {
                    Pin::new(&mut *writer).poll_write(cx, &bytes[0])
                }
            })
        })
        .await?;
        self.consume(size);
        Ok(size)
    }

    // No allocations, payload copies, coalescing delay, or drain loop. Exactly
    // one writer poll per invocation; successful progress returns to select.
    fn poll_tcp(
        &self,
        cx: &mut Context<'_>,
        vectored: bool,
        write: impl FnOnce(&mut Context<'_>, &[io::IoSlice<'_>], bool) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        let Some(front) = self.blocks.front() else {
            return Poll::Pending;
        };
        let first = &front.bytes[front.offset..];
        let single = !vectored
            || first.len() >= MAX_WRITE_BYTES
            || self
                .blocks
                .get(1)
                .is_none_or(|next| next.target != front.target);
        let (result, offered) = if single {
            let first = &first[..first.len().min(MAX_WRITE_BYTES)];
            (
                write(cx, &[io::IoSlice::new(first)], front.target),
                first.len(),
            )
        } else {
            let mut slices: [io::IoSlice<'_>; MAX_BLOCKS] =
                std::array::from_fn(|_| io::IoSlice::new(&[]));
            let (mut count, mut offered) = (0, 0);
            for block in &self.blocks {
                if block.target != front.target {
                    break;
                }
                let remaining = &block.bytes[block.offset..];
                let length = remaining.len().min(MAX_WRITE_BYTES - offered);
                slices[count] = io::IoSlice::new(&remaining[..length]);
                count += 1;
                offered += length;
                if count == MAX_BLOCKS || offered == MAX_WRITE_BYTES {
                    break;
                }
            }
            (write(cx, &slices[..count], front.target), offered)
        };
        match result {
            Poll::Ready(Ok(0)) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
            Poll::Ready(Ok(size)) if size > offered => {
                Poll::Ready(Err(io::ErrorKind::InvalidData.into()))
            }
            result => result,
        }
    }

    fn consume(&mut self, mut size: usize) {
        while size != 0 {
            let block = self
                .blocks
                .front_mut()
                .expect("successful prefix has queued bytes");
            let consumed = size.min(block.bytes.len() - block.offset);
            block.offset += consumed;
            size -= consumed;
            if block.offset == block.bytes.len() {
                self.allocated -= block.bytes.len();
                self.blocks.pop_front();
            }
        }
    }

    // Cancellation-safe one-write progress: only an actually completed write
    // changes the cursor. Charge state survives a Pending poll/cancelled select.
    pub async fn write<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        account: Option<&AuthenticatedAccount>,
    ) -> Result<usize, TransportError> {
        let Some(block) = self.blocks.front_mut() else {
            return std::future::pending().await;
        };
        if block.target && !block.charged {
            account
                .ok_or(TransportError::Identity)?
                .record_encoded_download(block.bytes.len())?;
            block.charged = true;
        }
        let size = writer.write(&block.bytes[block.offset..]).await?;
        if size == 0 {
            return Err(TransportError::Io(std::io::ErrorKind::WriteZero));
        }
        block.offset += size;
        if block.offset == block.bytes.len() {
            self.allocated -= block.bytes.len();
            self.blocks.pop_front();
        }
        Ok(size)
    }
}

/// One bounded FIFO tail for controls when the client is not reading. A pending
/// tail prevents new target encoding; pure upstream plaintext can still flow.
#[derive(Default)]
pub(crate) struct Controls(Vec<u8>);
impl Controls {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn enqueue(&mut self, output: &mut Queue, bytes: Vec<u8>) -> Result<(), TransportError> {
        if bytes.is_empty() {
            return Ok(());
        }
        if bytes.len() > MAX_CONTROL_OUTPUT {
            return Err(TransportError::Limit);
        }
        if self.is_empty() && output.room_for(bytes.len()) {
            return output.push(bytes, false);
        }
        if self
            .0
            .len()
            .checked_add(bytes.len())
            .is_none_or(|size| size > MAX_CONTROL_OUTPUT)
        {
            return Err(TransportError::Limit);
        }
        self.0.extend_from_slice(&bytes);
        Ok(())
    }
    pub fn flush(&mut self, output: &mut Queue) -> Result<(), TransportError> {
        if !self.is_empty() && output.room_for(self.0.len()) {
            output.push(std::mem::take(&mut self.0), false)?;
        }
        Ok(())
    }
}

pub(crate) async fn advance<W: AsyncWrite + Unpin>(
    queue: &mut Queue,
    writer: &mut W,
    account: Option<&AuthenticatedAccount>,
    shutdown: bool,
) -> Result<Option<usize>, TransportError> {
    if !queue.is_empty() {
        return match account {
            Some(account) => queue.write(writer, Some(account)).await.map(Some),
            None => queue.write_upload(writer).await.map(Some),
        };
    }
    if shutdown {
        writer.shutdown().await?;
        return Ok(None);
    }
    std::future::pending().await
}

/// Ordinary TCP download keeps the same empty-queue/FIN boundary as upload.
pub(crate) async fn advance_download<W: TargetWrite + Unpin>(
    queue: &mut Queue,
    writer: &mut W,
    shutdown: bool,
) -> Result<Option<usize>, TransportError> {
    if !queue.is_empty() {
        return queue.write_download(writer).await.map(Some);
    }
    if shutdown {
        writer.shutdown().await?;
        return Ok(None);
    }
    std::future::pending().await
}

#[cfg(test)]
#[path = "queue_download_tests.rs"]
mod download_tests;

#[cfg(test)]
#[path = "queue_vectored_tests.rs"]
mod vectored_tests;
