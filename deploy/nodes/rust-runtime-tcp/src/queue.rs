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

/// Separates ordinary TCP target responses from unbilled control output.
/// Implementations own their authenticated account; the queue cannot supply it.
pub(crate) trait TargetWrite: AsyncWrite {
    fn poll_write_target(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>>;
}

impl TargetWrite for TcpDownload {
    fn poll_write_target(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        TcpDownload::poll_write_target(self, cx, bytes)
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
    /// Ordinary TCP only. The writer's bound account counts the successful
    /// prefix atomically with the socket poll; controls never enter that count.
    pub async fn write_download<W: TargetWrite + Unpin>(
        &mut self,
        writer: &mut W,
    ) -> Result<usize, TransportError> {
        let Some(block) = self.blocks.front_mut() else {
            return std::future::pending().await;
        };
        let bytes = &block.bytes[block.offset..];
        let size = poll_fn(|cx| {
            if block.target {
                Pin::new(&mut *writer).poll_write_target(cx, bytes)
            } else {
                Pin::new(&mut *writer).poll_write(cx, bytes)
            }
        })
        .await?;
        if size == 0 {
            return Err(TransportError::Io(io::ErrorKind::WriteZero));
        }
        if size > bytes.len() {
            return Err(TransportError::Io(io::ErrorKind::InvalidData));
        }
        block.offset += size;
        if block.offset == block.bytes.len() {
            self.allocated -= block.bytes.len();
            self.blocks.pop_front();
        }
        Ok(size)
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
        return queue.write(writer, account).await.map(Some);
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
