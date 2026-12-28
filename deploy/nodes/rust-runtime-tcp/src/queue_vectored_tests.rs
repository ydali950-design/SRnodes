use super::*;
use std::future::Future;
use std::task::Waker;

struct Writer {
    vectored: bool,
    pending: bool,
    maximum: usize,
    scalar_calls: usize,
    vector_calls: usize,
    max_slices: usize,
    max_offered: usize,
    bytes: Vec<u8>,
    billed: usize,
}
impl Default for Writer {
    fn default() -> Self {
        Self {
            vectored: true,
            pending: false,
            maximum: usize::MAX,
            scalar_calls: 0,
            vector_calls: 0,
            max_slices: 0,
            max_offered: 0,
            bytes: Vec::new(),
            billed: 0,
        }
    }
}
impl Writer {
    fn write_slices(&mut self, slices: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        self.max_slices = self.max_slices.max(slices.len());
        let offered: usize = slices.iter().map(|slice| slice.len()).sum();
        self.max_offered = self.max_offered.max(offered);
        if self.pending {
            return Poll::Pending;
        }
        let size = offered.min(self.maximum);
        let mut remaining = size;
        for bytes in slices {
            let count = bytes.len().min(remaining);
            self.bytes.extend_from_slice(&bytes[..count]);
            remaining -= count;
        }
        Poll::Ready(Ok(size))
    }
}
impl AsyncWrite for Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.scalar_calls += 1;
        self.write_slices(&[io::IoSlice::new(bytes)])
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.vector_calls += 1;
        self.write_slices(bytes)
    }
    fn is_write_vectored(&self) -> bool {
        self.vectored
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl TargetWrite for Writer {
    fn poll_write_target(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = self.as_mut().poll_write(cx, bytes);
        if let Poll::Ready(Ok(size)) = &result {
            self.billed += size;
        }
        result
    }
    fn poll_write_target_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = self.as_mut().poll_write_vectored(cx, bytes);
        if let Poll::Ready(Ok(size)) = &result {
            self.billed += size;
        }
        result
    }
    fn is_target_write_vectored(&self) -> bool {
        self.vectored
    }
}

#[tokio::test]
async fn bounded_batch_reduces_calls_without_copying_or_reordering_payload() {
    for target in [false, true] {
        for size in [1024, 8192] {
            let mut queue = Queue::default();
            let mut expected = Vec::new();
            for index in 0..32u8 {
                let bytes = vec![index; size];
                expected.extend_from_slice(&bytes);
                queue.push(bytes, target).unwrap();
            }
            assert!(!queue.room_for(1));
            let mut writer = Writer::default();
            while !queue.is_empty() {
                if target {
                    queue.write_download(&mut writer).await.unwrap();
                } else {
                    queue.write_upload(&mut writer).await.unwrap();
                }
            }
            assert_eq!(writer.bytes, expected);
            assert_eq!(writer.scalar_calls, 0);
            assert_eq!(writer.vector_calls, if size == 1024 { 1 } else { 2 });
            assert_eq!(writer.max_slices, if size == 1024 { 32 } else { 16 });
            assert!(writer.max_offered <= 128 * 1024);
            assert_eq!(writer.billed, if target { expected.len() } else { 0 });
            assert_eq!((queue.remaining(), queue.allocated), (0, 0));
        }
    }
}

#[tokio::test]
async fn batch_never_crosses_control_target_billing_boundary() {
    let mut queue = Queue::default();
    for (bytes, target) in [
        (b"CT".as_slice(), false),
        (b"RL", false),
        (b"tar", true),
        (b"get", true),
        (b"ACK", false),
    ] {
        queue.push(bytes.to_vec(), target).unwrap();
    }
    let mut writer = Writer::default();
    assert_eq!(queue.write_download(&mut writer).await.unwrap(), 4);
    assert_eq!(writer.billed, 0);
    assert_eq!(queue.write_download(&mut writer).await.unwrap(), 6);
    assert_eq!(writer.billed, 6);
    assert_eq!(queue.write_download(&mut writer).await.unwrap(), 3);
    assert_eq!(writer.bytes, b"CTRLtargetACK");
    assert_eq!(
        (writer.scalar_calls, writer.vector_calls, writer.billed),
        (1, 2, 6)
    );
}

#[tokio::test]
async fn partial_vectored_progress_survives_pending_select_cancellation() {
    for target in [false, true] {
        let mut queue = Queue::default();
        for bytes in [b"ab".as_slice(), b"cde", b"f"] {
            queue.push(bytes.to_vec(), target).unwrap();
        }
        let mut writer = Writer {
            maximum: 3,
            ..Writer::default()
        };
        if target {
            assert_eq!(queue.write_download(&mut writer).await.unwrap(), 3);
        } else {
            assert_eq!(queue.write_upload(&mut writer).await.unwrap(), 3);
        }
        assert_eq!(writer.bytes, b"abc");
        assert_eq!(
            (
                queue.remaining(),
                queue.allocated,
                queue.blocks.front().unwrap().offset
            ),
            (3, 4, 1)
        );
        writer.pending = true;
        for _ in 0..3 {
            if target {
                let mut future = Box::pin(queue.write_download(&mut writer));
                assert!(future
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending());
            } else {
                let mut future = Box::pin(queue.write_upload(&mut writer));
                assert!(future
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending());
            }
        }
        assert_eq!(writer.bytes, b"abc");
        assert_eq!(queue.remaining(), 3);
        assert_eq!(writer.billed, if target { 3 } else { 0 });
        writer.pending = false;
        if target {
            queue.write_download(&mut writer).await.unwrap();
        } else {
            queue.write_upload(&mut writer).await.unwrap();
        }
        assert_eq!(writer.bytes, b"abcdef");
        assert_eq!(queue.remaining(), 0);
        assert_eq!(writer.billed, if target { 6 } else { 0 });
    }
}

#[tokio::test]
async fn nonvectored_writer_and_single_block_keep_scalar_fallback() {
    for target in [false, true] {
        let mut queue = Queue::default();
        queue.push(b"ab".to_vec(), target).unwrap();
        queue.push(b"cd".to_vec(), target).unwrap();
        let mut writer = Writer {
            vectored: false,
            ..Writer::default()
        };
        while !queue.is_empty() {
            if target {
                queue.write_download(&mut writer).await.unwrap();
            } else {
                queue.write_upload(&mut writer).await.unwrap();
            }
        }
        assert_eq!((writer.scalar_calls, writer.vector_calls), (2, 0));
        assert_eq!(writer.bytes, b"abcd");
        writer.vectored = true;
        queue.push(b"single".to_vec(), target).unwrap();
        if target {
            queue.write_download(&mut writer).await.unwrap();
        } else {
            queue.write_upload(&mut writer).await.unwrap();
        }
        assert_eq!((writer.scalar_calls, writer.vector_calls), (3, 0));
    }
}

#[tokio::test]
async fn zero_write_keeps_all_blocks_and_upload_rejects_target_data() {
    let mut queue = Queue::default();
    queue.push(b"ab".to_vec(), false).unwrap();
    queue.push(b"cd".to_vec(), false).unwrap();
    let mut writer = Writer {
        maximum: 0,
        ..Writer::default()
    };
    assert!(matches!(
        queue.write_upload(&mut writer).await,
        Err(TransportError::Io(io::ErrorKind::WriteZero))
    ));
    assert_eq!(queue.remaining(), 4);
    assert!(writer.bytes.is_empty());
    let mut target = Queue::default();
    target.push(b"secret".to_vec(), true).unwrap();
    let calls = writer.vector_calls;
    assert!(matches!(
        target.write_upload(&mut writer).await,
        Err(TransportError::Identity)
    ));
    assert_eq!(writer.vector_calls, calls);
}
