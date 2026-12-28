use super::*;
use std::future::Future;
use std::task::Waker;

#[derive(Default)]
struct Writer {
    bytes: Vec<u8>,
    billed: usize,
    pending: bool,
    failed: bool,
    shutdowns: usize,
}
impl AsyncWrite for Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.pending {
            return Poll::Pending;
        }
        if self.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let size = bytes.len().min(2);
        self.bytes.extend_from_slice(&bytes[..size]);
        Poll::Ready(Ok(size))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shutdowns += 1;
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
        if let Poll::Ready(Ok(size)) = result {
            self.billed += size;
        }
        result
    }
}

#[tokio::test]
async fn tcp_download_controls_and_target_keep_fifo_without_pending_charge() {
    let mut queue = Queue::default();
    queue.push(b"CTRL".to_vec(), false).unwrap();
    queue.push(b"target".to_vec(), true).unwrap();
    queue.push(b"ACK".to_vec(), false).unwrap();
    let mut writer = Writer::default();
    queue.write_download(&mut writer).await.unwrap();
    queue.write_download(&mut writer).await.unwrap();
    assert_eq!(writer.billed, 0);
    writer.pending = true;
    for _ in 0..5 {
        let mut attempt = Box::pin(queue.write_download(&mut writer));
        assert!(attempt
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
    }
    assert_eq!(writer.billed, 0);
    assert_eq!(queue.remaining(), 9);
    writer.pending = false;
    assert_eq!(queue.write_download(&mut writer).await.unwrap(), 2);
    assert_eq!(writer.billed, 2);
    assert_eq!(queue.remaining(), 7);
    while !queue.is_empty() {
        queue.write_download(&mut writer).await.unwrap();
    }
    assert_eq!(writer.bytes, b"CTRLtargetACK");
    assert_eq!(writer.billed, 6);
    assert_eq!(queue.allocated, 0);
}

#[tokio::test]
async fn failed_download_keeps_successful_prefix_and_does_not_shutdown_queued_tail() {
    let mut queue = Queue::default();
    queue.push(b"abcdef".to_vec(), true).unwrap();
    let mut writer = Writer::default();
    assert_eq!(
        advance_download(&mut queue, &mut writer, true)
            .await
            .unwrap(),
        Some(2)
    );
    writer.failed = true;
    assert!(advance_download(&mut queue, &mut writer, true)
        .await
        .is_err());
    assert_eq!(queue.remaining(), 4);
    assert_eq!(writer.bytes, b"ab");
    assert_eq!(writer.billed, 2);
    assert_eq!(writer.shutdowns, 0);
}

#[tokio::test]
async fn empty_download_only_sends_fin_when_requested() {
    let mut queue = Queue::default();
    let mut writer = Writer::default();
    {
        let mut attempt = Box::pin(advance_download(&mut queue, &mut writer, false));
        assert!(attempt
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
    }
    assert_eq!(writer.shutdowns, 0);
    assert_eq!(
        advance_download(&mut queue, &mut writer, true)
            .await
            .unwrap(),
        None
    );
    assert_eq!(writer.shutdowns, 1);
}
