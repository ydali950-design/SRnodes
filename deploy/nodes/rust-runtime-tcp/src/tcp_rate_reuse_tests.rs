use super::*;

struct BufferProbe {
    upload_pointer: usize,
    download_pointer: Option<usize>,
    upload_reads: usize,
    download_reads: usize,
}

impl Codec for BufferProbe {
    fn receive(&mut self, bytes: &[u8], _: AuthTime) -> Result<DecodedTcp, SessionError> {
        assert_eq!(bytes.as_ptr() as usize, self.upload_pointer);
        self.upload_reads += 1;
        Ok(DecodedTcp {
            control: Vec::new(),
            plaintext: bytes.to_vec(),
            user_id: Some(7),
        })
    }

    fn encode(&mut self, bytes: &[u8], _: u32) -> Result<Vec<u8>, SessionError> {
        let pointer = bytes.as_ptr() as usize;
        assert_eq!(*self.download_pointer.get_or_insert(pointer), pointer);
        self.download_reads += 1;
        Ok(bytes.to_vec())
    }

    fn finish(&mut self) -> Result<(), SessionError> {
        Ok(())
    }
}

#[tokio::test]
async fn limited_relay_reuses_both_buffers_and_keeps_half_close_and_exact_bytes() {
    bounded(async {
        for multi_user in [false, true] {
            for target_first in [false, true] {
                let (_registry, mut context) = setup_mode(multi_user);
                let view = Arc::get_mut(&mut context.view).unwrap();
                view.listener_rates.upload = TcpRateLimiter::new(1_000_000_000.0).unwrap();
                view.listener_rates.download = TcpRateLimiter::new(1_000_000_000.0).unwrap();
                if multi_user {
                    let rates = view.user_rates.get_mut(&7).unwrap();
                    rates.upload = TcpRateLimiter::new(1_000_000_000.0).unwrap();
                    rates.download = TcpRateLimiter::new(1_000_000_000.0).unwrap();
                }
                assert!(!context.throttle_is_unlimited(true).unwrap());
                assert!(!context.throttle_is_unlimited(false).unwrap());
                let (mut client, relay_client) = pair().await;
                let (relay_target, mut target) = pair().await;
                let buffer = vec![0; STREAM_BUFFER];
                let mut codec = BufferProbe {
                    upload_pointer: buffer.as_ptr() as usize,
                    download_pointer: None,
                    upload_reads: 0,
                    download_reads: 0,
                };
                let session = context.clone();
                let initial = b"initial".to_vec();
                let initial_size = initial.len();
                let task = tokio::spawn(async move {
                    let (read, write) = relay_client.into_split();
                    let mut write = TcpDownload::handshake(write);
                    write.bind_authenticated(&session.account).unwrap();
                    let result = session
                        .guard(tcp::drive(
                            &mut codec,
                            read,
                            write,
                            relay_target,
                            Queue::default(),
                            tcp::ClientInput {
                                payload: initial,
                                buffer,
                            },
                            &session,
                            jz_runtime_transport::TcpProbe::default(),
                        ))
                        .await;
                    (result, codec)
                });
                let mut first = vec![0; initial_size];
                target.read_exact(&mut first).await.unwrap();
                assert_eq!(first, b"initial");
                let mut upload_total = initial_size;
                let mut download_total = 0;
                for (index, size) in [4096, 1024, 8192].into_iter().enumerate() {
                    let upload = vec![0x21 + index as u8; size];
                    client.write_all(&upload).await.unwrap();
                    let mut received = vec![0; upload.len()];
                    target.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, upload);
                    upload_total += size;

                    let download = vec![0x51 + index as u8; size / 2 + 7];
                    target.write_all(&download).await.unwrap();
                    let mut received = vec![0; download.len()];
                    client.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, download);
                    download_total += download.len();
                }
                let mut tail = Vec::new();
                if target_first {
                    target.shutdown().await.unwrap();
                    assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
                    client.write_all(b"after-fin").await.unwrap();
                    client.shutdown().await.unwrap();
                    target.read_to_end(&mut tail).await.unwrap();
                    upload_total += tail.len();
                } else {
                    client.shutdown().await.unwrap();
                    assert_eq!(target.read(&mut [0; 1]).await.unwrap(), 0);
                    target.write_all(b"after-fin").await.unwrap();
                    target.shutdown().await.unwrap();
                    client.read_to_end(&mut tail).await.unwrap();
                    download_total += tail.len();
                }
                assert_eq!(tail, b"after-fin");
                let (result, codec) = task.await.unwrap();
                assert!(result.is_ok());
                assert!(codec.upload_reads >= if target_first { 4 } else { 3 });
                assert!(codec.download_reads >= if target_first { 3 } else { 4 });
                let counters = context.user.meter.snapshot().unwrap();
                assert_eq!(
                    (counters.u, counters.d),
                    (upload_total as u64, download_total as u64)
                );
            }
        }
    })
    .await;
}

#[tokio::test]
async fn inline_composite_throttle_does_not_reserve_listener_again_on_repoll() {
    let (_registry, mut context) = setup_mode(true);
    let view = Arc::get_mut(&mut context.view).unwrap();
    view.listener_rates.upload = TcpRateLimiter::new(100.0).unwrap();
    view.user_rates.get_mut(&7).unwrap().upload = TcpRateLimiter::new(1.0).unwrap();
    tokio::time::pause();
    view.user_rates[&7]
        .upload
        .wait_for(2, &view.cancel)
        .await
        .unwrap();
    let pending = Some(context.throttle(200, true));
    tokio::pin!(pending);
    let probe = jz_runtime_transport::TcpProbe::default();
    for _ in 0..20 {
        let poll = tcp::rate_wait::wait(pending.as_mut(), &probe, true);
        tokio::pin!(poll);
        assert!(poll
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
    }
    tokio::time::advance(Duration::from_millis(1100)).await;
    tcp::rate_wait::wait(pending.as_mut(), &probe, true)
        .await
        .unwrap();
    pending.set(None);
    timeout(
        Duration::from_millis(1),
        context
            .view
            .listener_rates
            .upload
            .wait_for(1, &context.view.cancel),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(context.user.meter.snapshot().unwrap().u, 0);
}

fn read_count(context: &SessionContext, key: &str) -> Option<u64> {
    context
        .services
        .tcp_diagnostics
        .take()
        .iter()
        .find_map(|line| {
            if !line.starts_with("event=tcp_session ") {
                return None;
            }
            line.split_ascii_whitespace().find_map(|part| {
                let (name, value) = part.split_once('=')?;
                (name == key).then(|| value.parse().unwrap())
            })
        })
}

async fn wait_for_read(context: &SessionContext, key: &str, expected: u64) {
    timeout(Duration::from_secs(2), async {
        loop {
            if read_count(context, key).is_some_and(|value| value >= expected) {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pending_block_is_not_overwritten_and_other_direction_survives_until_cancellation() {
    bounded(async {
        for multi_user in [false, true] {
            for upload in [false, true] {
                for retire in [false, true] {
                    let (mut registry, mut context) = setup_mode(multi_user);
                    let view = Arc::get_mut(&mut context.view).unwrap();
                    let rates = if multi_user {
                        view.user_rates.get_mut(&7).unwrap()
                    } else {
                        &mut view.listener_rates
                    };
                    let limiter = if upload {
                        &mut rates.upload
                    } else {
                        &mut rates.download
                    };
                    *limiter = TcpRateLimiter::new(f64::MIN_POSITIVE).unwrap();
                    limiter.wait_for(1, &view.cancel).await.unwrap();
                    context.services.tcp_diagnostics.start();
                    let (mut client, relay_client) = pair().await;
                    let (relay_target, mut target) = pair().await;
                    let task = pump(relay_client, relay_target, context.clone(), Vec::new());
                    let key = if upload {
                        "client_read_bytes"
                    } else {
                        "target_read_bytes"
                    };
                    if upload {
                        client.write_all(b"held").await.unwrap();
                    } else {
                        target.write_all(b"held").await.unwrap();
                    }
                    wait_for_read(&context, key, 4).await;
                    if upload {
                        client.write_all(b"must-not-overwrite").await.unwrap();
                        target.write_all(b"free").await.unwrap();
                        let mut reply = [0; 4];
                        client.read_exact(&mut reply).await.unwrap();
                        assert_eq!(&reply, b"free");
                    } else {
                        target.write_all(b"must-not-overwrite").await.unwrap();
                        client.write_all(b"free").await.unwrap();
                        let mut request = [0; 4];
                        target.read_exact(&mut request).await.unwrap();
                        assert_eq!(&request, b"free");
                    }
                    for _ in 0..20 {
                        tokio::task::yield_now().await;
                    }
                    assert_eq!(read_count(&context, key), Some(4));
                    if retire {
                        registry.retire_all().unwrap();
                    } else {
                        context.view.cancel.cancel();
                    }
                    assert!(matches!(task.await.unwrap(), Err(error)
                        if matches!(error.root_cause(), TransportError::Cancelled)));
                    let mut remaining = Vec::new();
                    if upload {
                        target.read_to_end(&mut remaining).await.unwrap();
                    } else {
                        client.read_to_end(&mut remaining).await.unwrap();
                    }
                    assert!(remaining.is_empty());
                    let counters = context.user.meter.snapshot().unwrap();
                    assert_eq!(
                        (counters.u, counters.d),
                        if upload { (0, 4) } else { (4, 0) }
                    );
                }
            }
        }
    })
    .await;
}

#[tokio::test]
async fn initial_payload_is_not_throttled_a_second_time() {
    bounded(async {
        let (_registry, mut context) = setup();
        let view = Arc::get_mut(&mut context.view).unwrap();
        view.listener_rates.upload = TcpRateLimiter::new(f64::MIN_POSITIVE).unwrap();
        view.listener_rates
            .upload
            .wait_for(1, &view.cancel)
            .await
            .unwrap();
        let (mut client, relay_client) = pair().await;
        let (relay_target, mut target) = pair().await;
        let initial = b"already-throttled".to_vec();
        let task = pump(relay_client, relay_target, context.clone(), initial.clone());
        let mut received = vec![0; initial.len()];
        target.read_exact(&mut received).await.unwrap();
        assert_eq!(received, initial);
        client.write_all(b"new").await.unwrap();
        assert!(timeout(Duration::from_millis(30), target.read(&mut [0; 1]))
            .await
            .is_err());
        context.view.cancel.cancel();
        assert!(matches!(task.await.unwrap(), Err(error)
            if matches!(error.root_cause(), TransportError::Cancelled)));
        assert_eq!(
            context.user.meter.snapshot().unwrap().u,
            initial.len() as u64
        );
    })
    .await;
}

#[tokio::test]
async fn pending_rate_timer_alone_wakes_each_direction_without_more_socket_traffic() {
    bounded(async {
        for upload in [false, true] {
            let (_registry, mut context) = setup();
            let (mut client, relay_client) = pair().await;
            let (relay_target, mut target) = pair().await;
            let view = Arc::get_mut(&mut context.view).unwrap();
            let limiter = if upload {
                &mut view.listener_rates.upload
            } else {
                &mut view.listener_rates.download
            };
            *limiter = TcpRateLimiter::new(100.0).unwrap();
            // The previous reservation leaves two seconds of debt. The next
            // block must really wait, rather than take the first-block burst.
            limiter.wait_for(300, &view.cancel).await.unwrap();
            context.services.tcp_diagnostics.start();
            let deadline = Instant::now() + Duration::from_secs(5);
            let task = pump(relay_client, relay_target, context.clone(), Vec::new());
            let (sender, receiver) = if upload {
                (&mut client, &mut target)
            } else {
                (&mut target, &mut client)
            };
            tokio::time::timeout_at(deadline, async {
                sender.write_all(b"held").await.unwrap();
                wait_for_read(
                    &context,
                    if upload {
                        "client_read_bytes"
                    } else {
                        "target_read_bytes"
                    },
                    4,
                )
                .await;
                assert!(
                    timeout(Duration::from_millis(50), receiver.read(&mut [0; 1]))
                        .await
                        .is_err()
                );
                // No peer writes, shutdowns, cancellation or manual polling
                // occurs here. Only the stored throttle's timer can resume it.
                let mut received = [0; 4];
                receiver.read_exact(&mut received).await.unwrap();
                assert_eq!(&received, b"held");
                assert!(read_count(
                    &context,
                    if upload {
                        "upload_rate_pending_ms"
                    } else {
                        "download_rate_pending_ms"
                    }
                )
                .is_some_and(|elapsed| elapsed >= 50));
                context.view.cancel.cancel();
                assert!(matches!(task.await.unwrap(), Err(error)
                    if matches!(error.root_cause(), TransportError::Cancelled)));
            })
            .await
            .expect("rate timer did not resume forwarding before the absolute deadline");
            let counters = context.user.meter.snapshot().unwrap();
            assert_eq!(
                (counters.u, counters.d),
                if upload { (4, 0) } else { (0, 4) }
            );
        }
    })
    .await;
}
