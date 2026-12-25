use super::*;

#[tokio::test]
async fn unlimited_choice_requires_every_applicable_direction_rate() {
    for multi_user in [false, true] {
        for listener_limited in [false, true] {
            for user_limited in [false, true] {
                let (_registry, mut context) = setup_mode(multi_user);
                let view = Arc::get_mut(&mut context.view).unwrap();
                if listener_limited {
                    view.listener_rates.upload = TcpRateLimiter::new(1.0).unwrap();
                }
                if multi_user && user_limited {
                    view.user_rates.get_mut(&7).unwrap().upload = TcpRateLimiter::new(1.0).unwrap();
                }
                assert_eq!(
                    context.throttle_is_unlimited(true).unwrap(),
                    !listener_limited && (!multi_user || !user_limited)
                );
                assert!(context.throttle_is_unlimited(false).unwrap());
            }
        }
    }
    let (_registry, mut context) = setup_mode(true);
    Arc::get_mut(&mut context.view)
        .unwrap()
        .user_rates
        .remove(&7);
    assert!(matches!(
        context.throttle_is_unlimited(true),
        Err(TransportError::Identity)
    ));
    assert!(matches!(
        context.throttle_is_unlimited(false),
        Err(TransportError::Identity)
    ));
}

#[tokio::test]
async fn unlimited_upload_reuses_the_handshake_allocation_and_keeps_exact_bytes() {
    struct BufferProbe {
        buffer: Option<usize>,
        reads: usize,
    }
    impl Codec for BufferProbe {
        fn receive(&mut self, wire: &[u8], _: AuthTime) -> Result<DecodedTcp, SessionError> {
            let pointer = wire.as_ptr() as usize;
            assert_eq!(*self.buffer.get_or_insert(pointer), pointer);
            self.reads += 1;
            Ok(DecodedTcp {
                control: Vec::new(),
                plaintext: wire.to_vec(),
                user_id: Some(7),
            })
        }
        fn encode(&mut self, bytes: &[u8], _: u32) -> Result<Vec<u8>, SessionError> {
            Ok(bytes.to_vec())
        }
        fn finish(&mut self) -> Result<(), SessionError> {
            Ok(())
        }
    }
    bounded(async {
        let (_registry, context) = setup();
        let (mut client, relay_client) = pair().await;
        let (relay_target, mut target) = pair().await;
        let (mut read, write) = relay_client.into_split();
        let mut write = TcpDownload::handshake(write);
        let mut output = Queue::default();
        let mut codec = BufferProbe {
            buffer: None,
            reads: 0,
        };
        client.write_all(&[1, 127, 0, 0, 1, 0, 80]).await.unwrap();
        let initial = handshake(
            &mut read,
            &mut write,
            &mut output,
            &mut codec,
            context.view.clone(),
            context.services.clone(),
            context.peer,
        )
        .await
        .unwrap();
        assert_eq!(codec.buffer, Some(initial.wire.as_ptr() as usize));
        assert_eq!(initial.wire.len(), STREAM_BUFFER);
        assert!(initial.payload.is_empty());
        assert_eq!(initial.audit, [1, 127, 0, 0, 1, 0, 80]);
        let reads_before_relay = codec.reads;
        let session = initial.context;
        let task = tokio::spawn(async move {
            let result = session
                .guard(tcp::drive(
                    &mut codec,
                    read,
                    write,
                    relay_target,
                    output,
                    tcp::ClientInput {
                        payload: initial.payload,
                        buffer: initial.wire,
                    },
                    &session,
                ))
                .await;
            (result, codec.reads)
        });
        client.write_all(b"first").await.unwrap();
        let mut first = [0; 5];
        target.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"first");
        client.write_all(b"second").await.unwrap();
        client.shutdown().await.unwrap();
        let mut second = Vec::new();
        target.read_to_end(&mut second).await.unwrap();
        assert_eq!(second, b"second");
        target.write_all(b"reply").await.unwrap();
        target.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply");
        let (result, reads) = task.await.unwrap();
        assert!(result.is_ok());
        assert!(reads >= reads_before_relay + 2);
        let counters = context.user.meter.snapshot().unwrap();
        assert_eq!((counters.u, counters.d), (11, 5));
    })
    .await;
}

#[tokio::test]
async fn either_applicable_limit_blocks_only_its_direction_and_cancels_cleanly() {
    bounded(async {
        for multi_user in [false, true] {
            for upload in [false, true] {
                let (_registry, mut context) = setup_mode(multi_user);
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
                assert!(!context.throttle_is_unlimited(upload).unwrap());
                assert!(context.throttle_is_unlimited(!upload).unwrap());
                let (mut client, relay_client) = pair().await;
                let (relay_target, mut target) = pair().await;
                let task = pump(relay_client, relay_target, context.clone(), Vec::new());
                client.write_all(b"upload").await.unwrap();
                target.write_all(b"download").await.unwrap();
                if upload {
                    let mut reply = [0; 8];
                    client.read_exact(&mut reply).await.unwrap();
                    assert_eq!(&reply, b"download");
                    assert!(timeout(Duration::from_millis(30), target.read(&mut [0; 1]))
                        .await
                        .is_err());
                } else {
                    let mut request = [0; 6];
                    target.read_exact(&mut request).await.unwrap();
                    assert_eq!(&request, b"upload");
                    assert!(timeout(Duration::from_millis(30), client.read(&mut [0; 1]))
                        .await
                        .is_err());
                }
                context.view.cancel.cancel();
                assert!(matches!(
                    task.await.unwrap(),
                    Err(error) if matches!(error.root_cause(), TransportError::Cancelled)
                ));
                let counters = context.user.meter.snapshot().unwrap();
                assert_eq!(
                    (counters.u, counters.d),
                    if upload { (0, 8) } else { (6, 0) }
                );
            }
        }
    })
    .await;
}

#[tokio::test]
async fn unlimited_read_still_rejects_changed_identity_before_any_write_or_charge() {
    struct WrongIdentity;
    impl Codec for WrongIdentity {
        fn receive(&mut self, wire: &[u8], _: AuthTime) -> Result<DecodedTcp, SessionError> {
            Ok(DecodedTcp {
                control: b"must-not-write".to_vec(),
                plaintext: wire.to_vec(),
                user_id: Some(8),
            })
        }
        fn encode(&mut self, bytes: &[u8], _: u32) -> Result<Vec<u8>, SessionError> {
            Ok(bytes.to_vec())
        }
        fn finish(&mut self) -> Result<(), SessionError> {
            Ok(())
        }
    }
    bounded(async {
        let (_registry, context) = setup();
        let (mut client, relay_client) = pair().await;
        let (relay_target, mut target) = pair().await;
        let session = context.clone();
        let task = tokio::spawn(async move {
            let (read, write) = relay_client.into_split();
            let mut write = TcpDownload::handshake(write);
            write.bind_authenticated(&session.account)?;
            session
                .guard(tcp::drive(
                    &mut WrongIdentity,
                    read,
                    write,
                    relay_target,
                    Queue::default(),
                    tcp::ClientInput {
                        payload: Vec::new(),
                        buffer: vec![0; STREAM_BUFFER],
                    },
                    &session,
                ))
                .await
        });
        client.write_all(b"invalid-owner").await.unwrap();
        assert!(matches!(task.await.unwrap(), Err(TransportError::Identity)));
        assert_eq!(target.read(&mut [0; 1]).await.unwrap(), 0);
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        let counters = context.user.meter.snapshot().unwrap();
        assert_eq!((counters.u, counters.d), (0, 0));
    })
    .await;
}

#[tokio::test]
async fn unlimited_decode_cannot_forward_after_account_or_listener_revocation() {
    struct StopsOnRead {
        registry: AccountRegistry,
        cancel: CancellationToken,
        retire: bool,
        reads: Arc<AtomicUsize>,
    }
    impl Codec for StopsOnRead {
        fn receive(&mut self, wire: &[u8], _: AuthTime) -> Result<DecodedTcp, SessionError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if self.retire {
                self.registry.retire_all().unwrap();
            } else {
                self.cancel.cancel();
            }
            Ok(DecodedTcp {
                control: b"must-not-write".to_vec(),
                plaintext: wire.to_vec(),
                user_id: Some(7),
            })
        }
        fn encode(&mut self, bytes: &[u8], _: u32) -> Result<Vec<u8>, SessionError> {
            Ok(bytes.to_vec())
        }
        fn finish(&mut self) -> Result<(), SessionError> {
            Ok(())
        }
    }
    bounded(async {
        for retire in [false, true] {
            let (registry, context) = setup();
            let (mut client, relay_client) = pair().await;
            let (relay_target, mut target) = pair().await;
            let reads = Arc::new(AtomicUsize::new(0));
            let mut codec = StopsOnRead {
                registry,
                cancel: context.view.cancel.clone(),
                retire,
                reads: reads.clone(),
            };
            let session = context.clone();
            let task = tokio::spawn(async move {
                let (read, write) = relay_client.into_split();
                let mut write = TcpDownload::handshake(write);
                write.bind_authenticated(&session.account)?;
                session
                    .guard(tcp::drive(
                        &mut codec,
                        read,
                        write,
                        relay_target,
                        Queue::default(),
                        tcp::ClientInput {
                            payload: Vec::new(),
                            buffer: vec![0; STREAM_BUFFER],
                        },
                        &session,
                    ))
                    .await
            });
            client.write_all(b"revoked-upload").await.unwrap();
            assert!(matches!(
                task.await.unwrap(),
                Err(error) if matches!(error.root_cause(), TransportError::Cancelled)
            ));
            assert_eq!(reads.load(Ordering::SeqCst), 1);
            assert_eq!(target.read(&mut [0; 1]).await.unwrap(), 0);
            assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
            let counters = context.user.meter.snapshot().unwrap();
            assert_eq!((counters.u, counters.d), (0, 0));
        }
    })
    .await;
}
