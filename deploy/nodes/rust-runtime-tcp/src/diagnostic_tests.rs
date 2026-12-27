use super::*;
use jz_runtime_transport::{ConnectionOutcome, TCP_IDLE_TIMEOUT};

#[tokio::test]
async fn partial_obfs_input_eof_still_requires_complete_records() {
    bounded(async {
        let (_registry, context) = setup();
        let (mut client, server) = pair().await;
        client.write_all(&[0x16]).await.unwrap();
        client.shutdown().await.unwrap();
        let error = run_connection(
            server,
            context.peer,
            context.view.clone(),
            context.services.clone(),
            Arc::new(NoDatagrams),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            error.root_cause(),
            TransportError::Codec(SessionError::Obfs(_))
        ));
        assert_eq!(
            error.to_string(),
            "runtime_session_obfs:obfs_input_truncated"
        );
        assert_eq!(error.location().unwrap().0, ConnectionStage::Handshake);
        assert_eq!(error.outcome(), ConnectionOutcome::Failure);
        let counters = context.user.meter.snapshot().unwrap();
        assert_eq!((counters.u, counters.d), (0, 0));
        assert!(context.services.events.capture().unwrap().alive.is_empty());
    })
    .await;
}

#[tokio::test]
async fn accepted_proxy_header_then_zero_ssr_input_is_an_empty_close() {
    bounded(async {
        let (_registry, mut context) = setup();
        Arc::get_mut(&mut context.services).unwrap().proxy_protocol =
            jz_runtime_transport::ProxyProtocolMode::Required;
        let (mut client, server) = pair().await;
        client
            .write_all(b"PROXY TCP4 198.51.100.7 127.0.0.1 42007 31007\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let error = run_connection(
            server,
            context.peer,
            context.view.clone(),
            context.services.clone(),
            Arc::new(NoDatagrams),
        )
        .await
        .unwrap_err();
        assert!(matches!(error.root_cause(), TransportError::EmptyInput));
        assert_eq!(error.location().unwrap().0, ConnectionStage::Handshake);
        assert_eq!(error.outcome(), ConnectionOutcome::Closed);
        let counters = context.user.meter.snapshot().unwrap();
        assert_eq!((counters.u, counters.d), (0, 0));
        assert!(context.services.events.capture().unwrap().alive.is_empty());
    })
    .await;
}

#[tokio::test]
async fn handshake_cancellation_reports_its_own_elapsed_time() {
    let (_registry, context) = setup();
    let (_client, server) = pair().await;
    tokio::time::pause();
    let task = tokio::spawn(run_connection(
        server,
        context.peer,
        context.view.clone(),
        context.services.clone(),
        Arc::new(NoDatagrams),
    ));
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(75)).await;
    context.view.cancel.cancel();
    let error = task.await.unwrap().unwrap_err();
    assert!(matches!(error.root_cause(), TransportError::Cancelled));
    assert_eq!(error.location(), Some((ConnectionStage::Handshake, 75)));
    assert_eq!(error.outcome(), ConnectionOutcome::Cancelled);
}

#[tokio::test]
async fn target_connection_failure_does_not_include_earlier_phase_time() {
    let (_registry, context) = setup();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::time::resume();
    let started = Instant::now();
    let error = connect(&context, vec![address]).await.unwrap_err();
    let (stage, elapsed_ms) = error.location().unwrap();
    assert_eq!(stage, ConnectionStage::TargetConnect);
    assert!(matches!(error.root_cause(), TransportError::Io(_)));
    assert!(u128::from(elapsed_ms) <= started.elapsed().as_millis());
    assert!(elapsed_ms < 30_000);
    assert_eq!(context.user.meter.snapshot().unwrap().u, 0);
}

#[tokio::test]
async fn control_write_failure_while_waiting_for_dns_keeps_the_write_stage() {
    bounded(async {
        let (_registry, context) = setup();
        let (_client, server) = pair().await;
        let (_read, write) = server.into_split();
        let mut writer = TcpDownload::handshake(write);
        writer.bind_authenticated(&context.account).unwrap();
        writer.shutdown().await.unwrap();
        let mut output = Queue::default();
        output.push(b"control".to_vec(), false).unwrap();
        let error = located(
            ConnectionStage::TargetDns,
            context.guard(while_writing(
                std::future::pending::<Result<(), TransportError>>(),
                &mut output,
                &mut writer,
                Some(&context),
            )),
        )
        .await
        .unwrap_err();
        assert_eq!(error.location().unwrap().0, ConnectionStage::TcpRelay);
        assert!(matches!(
            error.root_cause(),
            TransportError::Io(std::io::ErrorKind::BrokenPipe)
        ));
        assert_eq!(context.user.meter.snapshot().unwrap().d, 0);
    })
    .await;
}

#[tokio::test]
async fn tcp_idle_duration_restarts_after_actual_socket_progress() {
    let (_registry, context) = setup();
    let (mut client, relay_client) = pair().await;
    let (relay_target, target) = pair().await;
    tokio::time::pause();
    let task = pump(relay_client, relay_target, context, Vec::new());
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(37)).await;
    client.write_all(b"x").await.unwrap();
    // Keep the test runnable while waiting for OS I/O; paused Tokio time must
    // not auto-advance to the idle deadline while a real socket becomes ready.
    let mut received = false;
    for _ in 0..10_000 {
        match target.try_read(&mut [0; 1]) {
            Ok(1) => {
                received = true;
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                tokio::task::yield_now().await;
            }
            other => panic!("unexpected target read: {other:?}"),
        }
    }
    assert!(received);
    tokio::time::advance(TCP_IDLE_TIMEOUT - Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    tokio::time::advance(Duration::from_millis(1001)).await;
    let error = task.await.unwrap().unwrap_err();
    assert!(matches!(error.root_cause(), TransportError::Timeout));
    let (stage, elapsed_ms) = error.location().unwrap();
    assert_eq!(stage, ConnectionStage::TcpIdle);
    assert!((120_000..=120_001).contains(&elapsed_ms));
}

#[tokio::test]
async fn udp_carrier_idle_duration_restarts_after_actual_socket_progress() {
    let (_registry, context) = setup();
    let (mut client, relay_client) = pair().await;
    let (channel, mut requests, _responses) = datagram_channel();
    tokio::time::pause();
    let task = pump_datagrams(relay_client, context, channel);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(37)).await;
    let frame =
        header::encode_udp_over_tcp_response("127.0.0.1:5300".parse().unwrap(), b"x").unwrap();
    client.write_all(&frame).await.unwrap();
    let mut received = false;
    for _ in 0..10_000 {
        match requests.try_recv() {
            Ok(request) => {
                assert_eq!(request.payload, b"x");
                received = true;
                break;
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                tokio::task::yield_now().await;
            }
            Err(error) => panic!("unexpected request channel error: {error:?}"),
        }
    }
    assert!(received);
    tokio::time::advance(TCP_IDLE_TIMEOUT - Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    tokio::time::advance(Duration::from_millis(1001)).await;
    let error = task.await.unwrap().unwrap_err();
    assert!(matches!(error.root_cause(), TransportError::Timeout));
    let (stage, elapsed_ms) = error.location().unwrap();
    assert_eq!(stage, ConnectionStage::UdpIdle);
    assert!((120_000..=120_001).contains(&elapsed_ms));
}

#[tokio::test]
async fn actual_dns_failure_is_located_at_target_dns_after_a_query_was_received() {
    let (_registry, mut context) = setup();
    // Reserve both transports at one loopback endpoint. UDP queries and TCP
    // fallback can reach only this fixture; neither transport sends a reply.
    let dns_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dns_address = dns_tcp.local_addr().unwrap();
    let dns_udp = tokio::net::UdpSocket::bind(dns_address).await.unwrap();
    Arc::get_mut(&mut context.services).unwrap().resolver =
        DnsResolver::with_server_addresses_and_ipv6([dns_address; 2], false).unwrap();
    let queries = Arc::new(AtomicUsize::new(0));
    let fixture_queries = queries.clone();
    let stop = CancellationToken::new();
    let fixture_stop = stop.clone();
    let fixture = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        let mut connections = Vec::new();
        loop {
            tokio::select! {
                biased;
                _ = fixture_stop.cancelled() => break,
                result = dns_udp.recv_from(&mut buffer) => {
                    let (length, peer) = result.unwrap();
                    assert!(length > 0);
                    assert!(peer.ip().is_loopback());
                    fixture_queries.fetch_add(1, Ordering::SeqCst);
                }
                result = dns_tcp.accept() => {
                    let (stream, peer) = result.unwrap();
                    assert!(peer.ip().is_loopback());
                    connections.push(stream);
                }
            }
        }
    });
    let (_client, server) = pair().await;
    let (_read, write) = server.into_split();
    let mut writer = TcpDownload::handshake(write);
    writer.bind_authenticated(&context.account).unwrap();
    let mut output = Queue::default();
    let target = TargetHeader {
        // Hickory answers .invalid locally; reuse the net fixture's queryable
        // domain so this test reaches the loopback DNS fault.
        address: header::TargetAddress::Domain("dns-fixture.example".into()),
        port: 443,
        connect_type: ConnectType::Tcp,
    };
    let started = Instant::now();
    // Match production ordered DNS + guard + control writes. Both families,
    // admission and connect share the ten-second target deadline.
    let outcome = timeout(
        Duration::from_secs(12),
        located(
            ConnectionStage::TargetConnect,
            context.guard(while_writing(
                connect::target(&context, &target),
                &mut output,
                &mut writer,
                Some(&context),
            )),
        ),
    )
    .await;
    let elapsed = started.elapsed();
    stop.cancel();
    fixture.await.unwrap();
    let error = outcome
        .expect("resolver exceeded the fixed target deadline")
        .unwrap_err();
    assert!(
        queries.load(Ordering::SeqCst) > 0,
        "DNS fault was not reached"
    );
    let (stage, elapsed_ms) = error.location().unwrap();
    assert_eq!(stage, ConnectionStage::TargetDns);
    assert!(u128::from(elapsed_ms) <= elapsed.as_millis());
    match error.root_cause() {
        TransportError::Network(jz_runtime_net::RuntimeNetError::DnsFailed) => {
            assert!(elapsed_ms >= 2_000);
        }
        TransportError::Network(jz_runtime_net::RuntimeNetError::Timeout) => {
            assert!(elapsed_ms >= 5_000);
        }
        TransportError::Timeout => {
            assert!(elapsed_ms >= 10_000);
        }
        other => panic!("unexpected DNS failure: {other:?}"),
    }
    assert_eq!(error.outcome(), ConnectionOutcome::Failure);
    let counters = context.user.meter.snapshot().unwrap();
    assert_eq!((counters.u, counters.d), (0, 0));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn saturated_loopback_accept_queue_reaches_the_real_connect_deadline() {
    timeout(CONNECT_TIMEOUT + Duration::from_secs(5), async {
        let (_registry, context) = setup();
        let listener = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        listener
            .bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
            .unwrap();
        listener.listen(1).unwrap();
        let address = listener.local_addr().unwrap().as_socket().unwrap();
        // Linux's full check is ack_backlog > max_ack_backlog: with backlog=1,
        // retain two completed connections and never accept either one.
        // Verified against Linux v6.6 include/net/sock.h:sk_acceptq_is_full and
        // net/ipv4/tcp_input.c:tcp_conn_request (a full queue drops new SYNs).
        let mut occupied = Vec::new();
        for _ in 0..2 {
            occupied.push(
                timeout(Duration::from_secs(1), TcpStream::connect(address))
                    .await
                    .expect("loopback backlog fixture did not establish its fill connections")
                    .unwrap(),
            );
        }
        // Prove the fault condition before exercising the production timeout;
        // unexpected kernel behavior fails the fixture, never counts as a pass.
        assert!(
            timeout(Duration::from_millis(250), TcpStream::connect(address))
                .await
                .is_err(),
            "loopback accept queue did not block a new connection"
        );
        let started = Instant::now();
        let error = connect(&context, vec![address]).await.unwrap_err();
        let (stage, elapsed_ms) = error.location().unwrap();
        assert_eq!(stage, ConnectionStage::TargetConnect);
        assert!(matches!(error.root_cause(), TransportError::Timeout));
        assert!(u128::from(elapsed_ms) >= CONNECT_TIMEOUT.as_millis());
        assert!(u128::from(elapsed_ms) <= started.elapsed().as_millis());
        assert_eq!(error.outcome(), ConnectionOutcome::Failure);
        let counters = context.user.meter.snapshot().unwrap();
        assert_eq!((counters.u, counters.d), (0, 0));
        drop(occupied);
        drop(listener);
    })
    .await
    .expect("bounded loopback connect-timeout fixture");
}
