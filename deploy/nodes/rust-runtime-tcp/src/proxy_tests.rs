use super::*;

#[tokio::test]
async fn proxy_header_never_authenticates_a_user_or_creates_billing() {
    let (_registry, mut context) = setup();
    Arc::get_mut(&mut context.services).unwrap().proxy_protocol = true;
    let (mut client, server) = pair().await;
    let transport_peer = server.peer_addr().unwrap();
    let task = tokio::spawn(run_connection(
        server,
        transport_peer,
        context.view.clone(),
        context.services.clone(),
        Arc::new(NoDatagrams),
    ));
    client
        .write_all(b"PROXY TCP4 198.51.100.7 127.0.0.1 42007 31007\r\ninvalid SSR handshake")
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    assert!(timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    let counters = context.user.meter.snapshot().unwrap();
    assert_eq!((counters.u, counters.d), (0, 0));
    assert!(context.services.events.capture().unwrap().alive.is_empty());
}

#[tokio::test]
async fn proxy_header_read_obeys_listener_cancellation() {
    let (_registry, mut context) = setup();
    Arc::get_mut(&mut context.services).unwrap().proxy_protocol = true;
    let (mut client, server) = pair().await;
    let transport_peer = server.peer_addr().unwrap();
    let task = tokio::spawn(run_connection(
        server,
        transport_peer,
        context.view.clone(),
        context.services.clone(),
        Arc::new(NoDatagrams),
    ));
    client.write_all(b"PRO").await.unwrap();
    tokio::task::yield_now().await;
    context.view.cancel.cancel();
    let error = timeout(Duration::from_millis(250), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error.location().unwrap().0, ConnectionStage::ProxyHeader);
    assert_eq!(
        error.outcome(),
        jz_runtime_transport::ConnectionOutcome::Cancelled
    );
    assert_eq!(context.user.meter.snapshot().unwrap().u, 0);
    assert!(context.services.events.capture().unwrap().alive.is_empty());
}
