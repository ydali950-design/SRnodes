use super::*;
use crate::tests::{diagnostic_lines, diagnostic_totals};
use std::net::SocketAddr;

fn key(address: SocketAddr) -> AssociationKey {
    AssociationKey {
        address: AssociationAddress::Ip(address.ip()),
        port: address.port(),
    }
}

#[tokio::test]
async fn late_completed_association_cannot_remove_its_same_target_replacement() {
    let target = key("127.0.0.1:43001".parse().unwrap());
    let (old_sender, old_receiver) = mpsc::channel(1);
    let finished = FinishedAssociation {
        target: target.clone(),
        requests: old_sender.downgrade(),
    };
    let mut associations = BTreeMap::from([(
        target.clone(),
        Association {
            requests: old_sender.clone(),
        },
    )]);
    let (ended, ending) = tokio::sync::oneshot::channel();
    let (release, waiting) = tokio::sync::oneshot::channel();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        drop(old_receiver);
        ended.send(()).unwrap();
        waiting.await.unwrap();
        finished
    });
    ending.await.unwrap();
    assert!(old_sender.is_closed());
    let (replacement, receiver) = mpsc::channel(1);
    let replacement_done = FinishedAssociation {
        target: target.clone(),
        requests: replacement.downgrade(),
    };
    associations.insert(
        target.clone(),
        Association {
            requests: replacement.clone(),
        },
    );
    // Even a replacement that also ends before the old notification is handled
    // must be cleaned only by its own completion, not by matching the key alone.
    drop(receiver);
    release.send(()).unwrap();
    remove_finished(&mut associations, tasks.join_next().await.unwrap().unwrap());
    assert!(associations[&target].requests.same_channel(&replacement));
    remove_finished(&mut associations, replacement_done);
    assert!(associations.is_empty());
}

#[tokio::test]
async fn concurrent_completion_drain_reclaims_history_and_keeps_the_live_target() {
    let mut associations = BTreeMap::new();
    let mut tasks = JoinSet::new();
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(65));
    for port in 43001..43065 {
        let target = key(SocketAddr::from(([127, 0, 0, 1], port)));
        let (sender, receiver) = mpsc::channel(1);
        let finished = FinishedAssociation {
            target: target.clone(),
            requests: sender.downgrade(),
        };
        associations.insert(target, Association { requests: sender });
        let barrier = barrier.clone();
        tasks.spawn(async move {
            barrier.wait().await;
            drop(receiver);
            finished
        });
    }
    let live = key(SocketAddr::from(([127, 0, 0, 1], 44000)));
    let (sender, receiver) = mpsc::channel(1);
    associations.insert(live.clone(), Association { requests: sender });
    barrier.wait().await;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !tasks.is_empty() {
            tokio::task::yield_now().await;
            drain_finished(&mut associations, &mut tasks).unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(associations.len(), 1);
    assert!(!associations[&live].requests.is_closed());
    drop(receiver);
}

#[test]
fn association_keys_preserve_original_address_kind_spelling_and_port() {
    use jz_node_config::header::ConnectType;

    let headers = [
        (TargetAddress::Ip("127.0.0.1".parse().unwrap()), 53),
        (TargetAddress::Domain("127.0.0.1".into()), 53),
        (TargetAddress::Domain("Host.fixture.test".into()), 53),
        (TargetAddress::Domain("host.fixture.test".into()), 53),
        (TargetAddress::Domain("Host.fixture.test.".into()), 53),
        (TargetAddress::Domain("Host.fixture.test".into()), 54),
    ];
    let keys: std::collections::BTreeSet<_> = headers
        .into_iter()
        .map(|(address, port)| {
            AssociationKey::from(&TargetHeader {
                address,
                port,
                connect_type: ConnectType::Tcp,
            })
        })
        .collect();
    assert_eq!(keys.len(), 6);
}

#[tokio::test]
async fn pending_target_queue_and_slot_are_bounded_before_dns_worker_runs() {
    use crate::tests::Fixture;
    use jz_node_config::header::ConnectType;

    let fixture = Fixture::new(false, 1);
    let session = fixture.session(7);
    let cancel = CancellationToken::new();
    let children = cancel.child_token();
    let (responses, _receiver) = mpsc::channel(DATAGRAM_QUEUE);
    let (activity, _activity_rx) = watch::channel(Instant::now());
    let mut associations = BTreeMap::new();
    let mut tasks = JoinSet::new();
    let request = UdpDatagram {
        header: TargetHeader {
            address: TargetAddress::Domain("bounded.fixture.test.".into()),
            port: 53,
            connect_type: ConnectType::Tcp,
        },
        payload: b"queued".to_vec(),
    };
    // All calls are synchronous on this current-thread executor. The target
    // worker cannot poll DNS or consume its first queued packet between them.
    for _ in 0..DATAGRAM_QUEUE {
        route_request(
            &session,
            &cancel,
            &children,
            request.clone(),
            &responses,
            &activity,
            &mut associations,
            &mut tasks,
        )
        .unwrap();
    }
    assert!(matches!(
        route_request(
            &session,
            &cancel,
            &children,
            request,
            &responses,
            &activity,
            &mut associations,
            &mut tasks,
        ),
        Err(TransportError::Limit)
    ));
    assert_eq!(associations.len(), 1);
    assert_eq!(tasks.len(), 1);
    assert_eq!(fixture.services.udp_slots.available_permits(), 0);
    let lines = diagnostic_lines(&fixture);
    assert_eq!(
        diagnostic_totals(&lines, "target_queue", "dropped", Some("queue_full")),
        (1, 6)
    );
    cancel.cancel();
    while let Some(result) = tasks.join_next().await {
        remove_finished(&mut associations, result.unwrap());
    }
    assert!(associations.is_empty());
    assert_eq!(fixture.services.udp_slots.available_permits(), 1);
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
    let lines = diagnostic_lines(&fixture);
    let first = diagnostic_totals(&lines, "target_select", "cancelled", Some("cancelled"));
    let queued = diagnostic_totals(&lines, "target_queue", "cancelled", Some("cancelled"));
    assert_eq!(
        (first.0 + queued.0, first.1 + queued.1),
        (DATAGRAM_QUEUE as u128, (DATAGRAM_QUEUE * 6) as u128)
    );
    assert!(lines.iter().all(|line| !line.contains("outcome=dropped")));
    fixture.finish().await;
}

#[tokio::test]
async fn failed_established_send_drops_its_queue_without_migration_or_replay() {
    use crate::tests::Fixture;
    use jz_node_config::header::ConnectType;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    let fixture = Fixture::new(false, 1);
    let session = fixture.session(7);
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let children = cancel.child_token();
    let (responses, _receiver) = mpsc::channel(DATAGRAM_QUEUE);
    let (activity, _activity_rx) = watch::channel(Instant::now());
    let mut associations = BTreeMap::new();
    let mut tasks = JoinSet::new();
    let request = |payload: Vec<u8>| UdpDatagram {
        header: TargetHeader {
            address: TargetAddress::Ip(address.ip()),
            port: address.port(),
            connect_type: ConnectType::Tcp,
        },
        payload,
    };
    route_request(
        &session,
        &cancel,
        &children,
        request(b"before".to_vec()),
        &responses,
        &activity,
        &mut associations,
        &mut tasks,
    )
    .unwrap();
    let mut buffer = [0; 64];
    let (length, _) = tokio::time::timeout(Duration::from_secs(5), target.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..length], b"before");
    // This IPv4 payload is too large for UDP. Queue its successor before the
    // worker can process either one, proving an accepted queue is not replayed.
    for payload in [vec![0x5a; MAX_UDP_FRAME], b"queued-after-failure".to_vec()] {
        route_request(
            &session,
            &cancel,
            &children,
            request(payload),
            &responses,
            &activity,
            &mut associations,
            &mut tasks,
        )
        .unwrap();
    }
    let finished = tokio::time::timeout(Duration::from_secs(5), tasks.join_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    remove_finished(&mut associations, finished);
    assert!(associations.is_empty());
    assert_eq!(fixture.services.udp_slots.available_permits(), 1);
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 6);
    let lines = diagnostic_lines(&fixture);
    assert_eq!(
        diagnostic_totals(&lines, "target_send", "accepted", Some("none")),
        (1, 6)
    );
    assert_eq!(
        diagnostic_totals(&lines, "target_send", "dropped", None),
        (1, MAX_UDP_FRAME as u128)
    );
    assert_eq!(
        diagnostic_totals(&lines, "target_queue", "dropped", None),
        (1, b"queued-after-failure".len() as u128)
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), target.recv_from(&mut buffer))
            .await
            .is_err()
    );
    fixture.finish().await;
}

#[tokio::test]
async fn cancelled_dispatch_does_not_register_a_late_association() {
    use crate::tests::Fixture;
    use jz_node_config::header::ConnectType;

    let fixture = Fixture::new(false, 1);
    let session = fixture.session(7);
    let cancel = CancellationToken::new();
    let children = cancel.child_token();
    let (responses, _receiver) = mpsc::channel(DATAGRAM_QUEUE);
    let (activity, _activity_rx) = watch::channel(Instant::now());
    let mut associations = BTreeMap::new();
    let mut tasks = JoinSet::new();
    cancel.cancel();
    assert!(matches!(
        route_request(
            &session,
            &cancel,
            &children,
            UdpDatagram {
                header: TargetHeader {
                    address: TargetAddress::Ip("127.0.0.1".parse().unwrap()),
                    port: 53,
                    connect_type: ConnectType::Tcp,
                },
                payload: b"never".to_vec(),
            },
            &responses,
            &activity,
            &mut associations,
            &mut tasks,
        ),
        Err(TransportError::Cancelled)
    ));
    assert!(associations.is_empty());
    assert!(tasks.is_empty());
    assert!(fixture.view.tasks.is_empty());
    assert!(fixture.services.tasks.is_empty());
    assert_eq!(fixture.services.udp_slots.available_permits(), 1);
    let lines = diagnostic_lines(&fixture);
    assert_eq!(
        diagnostic_totals(&lines, "target_queue", "cancelled", Some("cancelled")),
        (1, 5)
    );
    assert!(lines.iter().all(|line| !line.contains("outcome=dropped")));
    fixture.finish().await;
}

#[tokio::test]
async fn failed_first_send_counts_one_drop_and_the_unprocessed_queue_separately() {
    use crate::tests::Fixture;
    use jz_node_config::header::ConnectType;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    let fixture = Fixture::new(false, 1);
    let session = fixture.session(7);
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let children = cancel.child_token();
    let (responses, _receiver) = mpsc::channel(DATAGRAM_QUEUE);
    let (activity, _activity_rx) = watch::channel(Instant::now());
    let mut associations = BTreeMap::new();
    let mut tasks = JoinSet::new();
    for payload in [vec![0x5a; MAX_UDP_FRAME], b"queued".to_vec()] {
        route_request(
            &session,
            &cancel,
            &children,
            UdpDatagram {
                header: TargetHeader {
                    address: TargetAddress::Ip(address.ip()),
                    port: address.port(),
                    connect_type: ConnectType::Tcp,
                },
                payload,
            },
            &responses,
            &activity,
            &mut associations,
            &mut tasks,
        )
        .unwrap();
    }
    let finished = tokio::time::timeout(Duration::from_secs(5), tasks.join_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    remove_finished(&mut associations, finished);
    assert!(associations.is_empty());
    let lines = diagnostic_lines(&fixture);
    assert_eq!(
        diagnostic_totals(&lines, "target_send", "accepted", None),
        (0, 0)
    );
    assert_eq!(
        diagnostic_totals(&lines, "target_select", "dropped", None),
        (1, MAX_UDP_FRAME as u128)
    );
    assert_eq!(
        diagnostic_totals(&lines, "target_attempt", "error", None),
        (0, 0)
    );
    assert!(lines
        .iter()
        .any(|line| line.contains("stage=target_attempt outcome=error reason=io_")));
    assert_eq!(
        diagnostic_totals(&lines, "target_queue", "dropped", None),
        (1, 6)
    );
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().u, 0);
    let mut buffer = [0; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), target.recv_from(&mut buffer))
            .await
            .is_err()
    );
    fixture.finish().await;
}

#[tokio::test]
async fn full_response_queue_counts_one_datagram_without_ending_the_association() {
    use crate::tests::Fixture;
    use jz_node_config::header::ConnectType;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    let fixture = Fixture::new(false, 1);
    let session = fixture.session(7);
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let children = cancel.child_token();
    let (responses, mut receiver) = mpsc::channel(1);
    let (activity, _activity_rx) = watch::channel(Instant::now());
    let mut associations = BTreeMap::new();
    let mut tasks = JoinSet::new();
    route_request(
        &session,
        &cancel,
        &children,
        UdpDatagram {
            header: TargetHeader {
                address: TargetAddress::Ip(address.ip()),
                port: address.port(),
                connect_type: ConnectType::Tcp,
            },
            payload: b"query".to_vec(),
        },
        &responses,
        &activity,
        &mut associations,
        &mut tasks,
    )
    .unwrap();
    let mut buffer = [0; 64];
    let (_, origin) = tokio::time::timeout(Duration::from_secs(5), target.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert!(responses
        .try_send(Ok(DatagramResponse {
            source: address,
            payload: b"occupied".to_vec()
        }))
        .is_ok());
    target.send_to(b"overflow", origin).await.unwrap();
    let mut lines = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            lines.extend(diagnostic_lines(&fixture));
            if diagnostic_totals(&lines, "response_queue", "dropped", Some("queue_full")) == (1, 8)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(receiver.recv().await.unwrap().unwrap().payload, b"occupied");
    target.send_to(b"later", origin).await.unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(response.payload, b"later");
    assert_eq!(fixture.view.accounts[&7].meter.snapshot().unwrap().d, 0);
    cancel.cancel();
    while let Some(result) = tasks.join_next().await {
        remove_finished(&mut associations, result.unwrap());
    }
    fixture.finish().await;
}
