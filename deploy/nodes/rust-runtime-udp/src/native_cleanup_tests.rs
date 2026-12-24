use super::*;

#[tokio::test]
async fn late_peer_completion_cannot_remove_a_closed_new_peer_in_the_same_generation() {
    let source = SocketAddr::from(([127, 0, 0, 1], 42001));
    let peer = (source, source);
    let (old_sender, old_receiver) = mpsc::channel(1);
    let finished = FinishedPeer {
        peer,
        generation: 1,
        requests: old_sender.downgrade(),
    };
    let mut peers = BTreeMap::from([(
        peer,
        Peer {
            generation: 1,
            requests: old_sender.clone(),
            cancel: CancellationToken::new(),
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
    let replacement_done = FinishedPeer {
        peer,
        generation: 1,
        requests: replacement.downgrade(),
    };
    peers.insert(
        peer,
        Peer {
            generation: 1,
            requests: replacement.clone(),
            cancel: CancellationToken::new(),
        },
    );
    drop(receiver);
    release.send(()).unwrap();
    remove_finished(&mut peers, tasks.join_next().await.unwrap().unwrap());
    assert!(peers[&peer].requests.same_channel(&replacement));
    remove_finished(&mut peers, replacement_done);
    assert!(peers.is_empty());
}
