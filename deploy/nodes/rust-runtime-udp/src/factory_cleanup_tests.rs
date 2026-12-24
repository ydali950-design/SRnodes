use super::*;

#[tokio::test]
async fn late_completed_association_cannot_remove_its_same_target_replacement() {
    let target: SocketAddr = "127.0.0.1:43001".parse().unwrap();
    let (old_sender, old_receiver) = mpsc::channel(1);
    let finished = FinishedAssociation {
        target,
        requests: old_sender.downgrade(),
    };
    let mut associations = BTreeMap::from([(
        target,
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
        target,
        requests: replacement.downgrade(),
    };
    associations.insert(
        target,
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
        let target = SocketAddr::from(([127, 0, 0, 1], port));
        let (sender, receiver) = mpsc::channel(1);
        let finished = FinishedAssociation {
            target,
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
    let live = SocketAddr::from(([127, 0, 0, 1], 44000));
    let (sender, receiver) = mpsc::channel(1);
    associations.insert(live, Association { requests: sender });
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
