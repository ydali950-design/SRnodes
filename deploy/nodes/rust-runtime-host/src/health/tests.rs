use super::*;

#[test]
fn snapshot_requires_an_object_and_rejects_unknown_or_duplicate_fields() {
    for input in [
        "[true,2,3,4,5,6,false]".to_owned(),
        "[]".to_owned(),
        "null".to_owned(),
        serde_json::to_string(&HealthSnapshot::default())
            .unwrap()
            .replace("\"ready\":false", "\"ready\":false,\"ready\":true"),
        serde_json::to_string(&HealthSnapshot::default())
            .unwrap()
            .replace("\"ready\":false", "\"ready\":false,\"unexpected\":1"),
    ] {
        assert!(serde_json::from_str::<HealthSnapshot>(&input).is_err());
    }
}

#[test]
fn snapshot_schema_contains_only_aggregate_health_and_state_is_shared() {
    let snapshot = HealthSnapshot {
        ready: true,
        listeners: 2,
        users: 3,
        config_revision: 4,
        last_sync_age_seconds: 5,
        active_connections: 6,
        shutting_down: false,
    };
    let state = HealthState::default();
    let other = state.clone();
    state.update(snapshot).unwrap();
    assert_eq!(other.snapshot().unwrap(), snapshot);
    let value = serde_json::to_value(snapshot).unwrap();
    let fields: std::collections::BTreeSet<_> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        fields,
        [
            "ready",
            "listeners",
            "users",
            "config_revision",
            "last_sync_age_seconds",
            "active_connections",
            "shutting_down"
        ]
        .into_iter()
        .collect()
    );
    assert!(serde_json::to_vec(&snapshot).unwrap().len() < MAX_HEALTH_BYTES);
}

#[cfg(not(unix))]
#[tokio::test]
async fn unix_endpoint_is_unsupported_without_network_fallback() {
    assert_eq!(
        health_check("synthetic-path").await,
        Err(HostError::Unsupported)
    );
    assert_eq!(
        serve_health(
            "synthetic-path",
            HealthState::default(),
            CancellationToken::new()
        )
        .await,
        Err(HostError::Unsupported)
    );
}

#[cfg(unix)]
mod unix_tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::task::JoinHandle;
    use tokio::time::{sleep, timeout};

    fn private_directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    fn ready() -> HealthSnapshot {
        HealthSnapshot {
            ready: true,
            ..HealthSnapshot::default()
        }
    }
    async fn start(path: &Path) -> (CancellationToken, JoinHandle<Result<(), HostError>>) {
        let cancel = CancellationToken::new();
        let task = tokio::spawn(serve_health(
            path.to_owned(),
            HealthState::new(ready()),
            cancel.clone(),
        ));
        timeout(Duration::from_secs(3), async {
            loop {
                if health_check(path).await.is_ok() {
                    break;
                }
                assert!(!task.is_finished(), "health server stopped before ready");
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("health startup timed out");
        (cancel, task)
    }

    #[tokio::test]
    async fn health_round_trip_private_modes_duplicate_instance_and_cancel() {
        let directory = private_directory();
        let path = directory.path().join("runtime/17/control.sock");
        let (cancel, task) = start(&path).await;
        assert_eq!(health_check(&path).await.unwrap(), ready());
        assert_eq!(
            fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        let inode = fs::metadata(&path).unwrap().ino();
        assert_eq!(
            serve_health(&path, HealthState::default(), CancellationToken::new()).await,
            Err(HostError::AlreadyRunning)
        );
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
        assert!(health_check(&path).await.unwrap().ready);
        let mut command = UnixStream::connect(&path).await.unwrap();
        command
            .write_all(b"shutdown\nsynthetic-secret-marker")
            .await
            .unwrap();
        drop(command);
        assert!(health_check(&path).await.unwrap().ready);
        cancel.cancel();
        assert_eq!(
            timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap(),
            Ok(())
        );
        assert!(!path.exists());
        assert_eq!(
            fs::metadata(path.parent().unwrap().join("control.lock"))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
        let (cancel, task) = start(&path).await;
        cancel.cancel();
        assert_eq!(task.await.unwrap(), Ok(()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn simultaneous_startup_has_exactly_one_owner() {
        let directory = private_directory();
        let path = directory.path().join("runtime/17/control.sock");
        let cancel = CancellationToken::new();
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..2 {
            let path = path.clone();
            let cancel = cancel.clone();
            let barrier = barrier.clone();
            tasks.spawn(async move {
                barrier.wait().await;
                serve_health(path, HealthState::new(ready()), cancel).await
            });
        }
        barrier.wait().await;
        assert_eq!(
            timeout(Duration::from_secs(2), tasks.join_next())
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
            Err(HostError::AlreadyRunning)
        );
        timeout(Duration::from_secs(2), async {
            loop {
                if health_check(&path).await.is_ok() {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        cancel.cancel();
        assert_eq!(
            timeout(Duration::from_secs(2), tasks.join_next())
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
            Ok(())
        );
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn unsafe_ancestor_and_symlink_lock_are_rejected_without_mutation() {
        use std::os::unix::fs::symlink;
        let directory = private_directory();
        let shared = directory.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        let path = shared.join("17/control.sock");
        assert_eq!(
            serve_health(&path, HealthState::default(), CancellationToken::new()).await,
            Err(HostError::InvalidPermissions)
        );
        assert!(!shared.join("17").exists());
        let path = directory.path().join("control.sock");
        let protected = directory.path().join("preserved-file");
        fs::write(&protected, b"preserve-marker").unwrap();
        symlink(&protected, directory.path().join("control.lock")).unwrap();
        assert_eq!(
            serve_health(&path, HealthState::default(), CancellationToken::new()).await,
            Err(HostError::PathConflict)
        );
        assert_eq!(fs::read(&protected).unwrap(), b"preserve-marker");
    }

    #[tokio::test]
    async fn live_socket_without_our_lock_is_not_removed() {
        let directory = private_directory();
        let path = directory.path().join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let inode = fs::metadata(&path).unwrap().ino();
        assert_eq!(
            serve_health(&path, HealthState::default(), CancellationToken::new()).await,
            Err(HostError::AlreadyRunning)
        );
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
        drop(listener);
    }

    #[tokio::test]
    async fn dead_socket_is_reclaimed_but_cleanup_does_not_remove_replacement() {
        let directory = private_directory();
        let path = directory.path().join("control.sock");
        let stale = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        drop(stale);
        let (cancel, task) = start(&path).await;
        assert!(health_check(&path).await.unwrap().ready);
        fs::remove_file(&path).unwrap();
        let replacement = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let inode = fs::metadata(&path).unwrap().ino();
        cancel.cancel();
        assert_eq!(task.await.unwrap(), Err(HostError::PathConflict));
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
        assert!(UnixStream::connect(&path).await.is_ok());
        drop(replacement);
    }

    #[tokio::test]
    async fn unsafe_parent_and_non_socket_path_are_preserved() {
        let directory = private_directory();
        let path = directory.path().join("control.sock");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            serve_health(&path, HealthState::default(), CancellationToken::new()).await,
            Err(HostError::InvalidPermissions)
        );
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&path, b"preserve-marker").unwrap();
        assert_eq!(
            serve_health(&path, HealthState::default(), CancellationToken::new()).await,
            Err(HostError::PathConflict)
        );
        assert_eq!(fs::read(&path).unwrap(), b"preserve-marker");
    }

    #[tokio::test]
    async fn already_cancelled_server_does_not_create_directories() {
        let directory = private_directory();
        let path = directory.path().join("not-created/17/control.sock");
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert_eq!(
            serve_health(&path, HealthState::default(), cancel).await,
            Ok(())
        );
        assert!(!path.parent().unwrap().exists());
    }

    #[tokio::test]
    async fn health_client_bounds_size_rejects_extra_fields_and_times_out() {
        let directory = private_directory();
        for (index, bytes) in [
            vec![b'x'; MAX_HEALTH_BYTES + 1],
            b"{\"WEBAPI_TOKEN\":\"synthetic-secret-marker\"}".to_vec(),
            b"[true,2,3,4,5,6,false]".to_vec(),
        ]
        .into_iter()
        .enumerate()
        {
            let path = directory.path().join(format!("reply-{index}.sock"));
            let listener = UnixListener::bind(&path).unwrap();
            let writer = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = stream.write_all(&bytes).await;
            });
            let error = health_check(&path).await.unwrap_err();
            assert_eq!(error, HostError::HealthResponse);
            assert!(!error.to_string().contains("synthetic-secret-marker"));
            writer.await.unwrap();
        }
        let path = directory.path().join("timeout.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let holder = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        assert_eq!(health_check(&path).await, Err(HostError::HealthTimeout));
        holder.abort();
        let _ = holder.await;
    }

    #[tokio::test]
    async fn each_health_connection_closes_after_one_json_record() {
        let directory = private_directory();
        let path = directory.path().join("control.sock");
        let (cancel, task) = start(&path).await;
        let mut stream = UnixStream::connect(&path).await.unwrap();
        let mut bytes = Vec::new();
        timeout(Duration::from_secs(1), stream.read_to_end(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<HealthSnapshot>(&bytes).unwrap(),
            ready()
        );
        cancel.cancel();
        assert_eq!(task.await.unwrap(), Ok(()));
    }
}
