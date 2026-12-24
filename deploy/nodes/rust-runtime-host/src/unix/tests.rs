use super::*;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use tokio::task::JoinHandle;

fn private_directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

async fn start(path: &Path) -> (CancellationToken, JoinHandle<Result<(), HostError>>) {
    let cancel = CancellationToken::new();
    let task = tokio::spawn(crate::serve_health(
        path.to_owned(),
        HealthState::new(HealthSnapshot {
            ready: true,
            ..HealthSnapshot::default()
        }),
        cancel.clone(),
    ));
    timeout(Duration::from_secs(3), async {
        loop {
            if crate::health_check(path).await.is_ok() {
                break;
            }
            assert!(!task.is_finished(), "health server stopped before ready");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    (cancel, task)
}

#[tokio::test]
async fn recorded_stage_crash_before_chmod_is_recovered_without_publishing_bad_mode() {
    for mode in [0o755, 0o700] {
        let directory = private_directory();
        let path = directory.path().join("control.sock");
        let mut guard = SocketGuard::acquire(&path).unwrap();
        let listener = guard.bind_staged(&path).unwrap();
        let staged = directory.path().join(&guard.staged.as_ref().unwrap().name);
        fs::set_permissions(&staged, fs::Permissions::from_mode(mode)).unwrap();
        assert!(!path.exists());
        drop(listener);
        // Model process loss: the persistent record remains, no Drop cleanup.
        guard.staged = None;
        drop(guard);
        let (cancel, task) = start(&path).await;
        assert!(!staged.exists());
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        cancel.cancel();
        assert_eq!(task.await.unwrap(), Ok(()));
    }
}

#[tokio::test]
async fn publication_never_overwrites_a_formal_path_created_after_binding() {
    let directory = private_directory();
    let path = directory.path().join("control.sock");
    let mut guard = SocketGuard::acquire(&path).unwrap();
    let listener = guard.bind_staged(&path).unwrap();
    let staged = directory.path().join(&guard.staged.as_ref().unwrap().name);
    guard.prepare_staged(&path).unwrap();
    assert_eq!(fs::metadata(&staged).unwrap().mode() & 0o777, 0o600);
    fs::write(&path, b"preserve-marker").unwrap();
    assert_eq!(guard.publish_staged(), Err(HostError::PathConflict));
    assert_eq!(fs::read(&path).unwrap(), b"preserve-marker");
    drop(listener);
    drop(guard);
    assert!(!staged.exists());
    assert_eq!(fs::read(&path).unwrap(), b"preserve-marker");
}

#[tokio::test]
async fn unrecorded_stage_is_preserved_and_does_not_block_a_fresh_instance() {
    let directory = private_directory();
    let path = directory.path().join("control.sock");
    let unclaimed = directory.path().join("abcdef012345");
    let listener = UnixListener::bind(&unclaimed).unwrap();
    fs::set_permissions(&unclaimed, fs::Permissions::from_mode(0o755)).unwrap();
    let identity = fs::metadata(&unclaimed).unwrap().ino();
    drop(listener);
    let (cancel, task) = start(&path).await;
    cancel.cancel();
    assert_eq!(task.await.unwrap(), Ok(()));
    assert_eq!(fs::metadata(&unclaimed).unwrap().ino(), identity);
    assert_eq!(fs::metadata(&unclaimed).unwrap().mode() & 0o777, 0o755);
}

#[tokio::test]
async fn replaced_recorded_stage_is_preserved() {
    let directory = private_directory();
    let path = directory.path().join("control.sock");
    let mut guard = SocketGuard::acquire(&path).unwrap();
    let listener = guard.bind_staged(&path).unwrap();
    let staged = directory.path().join(&guard.staged.as_ref().unwrap().name);
    drop(listener);
    fs::remove_file(&staged).unwrap();
    fs::write(&staged, b"preserve-marker").unwrap();
    guard.staged = None;
    drop(guard);
    let (cancel, task) = start(&path).await;
    cancel.cancel();
    assert_eq!(task.await.unwrap(), Ok(()));
    assert_eq!(fs::read(&staged).unwrap(), b"preserve-marker");
}

#[tokio::test]
async fn live_recorded_stage_is_not_removed_even_after_lock_release() {
    let directory = private_directory();
    let path = directory.path().join("control.sock");
    let mut guard = SocketGuard::acquire(&path).unwrap();
    let listener = guard.bind_staged(&path).unwrap();
    guard.prepare_staged(&path).unwrap();
    let staged = directory.path().join(&guard.staged.as_ref().unwrap().name);
    let identity = fs::metadata(&staged).unwrap().ino();
    guard.staged = None;
    drop(guard);
    assert_eq!(
        serve(&path, HealthState::default(), CancellationToken::new()).await,
        Err(HostError::AlreadyRunning)
    );
    assert_eq!(fs::metadata(&staged).unwrap().ino(), identity);
    assert!(!path.exists());
    drop(listener);
}

#[tokio::test]
async fn unproven_formal_socket_with_bad_mode_is_not_repaired_or_removed() {
    let directory = private_directory();
    let path = directory.path().join("control.sock");
    let listener = UnixListener::bind(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    let identity = fs::metadata(&path).unwrap().ino();
    drop(listener);
    assert_eq!(
        serve(&path, HealthState::default(), CancellationToken::new()).await,
        Err(HostError::InvalidPermissions)
    );
    assert_eq!(fs::metadata(&path).unwrap().ino(), identity);
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o755);
}

#[test]
fn stage_record_cannot_select_a_parent_or_formal_path() {
    for name in [
        "../preserved",
        "control.sock",
        "control.lock",
        "ABCDEF012345",
        "abcdef01234/",
    ] {
        let record = StageRecord {
            version: 1,
            name: name.to_owned(),
            device: "1".to_owned(),
            inode: "2".to_owned(),
        };
        assert!(!record.valid());
    }
}
