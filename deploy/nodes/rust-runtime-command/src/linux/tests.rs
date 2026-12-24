use super::*;
use crate::configure_from_reader;
use crate::{configure_with_options, ConfigureOptions};
use jz_node_runtime_host::RuntimeConfig;
use std::fs as stdfs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::sync::{Arc, Barrier};

const INPUT: &[u8] = b"https://panel.example.test\nsynthetic-secret-marker\n17\n";

fn private_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(stdfs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

#[test]
fn creates_private_regular_configuration_accepted_by_runtime() {
    let directory = private_tempdir();
    let path = directory.path().join("node.json");
    configure_from_reader(&path, INPUT).unwrap();
    let metadata = stdfs::symlink_metadata(&path).unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    assert_eq!(metadata.uid(), rustix::process::geteuid().as_raw());
    assert_eq!(metadata.nlink(), 1);
    let config = RuntimeConfig::load(&path).unwrap();
    assert_eq!(config.core().node_id(), 17);
    assert_eq!(config.core().webapi_token(), "synthetic-secret-marker");
    assert_eq!(stdfs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn initial_network_settings_are_written_privately_without_overwriting_an_existing_file() {
    let directory = private_tempdir();
    let path = directory.path().join("node.json");
    let options = ConfigureOptions {
        bind_ipv4: Some("127.0.0.2".parse().unwrap()),
        bind_ipv6: Some(None),
        proxy_protocol: Some(true),
    };
    configure_with_options(&path, INPUT, &options).unwrap();
    let before = stdfs::symlink_metadata(&path).unwrap();
    let original = stdfs::read(&path).unwrap();
    let config = RuntimeConfig::load(&path).unwrap();
    assert_eq!(
        config.bind_ipv4(),
        "127.0.0.2".parse::<std::net::Ipv4Addr>().unwrap()
    );
    assert_eq!(config.bind_ipv6(), None);
    let fields: serde_json::Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(fields["PROXY_PROTOCOL"], true);
    assert_eq!(before.mode() & 0o7777, 0o600);
    assert_eq!(
        configure_with_options(&path, INPUT, &ConfigureOptions::default()),
        Err(CommandError::AlreadyExists)
    );
    assert_eq!(stdfs::read(&path).unwrap(), original);
    assert_eq!(stdfs::symlink_metadata(&path).unwrap().ino(), before.ino());
}

#[test]
fn existing_configuration_keeps_contents_inode_and_permissions() {
    let directory = private_tempdir();
    let path = directory.path().join("node.json");
    stdfs::write(&path, b"preserve-marker").unwrap();
    stdfs::set_permissions(&path, stdfs::Permissions::from_mode(0o640)).unwrap();
    let before = stdfs::metadata(&path).unwrap();
    assert_eq!(
        configure_from_reader(&path, INPUT),
        Err(CommandError::AlreadyExists)
    );
    let after = stdfs::metadata(&path).unwrap();
    assert_eq!(stdfs::read(&path).unwrap(), b"preserve-marker");
    assert_eq!(before.ino(), after.ino());
    assert_eq!(before.mode(), after.mode());
    assert_eq!(stdfs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn symlink_targets_parents_and_nonregular_destinations_are_preserved() {
    let directory = private_tempdir();
    let target = directory.path().join("preserved");
    stdfs::write(&target, b"preserve-marker").unwrap();
    let link = directory.path().join("node.json");
    symlink(&target, &link).unwrap();
    assert_eq!(
        configure_from_reader(&link, INPUT),
        Err(CommandError::AlreadyExists)
    );
    assert!(stdfs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(stdfs::read(&target).unwrap(), b"preserve-marker");
    let parent_link = directory.path().join("parent-link");
    symlink(directory.path(), &parent_link).unwrap();
    assert_eq!(
        configure_from_reader(&parent_link.join("new.json"), INPUT),
        Err(CommandError::InvalidPath)
    );
    assert!(!directory.path().join("new.json").exists());
    let subdir = directory.path().join("directory.json");
    stdfs::create_dir(&subdir).unwrap();
    assert_eq!(
        configure_from_reader(&subdir, INPUT),
        Err(CommandError::AlreadyExists)
    );
    assert!(subdir.is_dir());
}

#[test]
fn parent_is_not_created_or_permission_repaired() {
    let directory = private_tempdir();
    let missing = directory.path().join("missing").join("node.json");
    assert_eq!(
        configure_from_reader(&missing, INPUT),
        Err(CommandError::InvalidPath)
    );
    assert!(!directory.path().join("missing").exists());
    for mode in [0o755, 0o770, 0o707, 0o1700] {
        stdfs::set_permissions(directory.path(), stdfs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            configure_from_reader(&directory.path().join("node.json"), INPUT),
            Err(CommandError::InvalidPermissions)
        );
        assert_eq!(
            stdfs::metadata(directory.path()).unwrap().mode() & 0o7777,
            mode
        );
        assert!(!directory.path().join("node.json").exists());
    }
    stdfs::set_permissions(directory.path(), stdfs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn directory_shaped_destinations_are_not_normalized_to_new_files() {
    let directory = private_tempdir();
    for suffix in ["missing/", "missing/."] {
        assert_eq!(
            configure_from_reader(&directory.path().join(suffix), INPUT),
            Err(CommandError::InvalidPath)
        );
    }
    assert_eq!(stdfs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn writable_ancestors_require_sticky_protection_and_parent_traversal_is_rejected() {
    let root = private_tempdir();
    let ancestor = root.path().join("ancestor");
    let private = ancestor.join("private");
    stdfs::create_dir(&ancestor).unwrap();
    stdfs::create_dir(&private).unwrap();
    stdfs::set_permissions(&private, stdfs::Permissions::from_mode(0o700)).unwrap();
    stdfs::set_permissions(&ancestor, stdfs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(
        configure_from_reader(&private.join("node.json"), INPUT),
        Err(CommandError::InvalidPermissions)
    );
    stdfs::set_permissions(&ancestor, stdfs::Permissions::from_mode(0o1777)).unwrap();
    configure_from_reader(&private.join("node.json"), INPUT).unwrap();
    assert_eq!(
        configure_from_reader(&private.join("..").join("other.json"), INPUT),
        Err(CommandError::InvalidPath)
    );
    assert!(!ancestor.join("other.json").exists());
}

#[test]
fn invalid_or_oversized_input_creates_no_stage_or_destination() {
    let directory = private_tempdir();
    let path = directory.path().join("node.json");
    let oversized = vec![b's'; crate::input::MAX_INPUT_BYTES + 1];
    for input in [b"invalid\nsecret\n17\n".as_slice(), oversized.as_slice()] {
        let error = configure_from_reader(&path, input).unwrap_err();
        assert!(matches!(
            error,
            CommandError::InvalidConfig | CommandError::InputTooLarge
        ));
        assert!(!path.exists());
        assert_eq!(stdfs::read_dir(directory.path()).unwrap().count(), 0);
    }
}

#[test]
fn competing_creators_publish_exactly_one_complete_configuration() {
    let directory = private_tempdir();
    let path = directory.path().join("node.json");
    let barrier = Arc::new(Barrier::new(2));
    let tasks: Vec<_> = [17, 18]
        .into_iter()
        .map(|node_id| {
            let path = path.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let source =
                    format!("https://panel.example.test\nsynthetic-secret-marker\n{node_id}\n");
                barrier.wait();
                configure_from_reader(&path, source.as_bytes())
            })
        })
        .collect();
    let results: Vec<_> = tasks.into_iter().map(|task| task.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| **result == Err(CommandError::AlreadyExists))
            .count(),
        1
    );
    assert!([17, 18].contains(&RuntimeConfig::load(path).unwrap().core().node_id()));
    assert_eq!(stdfs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn failed_publication_preserves_destination_created_after_staging() {
    let directory = private_tempdir();
    let mut staged = StagedFile::create(private_directory(directory.path()).unwrap()).unwrap();
    let staged_path = directory.path().join(&staged.name);
    staged.file.write_all(b"synthetic-secret-marker").unwrap();
    let final_path = directory.path().join("node.json");
    stdfs::write(&final_path, b"preserve-marker").unwrap();
    assert_eq!(
        staged.publish(OsStr::new("node.json")),
        Err(CommandError::AlreadyExists)
    );
    drop(staged);
    assert!(!staged_path.exists());
    assert_eq!(stdfs::read(&final_path).unwrap(), b"preserve-marker");
}

#[test]
fn replaced_stage_is_rejected_and_cleanup_never_unlinks_its_replacement() {
    let directory = private_tempdir();
    let mut staged = StagedFile::create(private_directory(directory.path()).unwrap()).unwrap();
    let staged_path = directory.path().join(&staged.name);
    let moved_path = directory.path().join("moved-original");
    // Keep the original descriptor alive so the replacement cannot reuse its inode.
    stdfs::rename(&staged_path, &moved_path).unwrap();
    stdfs::write(&staged_path, b"preserve-marker").unwrap();
    assert_eq!(
        staged.publish(OsStr::new("node.json")),
        Err(CommandError::PathConflict)
    );
    drop(staged);
    assert_eq!(stdfs::read(&staged_path).unwrap(), b"preserve-marker");
    assert!(moved_path.exists());
    assert!(!directory.path().join("node.json").exists());
}

#[test]
fn interrupted_stage_is_removed_only_when_its_original_inode_is_still_named() {
    let directory = private_tempdir();
    let staged = StagedFile::create(private_directory(directory.path()).unwrap()).unwrap();
    let path = directory.path().join(&staged.name);
    assert!(path.exists());
    drop(staged);
    assert!(!path.exists());
    assert_eq!(stdfs::read_dir(directory.path()).unwrap().count(), 0);
}
