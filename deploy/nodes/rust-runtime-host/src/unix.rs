use std::ffi::{OsStr, OsString};
use std::fs::{File, Permissions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path};
use std::time::Duration;

use rustix::fd::OwnedFd;
use rustix::fs::{self, AtFlags, FileType, FlockOperation, Mode, OFlags, Stat};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::{
    HealthSnapshot, HealthState, HostError, MAX_CONFIG_BYTES, MAX_DNS_CONFIG_BYTES,
    MAX_HEALTH_BYTES,
};

const CLIENT_TIMEOUT: Duration = Duration::from_secs(1);
const CHECK_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_HEALTH_CLIENTS: usize = 32;
const LOCK_NAME: &str = "control.lock";
const MAX_STAGE_RECORD_BYTES: usize = 512;

fn directory_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

// Walk through descriptors, never follow a symlink in an intermediate component.
// Existing directories are never chmod'ed; newly created ones are private.
fn open_directory(path: &Path, create: bool) -> Result<OwnedFd, HostError> {
    let start = if path.is_absolute() { "/" } else { "." };
    let mut directory =
        fs::open(start, directory_flags(), Mode::empty()).map_err(|_| HostError::InvalidPath)?;
    if create {
        validate_ancestor(&directory)?;
    }
    for part in path.components() {
        let name = match part {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => name,
            _ => return Err(HostError::InvalidPath),
        };
        directory = match fs::openat(&directory, name, directory_flags(), Mode::empty()) {
            Ok(next) => next,
            Err(Errno::NOENT) if create => {
                let created = match fs::mkdirat(&directory, name, Mode::from_raw_mode(0o700)) {
                    Ok(()) => true,
                    Err(Errno::EXIST) => false,
                    Err(_) => return Err(HostError::HealthIo),
                };
                let next = fs::openat(&directory, name, directory_flags(), Mode::empty())
                    .map_err(|_| HostError::InvalidPath)?;
                if created {
                    fs::fchmod(&next, Mode::from_raw_mode(0o700))
                        .map_err(|_| HostError::HealthIo)?;
                }
                next
            }
            Err(_) => return Err(HostError::InvalidPath),
        };
        if create {
            validate_ancestor(&directory)?;
        }
    }
    Ok(directory)
}

// A later Unix bind must not traverse a directory another user can replace.
// Root/current-owner sticky directories preserve owned children. Same UID/root
// remain trusted; private modes are not a boundary against those identities.
fn validate_ancestor(directory: &OwnedFd) -> Result<(), HostError> {
    let stat = fs::fstat(directory).map_err(|_| HostError::HealthIo)?;
    if (stat.st_uid != 0 && !effective_owner(&stat))
        || (stat.st_mode & 0o022 != 0 && stat.st_mode & 0o1000 == 0)
    {
        return Err(HostError::InvalidPermissions);
    }
    Ok(())
}

fn effective_owner(stat: &Stat) -> bool {
    stat.st_uid == rustix::process::geteuid().as_raw()
}

fn same_inode(left: &Stat, right: &Stat) -> bool {
    left.st_dev == right.st_dev && left.st_ino == right.st_ino
}

pub(crate) fn read_config(path: &Path) -> Result<Zeroizing<Vec<u8>>, HostError> {
    read_private_config(path, ConfigFileKind::Json)?.ok_or(HostError::ConfigIo)
}

pub(crate) fn read_dns_config(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, HostError> {
    read_private_config(path, ConfigFileKind::Dns)
}

#[derive(Clone, Copy)]
enum ConfigFileKind {
    Json,
    Dns,
}

impl ConfigFileKind {
    fn limit(self) -> usize {
        match self {
            Self::Json => MAX_CONFIG_BYTES,
            Self::Dns => MAX_DNS_CONFIG_BYTES,
        }
    }
    fn io_error(self) -> HostError {
        match self {
            Self::Json => HostError::ConfigIo,
            Self::Dns => HostError::DnsConfigIo,
        }
    }
    fn size_error(self) -> HostError {
        match self {
            Self::Json => HostError::ConfigTooLarge,
            Self::Dns => HostError::DnsConfigTooLarge,
        }
    }
}

fn read_private_config(
    path: &Path,
    kind: ConfigFileKind,
) -> Result<Option<Zeroizing<Vec<u8>>>, HostError> {
    let name = path.file_name().ok_or(HostError::InvalidPath)?;
    let directory = open_directory(path.parent().unwrap_or(Path::new(".")), false)?;
    let fd = match fs::openat(
        &directory,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) if matches!(kind, ConfigFileKind::Dns) => return Ok(None),
        Err(Errno::LOOP) => return Err(HostError::InvalidFile),
        Err(_) => return Err(kind.io_error()),
    };
    let stat = fs::fstat(&fd).map_err(|_| kind.io_error())?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || (matches!(kind, ConfigFileKind::Dns) && stat.st_nlink != 1)
    {
        return Err(HostError::InvalidFile);
    }
    let public_mode = match kind {
        ConfigFileKind::Json => 0o066,
        ConfigFileKind::Dns => 0o077,
    };
    if !effective_owner(&stat) || stat.st_mode & public_mode != 0 {
        return Err(HostError::InvalidPermissions);
    }
    if stat.st_size < 0 || stat.st_size as u64 > kind.limit() as u64 {
        return Err(kind.size_error());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    File::from(fd)
        .take((kind.limit() + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| kind.io_error())?;
    if bytes.len() > kind.limit() {
        return Err(kind.size_error());
    }
    Ok(Some(bytes))
}

struct SocketGuard {
    directory: OwnedFd,
    // Never unlink the lock file: replacement creates two independent locks.
    _lock: File,
    socket_name: OsString,
    socket_identity: Option<Stat>,
    staged: Option<StagedSocket>,
}

struct StagedSocket {
    name: OsString,
    identity: Stat,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StageRecord {
    version: u8,
    name: String,
    device: String,
    inode: String,
}

impl StageRecord {
    fn valid(&self) -> bool {
        self.version == 1
            && self.name.len() == 12
            && self
                .name
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && !self.device.is_empty()
            && self.device.len() <= 32
            && !self.inode.is_empty()
            && self.inode.len() <= 32
            && self.device.bytes().all(|b| b.is_ascii_digit())
            && self.inode.bytes().all(|b| b.is_ascii_digit())
    }
    fn matches(&self, stat: &Stat) -> bool {
        self.device == stat.st_dev.to_string() && self.inode == stat.st_ino.to_string()
    }
}

impl SocketGuard {
    fn acquire(path: &Path) -> Result<Self, HostError> {
        if !path.is_absolute() {
            return Err(HostError::InvalidPath);
        }
        std::os::unix::net::SocketAddr::from_pathname(path).map_err(|_| HostError::InvalidPath)?;
        let socket_name = path.file_name().ok_or(HostError::InvalidPath)?.to_owned();
        if socket_name == LOCK_NAME {
            return Err(HostError::InvalidPath);
        }
        let directory = open_directory(path.parent().ok_or(HostError::InvalidPath)?, true)?;
        let stat = fs::fstat(&directory).map_err(|_| HostError::HealthIo)?;
        if !effective_owner(&stat) || stat.st_mode & 0o777 != 0o700 {
            return Err(HostError::InvalidPermissions);
        }
        let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let lock = match fs::openat(
            &directory,
            LOCK_NAME,
            flags | OFlags::CREATE | OFlags::EXCL,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(lock) => {
                fs::fchmod(&lock, Mode::from_raw_mode(0o600)).map_err(|_| HostError::HealthIo)?;
                lock
            }
            Err(Errno::EXIST) => fs::openat(&directory, LOCK_NAME, flags, Mode::empty())
                .map_err(|_| HostError::PathConflict)?,
            Err(_) => return Err(HostError::HealthIo),
        };
        let stat = fs::fstat(&lock).map_err(|_| HostError::HealthIo)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1 {
            return Err(HostError::InvalidFile);
        }
        if !effective_owner(&stat) || stat.st_mode & 0o777 != 0o600 {
            return Err(HostError::InvalidPermissions);
        }
        fs::flock(&lock, FlockOperation::NonBlockingLockExclusive).map_err(|error| {
            if error == Errno::WOULDBLOCK {
                HostError::AlreadyRunning
            } else {
                HostError::HealthIo
            }
        })?;
        let named = fs::statat(&directory, LOCK_NAME, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| HostError::PathConflict)?;
        if !same_inode(&stat, &named) {
            return Err(HostError::PathConflict);
        }
        Ok(Self {
            directory,
            _lock: File::from(lock),
            socket_name,
            socket_identity: None,
            staged: None,
        })
    }

    fn socket_stat(&self) -> Result<Option<Stat>, HostError> {
        self.named_stat(&self.socket_name)
    }

    fn named_stat(&self, name: &OsStr) -> Result<Option<Stat>, HostError> {
        match fs::statat(&self.directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(stat)),
            Err(Errno::NOENT) => Ok(None),
            Err(_) => Err(HostError::HealthIo),
        }
    }

    fn validate_socket(stat: &Stat) -> Result<(), HostError> {
        if FileType::from_raw_mode(stat.st_mode) != FileType::Socket {
            return Err(HostError::PathConflict);
        }
        if !effective_owner(stat) || stat.st_mode & 0o777 != 0o600 {
            return Err(HostError::InvalidPermissions);
        }
        Ok(())
    }

    fn remove_if_same(&self, expected: &Stat) -> Result<(), HostError> {
        self.remove_named_if_same(&self.socket_name, expected)
    }

    fn remove_named_if_same(&self, name: &OsStr, expected: &Stat) -> Result<(), HostError> {
        let Some(current) = self.named_stat(name)? else {
            return Ok(());
        };
        if FileType::from_raw_mode(current.st_mode) != FileType::Socket
            || !same_inode(expected, &current)
            || !effective_owner(&current)
        {
            return Err(HostError::PathConflict);
        }
        fs::unlinkat(&self.directory, name, AtFlags::empty()).map_err(|_| HostError::HealthIo)
    }

    fn cleanup(&mut self) -> Result<(), HostError> {
        if let Some(stat) = self.socket_identity.take() {
            self.remove_if_same(&stat)?;
        }
        if let Some(staged) = self.staged.take() {
            self.remove_named_if_same(&staged.name, &staged.identity)?;
        }
        Ok(())
    }

    fn read_stage_record(&self) -> Result<Option<StageRecord>, HostError> {
        let mut file = &self._lock;
        file.seek(SeekFrom::Start(0))
            .map_err(|_| HostError::HealthIo)?;
        let mut bytes = Vec::new();
        Read::take(file, (MAX_STAGE_RECORD_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| HostError::HealthIo)?;
        if bytes.len() > MAX_STAGE_RECORD_BYTES {
            return Ok(None);
        }
        // Empty/partial records cannot prove ownership and never authorize deletion.
        let record: StageRecord = match crate::object::from_slice(&bytes) {
            Ok(record) => record,
            Err(_) => return Ok(None),
        };
        Ok(record.valid().then_some(record))
    }

    fn record_stage(&mut self) -> Result<(), HostError> {
        let staged = self.staged.as_ref().ok_or(HostError::PathConflict)?;
        let record = StageRecord {
            version: 1,
            name: staged
                .name
                .to_str()
                .ok_or(HostError::InvalidPath)?
                .to_owned(),
            device: staged.identity.st_dev.to_string(),
            inode: staged.identity.st_ino.to_string(),
        };
        let bytes = serde_json::to_vec(&record).map_err(|_| HostError::HealthIo)?;
        if bytes.len() > MAX_STAGE_RECORD_BYTES {
            return Err(HostError::HealthIo);
        }
        self._lock.set_len(0).map_err(|_| HostError::HealthIo)?;
        self._lock
            .seek(SeekFrom::Start(0))
            .map_err(|_| HostError::HealthIo)?;
        self._lock
            .write_all(&bytes)
            .map_err(|_| HostError::HealthIo)?;
        self._lock.sync_data().map_err(|_| HostError::HealthIo)
    }

    async fn recover_stage(
        &self,
        path: &Path,
        cancel: &CancellationToken,
    ) -> Result<(), HostError> {
        let Some(record) = self.read_stage_record()? else {
            return Ok(());
        };
        let name = OsStr::new(&record.name);
        // Never let a record refer to the formal endpoint or the lock itself.
        if name == self.socket_name || name == LOCK_NAME {
            return Ok(());
        }
        let Some(stat) = self.named_stat(name)? else {
            return Ok(());
        };
        if !record.matches(&stat)
            || !effective_owner(&stat)
            || FileType::from_raw_mode(stat.st_mode) != FileType::Socket
        {
            return Ok(());
        }
        let staged_path = path.parent().ok_or(HostError::InvalidPath)?.join(name);
        let probe = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            result = timeout(CLIENT_TIMEOUT, UnixStream::connect(staged_path)) => result,
        };
        match probe {
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                self.remove_named_if_same(name, &stat)
            }
            Ok(Ok(_)) | Err(_) => Err(HostError::AlreadyRunning),
            Ok(Err(_)) => Err(HostError::PathConflict),
        }
    }

    fn bind_staged(&mut self, path: &Path) -> Result<UnixListener, HostError> {
        let parent = path.parent().ok_or(HostError::InvalidPath)?;
        for _ in 0..16 {
            let mut random = [0_u8; 6];
            getrandom::fill(&mut random).map_err(|_| HostError::HealthIo)?;
            // Twelve bytes, no longer than the normal control.sock filename.
            let name: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
            if OsStr::new(&name) == self.socket_name {
                continue;
            }
            let staged_path = parent.join(&name);
            std::os::unix::net::SocketAddr::from_pathname(&staged_path)
                .map_err(|_| HostError::InvalidPath)?;
            let listener = match UnixListener::bind(&staged_path) {
                Ok(listener) => listener,
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(_) => return Err(HostError::HealthIo),
            };
            let stat = self
                .named_stat(OsStr::new(&name))?
                .ok_or(HostError::PathConflict)?;
            if !effective_owner(&stat) || FileType::from_raw_mode(stat.st_mode) != FileType::Socket
            {
                return Err(HostError::PathConflict);
            }
            self.staged = Some(StagedSocket {
                name: name.into(),
                identity: stat,
            });
            self.record_stage()?;
            return Ok(listener);
        }
        Err(HostError::PathConflict)
    }

    fn prepare_staged(&self, path: &Path) -> Result<(), HostError> {
        let staged = self.staged.as_ref().ok_or(HostError::PathConflict)?;
        let stat = self
            .named_stat(&staged.name)?
            .ok_or(HostError::PathConflict)?;
        if !same_inode(&staged.identity, &stat)
            || !effective_owner(&stat)
            || FileType::from_raw_mode(stat.st_mode) != FileType::Socket
        {
            return Err(HostError::PathConflict);
        }
        let staged_path = path
            .parent()
            .ok_or(HostError::InvalidPath)?
            .join(&staged.name);
        std::fs::set_permissions(staged_path, Permissions::from_mode(0o600))
            .map_err(|_| HostError::HealthIo)?;
        let stat = self
            .named_stat(&staged.name)?
            .ok_or(HostError::PathConflict)?;
        Self::validate_socket(&stat)?;
        if !same_inode(&staged.identity, &stat) {
            return Err(HostError::PathConflict);
        }
        Ok(())
    }

    fn publish_staged(&mut self) -> Result<(), HostError> {
        let staged = self.staged.as_ref().ok_or(HostError::PathConflict)?;
        let stat = self
            .named_stat(&staged.name)?
            .ok_or(HostError::PathConflict)?;
        Self::validate_socket(&stat)?;
        if !same_inode(&staged.identity, &stat) {
            return Err(HostError::PathConflict);
        }
        publish_no_replace(&self.directory, &staged.name, &self.socket_name)?;
        // No await between atomic rename and transferring cleanup ownership.
        self.socket_identity = self.staged.take().map(|staged| staged.identity);
        Ok(())
    }
}

fn publish_no_replace(directory: &OwnedFd, old: &OsStr, new: &OsStr) -> Result<(), HostError> {
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))]
    {
        fs::renameat_with(directory, old, directory, new, fs::RenameFlags::NOREPLACE).map_err(
            |error| {
                if error == Errno::EXIST {
                    HostError::PathConflict
                } else {
                    HostError::HealthIo
                }
            },
        )
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        let _ = (directory, old, new);
        Err(HostError::Unsupported)
    }
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

pub(crate) async fn serve(
    path: &Path,
    state: HealthState,
    cancel: CancellationToken,
) -> Result<(), HostError> {
    if cancel.is_cancelled() {
        return Ok(());
    }
    let mut guard = SocketGuard::acquire(path)?;
    if let Some(stat) = guard.socket_stat()? {
        SocketGuard::validate_socket(&stat)?;
        let probe = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            result = timeout(CLIENT_TIMEOUT, UnixStream::connect(path)) => result,
        };
        match probe {
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                // A refused connection alone is insufficient: still require the
                // held exclusive lock, private parent, owner and same inode.
                guard.remove_if_same(&stat)?;
            }
            Ok(Ok(_)) | Err(_) => return Err(HostError::AlreadyRunning),
            Ok(Err(_)) => return Err(HostError::PathConflict),
        }
    }
    if cancel.is_cancelled() {
        return Ok(());
    }
    guard.recover_stage(path, &cancel).await?;
    if cancel.is_cancelled() {
        return Ok(());
    }
    let listener = guard.bind_staged(path)?;
    guard.prepare_staged(path)?;
    guard.publish_staged()?;
    let mut clients = JoinSet::new();
    let result = loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break Ok(()),
            _ = clients.join_next(), if !clients.is_empty() => {},
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(connection) => connection,
                    Err(_) => break Err(HostError::HealthIo),
                };
                if clients.len() < MAX_HEALTH_CLIENTS {
                    let snapshot = match state.snapshot() {
                        Ok(snapshot) => snapshot,
                        Err(error) => break Err(error),
                    };
                    clients.spawn(async move { let _ = timeout(CLIENT_TIMEOUT, send_snapshot(stream, snapshot)).await; });
                }
            }
        }
    };
    clients.abort_all();
    while clients.join_next().await.is_some() {}
    drop(listener);
    let cleanup = guard.cleanup();
    result.and(cleanup)
}

async fn send_snapshot(mut stream: UnixStream, snapshot: HealthSnapshot) -> Result<(), HostError> {
    let mut bytes = serde_json::to_vec(&snapshot).map_err(|_| HostError::HealthResponse)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_HEALTH_BYTES {
        return Err(HostError::HealthResponse);
    }
    stream
        .write_all(&bytes)
        .await
        .map_err(|_| HostError::HealthIo)?;
    stream.shutdown().await.map_err(|_| HostError::HealthIo)
}

pub(crate) async fn check(path: &Path) -> Result<HealthSnapshot, HostError> {
    timeout(CHECK_TIMEOUT, async {
        let stream = UnixStream::connect(path)
            .await
            .map_err(|_| HostError::HealthIo)?;
        let mut bytes = Vec::with_capacity(MAX_HEALTH_BYTES);
        stream
            .take(MAX_HEALTH_BYTES as u64)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| HostError::HealthIo)?;
        if bytes.len() == MAX_HEALTH_BYTES {
            return Err(HostError::HealthResponse);
        }
        serde_json::from_slice(&bytes).map_err(|_| HostError::HealthResponse)
    })
    .await
    .map_err(|_| HostError::HealthTimeout)?
}

#[cfg(test)]
mod tests;
