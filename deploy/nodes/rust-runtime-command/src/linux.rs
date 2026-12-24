use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Write;
use std::path::{Component, Path};

use rustix::fd::OwnedFd;
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, RenameFlags, Stat};
use rustix::io::Errno;

use crate::CommandError;

fn directory_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn effective_owner(stat: &Stat) -> bool {
    stat.st_uid == rustix::process::geteuid().as_raw()
}

fn same_inode(left: &Stat, right: &Stat) -> bool {
    left.st_dev == right.st_dev && left.st_ino == right.st_ino
}

// Same root/current-euid and sticky-ancestor policy as runtime-host. Root and
// the same UID are trusted; these checks are not isolation from those users.
fn validate_ancestor(directory: &OwnedFd) -> Result<(), CommandError> {
    let stat = fs::fstat(directory).map_err(|_| CommandError::ConfigIo)?;
    if (stat.st_uid != 0 && !effective_owner(&stat))
        || (stat.st_mode & 0o022 != 0 && stat.st_mode & 0o1000 == 0)
    {
        return Err(CommandError::InvalidPermissions);
    }
    Ok(())
}

fn private_directory(path: &Path) -> Result<OwnedFd, CommandError> {
    let start = if path.is_absolute() { "/" } else { "." };
    let mut directory =
        fs::open(start, directory_flags(), Mode::empty()).map_err(|_| CommandError::InvalidPath)?;
    validate_ancestor(&directory)?;
    for part in path.components() {
        let name = match part {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => name,
            _ => return Err(CommandError::InvalidPath),
        };
        directory = fs::openat(&directory, name, directory_flags(), Mode::empty())
            .map_err(|_| CommandError::InvalidPath)?;
        validate_ancestor(&directory)?;
    }
    let stat = fs::fstat(&directory).map_err(|_| CommandError::ConfigIo)?;
    if !effective_owner(&stat) || stat.st_mode & 0o7777 != 0o700 {
        return Err(CommandError::InvalidPermissions);
    }
    Ok(directory)
}

struct StagedFile {
    directory: OwnedFd,
    file: File,
    name: OsString,
    identity: Stat,
    keep: bool,
}

impl StagedFile {
    fn create(directory: OwnedFd) -> Result<Self, CommandError> {
        for _ in 0..16 {
            let mut random = [0u8; 16];
            getrandom::fill(&mut random).map_err(|_| CommandError::ConfigIo)?;
            let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
            let name = OsString::from(format!(".jz-config-{suffix}.tmp"));
            let fd = match fs::openat(
                &directory,
                &name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            ) {
                Ok(fd) => fd,
                Err(Errno::EXIST) => continue,
                Err(_) => return Err(CommandError::ConfigIo),
            };
            // If fstat fails there is no proven identity: do not unlink a name.
            let identity = fs::fstat(&fd).map_err(|_| CommandError::ConfigIo)?;
            let staged = Self {
                directory,
                file: File::from(fd),
                name,
                identity,
                keep: false,
            };
            fs::fchmod(&staged.file, Mode::from_raw_mode(0o600))
                .map_err(|_| CommandError::ConfigIo)?;
            staged.verify()?;
            return Ok(staged);
        }
        Err(CommandError::ConfigIo)
    }

    fn verify(&self) -> Result<(), CommandError> {
        let stat = fs::fstat(&self.file).map_err(|_| CommandError::ConfigIo)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1 {
            return Err(CommandError::InvalidFile);
        }
        if !effective_owner(&stat) || stat.st_mode & 0o7777 != 0o600 {
            return Err(CommandError::InvalidPermissions);
        }
        let named = fs::statat(&self.directory, &self.name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| CommandError::PathConflict)?;
        if !same_inode(&self.identity, &stat) || !same_inode(&stat, &named) {
            return Err(CommandError::PathConflict);
        }
        Ok(())
    }

    fn publish(&mut self, name: &OsStr) -> Result<(), CommandError> {
        self.verify()?;
        fs::renameat_with(
            &self.directory,
            &self.name,
            &self.directory,
            name,
            RenameFlags::NOREPLACE,
        )
        .map_err(|error| {
            if error == Errno::EXIST {
                CommandError::AlreadyExists
            } else {
                CommandError::ConfigIo
            }
        })?;
        // Track the published name before any fallible operation can unwind.
        self.name = name.to_owned();
        fs::fsync(&self.directory).map_err(|_| CommandError::ConfigIo)?;
        self.verify()?;
        self.keep = true;
        Ok(())
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        if let Ok(current) = fs::statat(&self.directory, &self.name, AtFlags::SYMLINK_NOFOLLOW) {
            if same_inode(&self.identity, &current)
                && FileType::from_raw_mode(current.st_mode) == FileType::RegularFile
                && effective_owner(&current)
            {
                let _ = fs::unlinkat(&self.directory, &self.name, AtFlags::empty());
            }
        }
    }
}

pub(super) fn write_config(path: &Path, bytes: &[u8]) -> Result<(), CommandError> {
    // Path component iteration normalizes a trailing separator/".". Reject
    // directory-shaped inputs rather than changing their filesystem meaning.
    let raw_path = path.as_os_str().as_encoded_bytes();
    if raw_path.ends_with(b"/") || raw_path.ends_with(b"/.") {
        return Err(CommandError::InvalidPath);
    }
    let name = path.file_name().ok_or(CommandError::InvalidPath)?;
    let parent = path.parent().ok_or(CommandError::InvalidPath)?;
    let directory = private_directory(parent)?;
    // Check before creating a secret-bearing stage, but the later NOREPLACE is
    // still mandatory because another creator can race this inspection.
    match fs::statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => return Err(CommandError::AlreadyExists),
        Err(Errno::NOENT) => {}
        Err(_) => return Err(CommandError::ConfigIo),
    }
    let mut staged = StagedFile::create(directory)?;
    staged
        .file
        .write_all(bytes)
        .map_err(|_| CommandError::ConfigIo)?;
    staged.file.sync_all().map_err(|_| CommandError::ConfigIo)?;
    let current_parent = private_directory(parent)?;
    if !same_inode(
        &fs::fstat(&staged.directory).map_err(|_| CommandError::ConfigIo)?,
        &fs::fstat(current_parent).map_err(|_| CommandError::ConfigIo)?,
    ) {
        return Err(CommandError::PathConflict);
    }
    staged.publish(name)
}

#[cfg(test)]
mod tests;
