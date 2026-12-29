//! Atomic `0600` private-file writes shared by disk-backed plugin stores.

use std::fs;
use std::io::{self, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// Permission policy for [`write_atomic_private`] on non-Unix platforms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PrivateFilePolicy {
    /// Enforce Unix `0600` mode; return [`std::io::ErrorKind::Unsupported`] on non-Unix targets.
    RequireUnix,
    /// Enforce Unix `0600` mode on Unix and fall back to default file creation on non-Unix targets.
    BestEffort,
}

/// Atomically writes `bytes` to `target` via a sibling temporary file in `dir`,
/// setting `0600` permissions on Unix and `sync_all()` before renaming.
///
/// # Errors
///
/// Returns an [`std::io::Error`] if creating, writing, syncing, or renaming the
/// temporary file fails, or [`std::io::ErrorKind::Unsupported`] on non-Unix
/// targets when `policy` is [`PrivateFilePolicy::RequireUnix`]. On failure the
/// temporary file is removed best-effort.
pub fn write_atomic_private(
    dir: &Path,
    target: &Path,
    bytes: &[u8],
    policy: PrivateFilePolicy,
) -> io::Result<()> {
    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
    const MAX_ATTEMPTS: usize = 16;

    #[cfg(not(unix))]
    if policy == PrivateFilePolicy::RequireUnix {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "private file persistence requires Unix file permissions",
        ));
    }
    #[cfg(unix)]
    let _ = policy;

    let stem = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file");
    let pid = std::process::id();

    let mut temp_path = None;
    let mut created_file = None;
    for _ in 0..MAX_ATTEMPTS {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!(".{stem}.{pid}.{seq}.tmp"));
        match create_private_temp_file(&candidate) {
            Ok(file) => {
                temp_path = Some(candidate);
                created_file = Some(file);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }

    let (Some(temp), Some(mut file)) = (temp_path, created_file) else {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate unique temporary file",
        ));
    };

    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        cleanup_temp_file(&temp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&temp, target) {
        cleanup_temp_file(&temp);
        return Err(err);
    }
    Ok(())
}

fn cleanup_temp_file(temp: &Path) {
    if let Err(err) = fs::remove_file(temp)
        && err.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(
            path = %temp.display(),
            error = %err,
            "failed to remove temporary file after atomic write error"
        );
    }
}

#[cfg(unix)]
fn create_private_temp_file(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    const PRIVATE_FILE_MODE: u32 = 0o600;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_FILE_MODE)
        .open(path)
}

#[cfg(not(unix))]
fn create_private_temp_file(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_atomic_private_persists_with_0600_permissions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("entry.json");
        write_atomic_private(
            dir.path(),
            &target,
            b"secret-data",
            PrivateFilePolicy::RequireUnix,
        )
        .expect("atomic write");
        assert_eq!(
            fs::read(&target).expect("read written file"),
            b"secret-data"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&target)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "private file must be 0600");
        }
    }
}
