//! Crawlee-inspired storage primitives: [`RequestQueue`], [`Dataset`], and [`KeyValueStore`].

mod dataset;
mod kv;
mod queue;

use std::fs;
use std::path::{Path, PathBuf};

use seleniumbase_rs_plugin::PluginError;

pub use dataset::Dataset;
pub use kv::KeyValueStore;
pub use queue::{EnqueueReport, QueueOrder, ReclaimOutcome, RequestQueue};

/// Maximum serialized storage file size loaded from disk (64 MiB).
pub const MAX_STORAGE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_KV_KEY_LEN: usize = 128;

/// Failure returned by [`RequestQueue`], [`Dataset`], or [`KeyValueStore`] operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StorageError {
    /// Filesystem I/O failure with path context and preserved underlying error.
    #[error("storage I/O error at `{path}`: {source}")]
    Io {
        /// Affected filesystem path.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },
    /// JSON encoding or decoding failure.
    #[error("storage JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Invalid key name supplied to [`KeyValueStore`].
    #[error("invalid storage key `{key}`: {reason}")]
    InvalidKey {
        /// Rejected key string.
        key: String,
        /// Explanation of why the key is rejected.
        reason: &'static str,
    },
    /// File exceeded [`MAX_STORAGE_BYTES`].
    #[error("storage file `{path}` exceeds size limit of {max_bytes} bytes")]
    TooLarge {
        /// Path of the oversized file.
        path: PathBuf,
        /// Maximum permitted size in bytes.
        max_bytes: u64,
    },
}

impl From<StorageError> for PluginError {
    fn from(error: StorageError) -> Self {
        Self::from_source(error)
    }
}

pub(super) fn io_err(path: &Path, source: std::io::Error) -> StorageError {
    StorageError::Io {
        path: path.to_path_buf(),
        source,
    }
}

pub(super) fn atomic_write(path: &Path, bytes: &[u8]) -> std::result::Result<(), StorageError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| io_err(parent, source))?;
    }
    let mut temp_name = path.file_name().unwrap_or_default().to_os_string();
    temp_name.push(".tmp");
    let temp = path.with_file_name(temp_name);
    fs::write(&temp, bytes).map_err(|source| io_err(&temp, source))?;
    if let Err(source) = fs::rename(&temp, path) {
        if let Err(cleanup_error) = fs::remove_file(&temp)
            && cleanup_error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::debug!(
                path = %temp.display(),
                error = %cleanup_error,
                "failed to remove temporary storage file after rename error"
            );
        }
        return Err(io_err(path, source));
    }
    Ok(())
}

pub(super) fn read_bounded(path: &Path) -> std::result::Result<Vec<u8>, StorageError> {
    let meta = fs::metadata(path).map_err(|source| io_err(path, source))?;
    if meta.len() > MAX_STORAGE_BYTES {
        return Err(StorageError::TooLarge {
            path: path.to_path_buf(),
            max_bytes: MAX_STORAGE_BYTES,
        });
    }
    fs::read(path).map_err(|source| io_err(path, source))
}

pub(super) fn validate_kv_key(key: &str) -> std::result::Result<(), StorageError> {
    if key.is_empty() {
        return Err(StorageError::InvalidKey {
            key: key.to_owned(),
            reason: "key must not be empty",
        });
    }
    if key.len() > MAX_KV_KEY_LEN {
        return Err(StorageError::InvalidKey {
            key: key.to_owned(),
            reason: "key exceeds 128 bytes",
        });
    }
    if key == "."
        || key == ".."
        || key.contains("..")
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(StorageError::InvalidKey {
            key: key.to_owned(),
            reason: "key may contain only ASCII letters, digits, `.`, `_`, and `-` without `..`",
        });
    }
    Ok(())
}
