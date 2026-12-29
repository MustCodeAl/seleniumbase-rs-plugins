//! Typed in-memory and disk-backed [`KeyValueStore`].

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use serde::Serialize;
use serde::de::DeserializeOwned;

use super::{StorageError, atomic_write, io_err, read_bounded, validate_kv_key};

/// Typed key-value artifact store supporting in-memory or disk-backed storage.
#[derive(Clone, Debug, Default)]
pub struct KeyValueStore {
    root: Option<PathBuf>,
    entries: BTreeMap<String, Vec<u8>>,
}

impl KeyValueStore {
    /// Creates an in-memory [`KeyValueStore`].
    #[must_use]
    pub fn in_memory() -> Self {
        Self::default()
    }

    /// Opens (or creates) a disk-backed [`KeyValueStore`] rooted at `dir`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if creating or reading `dir` fails.
    pub fn open(dir: impl Into<PathBuf>) -> std::result::Result<Self, StorageError> {
        let root = dir.into();
        fs::create_dir_all(&root).map_err(|source| io_err(&root, source))?;
        let mut entries = BTreeMap::new();
        for entry in fs::read_dir(&root).map_err(|source| io_err(&root, source))? {
            let entry = entry.map_err(|source| io_err(&root, source))?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
                || validate_kv_key(&name).is_err()
            {
                continue;
            }
            let bytes = read_bounded(&path)?;
            entries.insert(name, bytes);
        }
        Ok(Self {
            root: Some(root),
            entries,
        })
    }

    /// Stores raw bytes under `key` (persisting atomically when disk-backed).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidKey`] for unsafe keys or [`StorageError::Io`] on write failure.
    pub fn set_bytes(
        &mut self,
        key: &str,
        bytes: impl Into<Vec<u8>>,
    ) -> std::result::Result<(), StorageError> {
        validate_kv_key(key)?;
        let data = bytes.into();
        if let Some(root) = &self.root {
            atomic_write(&root.join(key), &data)?;
        }
        self.entries.insert(key.to_owned(), data);
        Ok(())
    }

    /// Retrieves raw bytes stored under `key`, if present.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidKey`] if `key` is invalid.
    pub fn get_bytes(&self, key: &str) -> std::result::Result<Option<Vec<u8>>, StorageError> {
        validate_kv_key(key)?;
        Ok(self.entries.get(key).cloned())
    }

    /// Serializes `value` as JSON and stores it under `key`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on invalid key, serialization failure, or disk I/O error.
    pub fn set_json<T: Serialize>(
        &mut self,
        key: &str,
        value: &T,
    ) -> std::result::Result<(), StorageError> {
        let bytes = serde_json::to_vec_pretty(value)?;
        self.set_bytes(key, bytes)
    }

    /// Deserializes a JSON value stored under `key`, returning `Ok(None)` if absent.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on invalid key or JSON deserialization failure.
    pub fn get_json<T: DeserializeOwned>(
        &self,
        key: &str,
    ) -> std::result::Result<Option<T>, StorageError> {
        let Some(bytes) = self.get_bytes(key)? else {
            return Ok(None);
        };
        let decoded = serde_json::from_slice(&bytes)?;
        Ok(Some(decoded))
    }

    /// Removes `key` from the store (and deletes its disk file if present).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on invalid key or disk deletion error.
    pub fn remove(&mut self, key: &str) -> std::result::Result<bool, StorageError> {
        validate_kv_key(key)?;
        let existed = self.entries.remove(key).is_some();
        if let Some(root) = &self.root {
            let path = root.join(key);
            if let Err(source) = fs::remove_file(&path)
                && source.kind() != std::io::ErrorKind::NotFound
            {
                return Err(io_err(&path, source));
            }
        }
        Ok(existed)
    }

    /// Lists all keys currently stored in lexicographical order.
    #[must_use]
    pub fn keys(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    /// Number of keys currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no keys are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
