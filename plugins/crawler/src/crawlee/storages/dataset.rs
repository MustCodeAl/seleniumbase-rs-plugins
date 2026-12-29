//! Structured item sink [`Dataset`] exporting JSON and JSON Lines.

use std::path::Path;

use serde_json::Value;

use super::{StorageError, atomic_write};

/// Structured item sink collecting scraped records and exporting JSON or JSONL.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dataset {
    items: Vec<Value>,
}

impl Dataset {
    /// Creates an empty [`Dataset`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends one structured JSON record.
    pub fn push_data(&mut self, item: Value) {
        self.items.push(item);
    }

    /// Appends a batch of structured JSON records.
    pub fn push_batch(&mut self, items: impl IntoIterator<Item = Value>) {
        self.items.extend(items);
    }

    /// Returns all stored records in insertion order.
    #[must_use]
    pub fn items(&self) -> &[Value] {
        &self.items
    }

    /// Number of stored records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` if no records have been pushed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Removes all stored records.
    pub fn clear(&mut self) {
        self.items.clear();
    }

    /// Encodes all items as newline-delimited JSON (JSONL).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Json`] if any item fails serialization.
    pub fn to_jsonl_string(&self) -> std::result::Result<String, StorageError> {
        let mut out = String::new();
        for item in &self.items {
            out.push_str(&serde_json::to_string(item)?);
            out.push('\n');
        }
        Ok(out)
    }

    /// Atomically exports all items to `path` as JSON Lines (`.jsonl`).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if serialization or disk write fails.
    pub fn export_jsonl(&self, path: &Path) -> std::result::Result<(), StorageError> {
        let text = self.to_jsonl_string()?;
        atomic_write(path, text.as_bytes())
    }

    /// Atomically exports all items to `path` as a pretty-printed JSON array.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if serialization or disk write fails.
    pub fn export_json(&self, path: &Path) -> std::result::Result<(), StorageError> {
        let bytes = serde_json::to_vec_pretty(&self.items)?;
        atomic_write(path, &bytes)
    }
}
