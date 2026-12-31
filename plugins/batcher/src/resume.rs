//! The resume file: one JSON line for each job that finished well, so a second
//! run with the same jobs skips them.
//!
//! A line is `{"key": "<32 hex digits>", "index": 3}`. The key is a hash of the
//! runner and the job (see `job_key`); the file holds no job text. A job that
//! failed is not listed, so a second run tries it again. A line is written
//! after the job's record reached the sink, so a crash between the two runs
//! the job again instead of losing its record.

use std::collections::HashSet;
use std::fmt::Display;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use seleniumbase_rs_plugin::{PluginError, Result, lock_unpoisoned};
use serde::Deserialize;
use serde_json::json;

/// A line of the file. Other fields are allowed and ignored.
#[derive(Debug, Deserialize)]
struct Entry {
    key: String,
}

/// The file, read once and open for appending.
#[derive(Debug)]
pub(crate) struct ResumeLog {
    path: Arc<Path>,
    done: HashSet<String>,
    file: Arc<Mutex<File>>,
}

impl ResumeLog {
    /// Reads the file (a missing one is empty), checks that it can be appended
    /// to and creates it if needed.
    ///
    /// A last line cut off by a crash (no line break after it) is dropped from the
    /// file. Any
    /// other line that is not an entry is an error: the file is not ours.
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let cannot = |what: &str, error: &dyn Display| {
            PluginError::Config(format!(
                "batcher: cannot {what} the resume file `{}`: {error}",
                path.display()
            ))
        };
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
            Err(error) => return Err(cannot("read", &error)),
        };
        let complete = text.is_empty() || text.ends_with('\n');
        let kept = if complete {
            text.len()
        } else {
            // Drop the cut-off line, so that the next entry does not follow it.
            text.trim_end_matches(|c: char| c != '\n').len()
        };
        let mut done = HashSet::new();
        for (position, line) in text[..kept].lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let entry: Entry = serde_json::from_str(line).map_err(|error| {
                PluginError::config_source(
                    format!(
                        "batcher: line {} of the resume file `{}` is not an entry",
                        position + 1,
                        path.display()
                    ),
                    error,
                )
            })?;
            done.insert(entry.key);
        }
        if !complete {
            std::fs::write(path, &text[..kept]).map_err(|error| cannot("write", &error))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|error| cannot("open", &error))?;
        Ok(Self {
            path: Arc::from(path),
            done,
            file: Arc::new(Mutex::new(file)),
        })
    }

    /// Async wrapper over [`Self::open`] that offloads filesystem I/O onto a
    /// Tokio blocking thread.
    pub(crate) async fn open_async(path: PathBuf) -> Result<Self> {
        tokio::task::spawn_blocking(move || Self::open(&path))
            .await
            .map_err(|error| {
                PluginError::with_source("batcher: resume log open task failed", error)
            })?
    }

    /// Whether the job named `key` finished well in an earlier run.
    pub(crate) fn is_done(&self, key: &str) -> bool {
        self.done.contains(key)
    }

    /// How many jobs the file lists.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.done.len()
    }

    fn write_entry(file: &Mutex<File>, path: &Path, key: &str, index: usize) -> Result<()> {
        let line = format!("{}\n", json!({ "key": key, "index": index }));
        let mut guard = lock_unpoisoned(file);
        guard.write_all(line.as_bytes()).map_err(|error| {
            PluginError::with_source(
                format!("batcher: cannot write the resume file `{}`", path.display()),
                error,
            )
        })
    }

    /// Writes down that the job named `key`, number `index` of the input,
    /// finished well.
    #[cfg(test)]
    pub(crate) fn mark(&mut self, key: &str, index: usize) -> Result<()> {
        Self::write_entry(&self.file, &self.path, key, index)?;
        self.done.insert(key.to_owned());
        Ok(())
    }

    /// Async wrapper over [`Self::write_entry`] that offloads the append onto
    /// a Tokio blocking thread without holding any mutex across `.await`.
    pub(crate) async fn mark_async(&mut self, key: &str, index: usize) -> Result<()> {
        let file = Arc::clone(&self.file);
        let path = Arc::clone(&self.path);
        let owned_key = key.to_owned();
        tokio::task::spawn_blocking(move || Self::write_entry(&file, &path, &owned_key, index))
            .await
            .map_err(|error| {
                PluginError::with_source("batcher: resume log write task failed", error)
            })??;
        self.done.insert(key.to_owned());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A path in an isolated temporary directory removed when dropped.
    fn scratch(name: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(format!("{name}.jsonl"));
        (dir, path)
    }

    fn key(index: usize) -> String {
        format!("{index:032x}")
    }

    #[test]
    fn marks_survive_reopening_and_a_torn_last_line_is_dropped() {
        let (_dir, path) = scratch("torn");
        let mut log = ResumeLog::open(&path).expect("open file or resource");
        assert_eq!(log.len(), 0);
        log.mark(&key(1), 0).expect("mark should succeed");
        log.mark(&key(2), 1).expect("mark should succeed");
        drop(log);

        // Append a line without a newline so reopening exercises torn-write recovery.
        let mut text = std::fs::read_to_string(&path).expect("read file to string");
        text.push_str("{\"key\":\"000");
        std::fs::write(&path, text).expect("write test file");

        let log = ResumeLog::open(&path).expect("open file or resource");
        assert_eq!(log.len(), 2);
        assert!(log.is_done(&key(1)));
        assert!(log.is_done(&key(2)));
        assert!(!log.is_done(&key(3)));
        assert!(
            std::fs::read_to_string(&path)
                .expect("read file to string")
                .ends_with('\n')
        );
    }

    #[test]
    fn a_corrupt_complete_line_stops_the_run() {
        let (_dir, path) = scratch("corrupt");
        std::fs::write(&path, "not json at all\n").expect("write test file");
        let error = ResumeLog::open(&path).expect_err("ResumeLog::open should fail");
        assert!(error.to_string().contains("line 1"), "{error}");
    }

    #[test]
    fn empty_and_whitespace_lines_are_ignored() {
        let (_dir, path) = scratch("blanks");
        std::fs::write(&path, format!("\n{{\"key\":\"{}\"}}\n   \n", key(7)))
            .expect("write test file");
        let log = ResumeLog::open(&path).expect("open file or resource");
        assert_eq!(log.len(), 1);
        assert!(log.is_done(&key(7)));
    }

    #[test]
    fn missing_and_unwritable_paths_report_cleanly() {
        let (_dir, path) = scratch("absent");
        let log = ResumeLog::open(&path).expect("open file or resource");
        assert_eq!(log.len(), 0);
        drop(log);

        let folder = tempfile::tempdir().expect("tempdir");
        assert!(ResumeLog::open(folder.path()).is_err());
    }

    #[test]
    fn async_open_and_mark_persist_off_worker_thread() {
        let (_dir, path) = scratch("async_persist");
        seleniumbase_rs_plugin_testing::block_on(async {
            let mut log = ResumeLog::open_async(path.clone())
                .await
                .expect("ResumeLog::open_async should succeed");
            assert_eq!(log.len(), 0);
            log.mark_async(&key(11), 0)
                .await
                .expect("mark async should succeed");
            log.mark_async(&key(12), 1)
                .await
                .expect("mark async should succeed");
            drop(log);

            let reopened = ResumeLog::open_async(path.clone())
                .await
                .expect("ResumeLog::open_async should succeed");
            assert_eq!(reopened.len(), 2);
            assert!(reopened.is_done(&key(11)));
            assert!(reopened.is_done(&key(12)));
        });
    }
}
