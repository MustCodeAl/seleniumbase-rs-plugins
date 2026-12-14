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

use seleniumbase_rs_plugin::{PluginError, Result};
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
    path: PathBuf,
    done: HashSet<String>,
    file: File,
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
            path: path.to_owned(),
            done,
            file,
        })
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

    /// Writes down that the job named `key`, number `index` of the input,
    /// finished well.
    pub(crate) fn mark(&mut self, key: &str, index: usize) -> Result<()> {
        let line = format!("{}\n", json!({ "key": key, "index": index }));
        self.file.write_all(line.as_bytes()).map_err(|error| {
            PluginError::with_source(
                format!(
                    "batcher: cannot write the resume file `{}`",
                    self.path.display()
                ),
                error,
            )
        })?;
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
        let mut log = ResumeLog::open(&path).unwrap();
        assert_eq!(log.len(), 0);
        log.mark(&key(1), 0).unwrap();
        log.mark(&key(2), 1).unwrap();
        drop(log);

        // Append a line without a newline so reopening exercises torn-write recovery.
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str("{\"key\":\"000");
        std::fs::write(&path, text).unwrap();

        let log = ResumeLog::open(&path).unwrap();
        assert_eq!(log.len(), 2);
        assert!(log.is_done(&key(1)));
        assert!(log.is_done(&key(2)));
        assert!(!log.is_done(&key(3)));
        assert!(std::fs::read_to_string(&path).unwrap().ends_with('\n'));
    }

    #[test]
    fn a_corrupt_complete_line_stops_the_run() {
        let (_dir, path) = scratch("corrupt");
        std::fs::write(&path, "not json at all\n").unwrap();
        let error = ResumeLog::open(&path).unwrap_err();
        assert!(error.to_string().contains("line 1"), "{error}");
    }

    #[test]
    fn empty_and_whitespace_lines_are_ignored() {
        let (_dir, path) = scratch("blanks");
        std::fs::write(&path, format!("\n{{\"key\":\"{}\"}}\n   \n", key(7))).unwrap();
        let log = ResumeLog::open(&path).unwrap();
        assert_eq!(log.len(), 1);
        assert!(log.is_done(&key(7)));
    }

    #[test]
    fn missing_and_unwritable_paths_report_cleanly() {
        let (_dir, path) = scratch("absent");
        let log = ResumeLog::open(&path).unwrap();
        assert_eq!(log.len(), 0);
        drop(log);

        let folder = tempfile::tempdir().expect("tempdir");
        assert!(ResumeLog::open(folder.path()).is_err());
    }
}
