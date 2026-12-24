//! Result sinks, interactive prompts, scoped artifact writers, and batch job runner traits.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use async_trait::async_trait;
use serde_json::Value;

use crate::error::{PluginError, Result};
use crate::handles::PageHandle;

/// Where a task writes its results, one JSON value at a time. On the command
/// line it is a JSONL file; in an MCP client it is progress.
pub trait Sink: Send + Sync {
    /// Records one result.
    ///
    /// # Errors
    ///
    /// If the result could not be written.
    fn record(&self, line: &Value) -> Result<()>;
}

/// A sink that drops everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullSink;

impl Sink for NullSink {
    fn record(&self, _line: &Value) -> Result<()> {
        Ok(())
    }
}

/// How a task asks a person to do something in the browser, such as signing
/// in, and waits until they are done.
#[async_trait]
pub trait Prompt: Send + Sync {
    /// Shows `message` and waits until the person is done. `page` is the tab
    /// they work in.
    ///
    /// # Errors
    ///
    /// If nobody can be asked, or the wait ended.
    async fn wait(&self, message: &str, page: &dyn PageHandle) -> Result<()>;
}

/// A prompt for hosts where no person is at the keyboard: waiting fails.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPrompt;

#[async_trait]
impl Prompt for NoPrompt {
    async fn wait(&self, _message: &str, _page: &dyn PageHandle) -> Result<()> {
        Err(PluginError::unsupported("waiting for a person"))
    }
}

/// One kind of job a batching plugin can hand out, such as fetching a URL.
#[async_trait]
pub trait JobRunner: Send + Sync {
    /// Runs `job` in `page`, which the caller opened and will close.
    ///
    /// # Errors
    ///
    /// If the job failed.
    async fn run_job(&self, page: &dyn PageHandle, job: &Value) -> Result<Value>;
}

/// Validates that `relative_path` is a safe relative artifact path without
/// NUL bytes, backslashes, root prefixes, `.` or `..` segments.
///
/// # Errors
///
/// Returns [`PluginError::Config`] when `relative_path` is empty or unsafe.
pub fn validate_artifact_path(relative_path: &str) -> Result<&Path> {
    if relative_path.is_empty() {
        return Err(PluginError::Config(
            "artifact path must not be empty".to_owned(),
        ));
    }
    if relative_path.contains('\0') {
        return Err(PluginError::Config(
            "artifact path must not contain NUL bytes".to_owned(),
        ));
    }
    if relative_path.contains('\\') {
        return Err(PluginError::Config(
            "artifact path must use `/` separators, not `\\`".to_owned(),
        ));
    }
    let path = Path::new(relative_path);
    let mut has_component = false;
    for component in path.components() {
        match component {
            Component::Normal(_) => has_component = true,
            _ => {
                return Err(PluginError::Config(format!(
                    "artifact path `{relative_path}` must be a clean relative path"
                )));
            }
        }
    }
    if !has_component {
        return Err(PluginError::Config(format!(
            "artifact path `{relative_path}` must name a file"
        )));
    }
    Ok(path)
}

/// Scoped artifact writer provided to tasks holding
/// [`Capability::ArtifactsWrite`](crate::Capability::ArtifactsWrite).
pub trait ArtifactWriter: Send + Sync {
    /// Writes `bytes` to `relative_path` under the run's artifact output root.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if `relative_path` is invalid or writing fails.
    fn write(&self, relative_path: &str, bytes: &[u8]) -> Result<()>;
}

/// Filesystem-backed [`ArtifactWriter`] rooted at a single output directory.
#[derive(Clone, Debug)]
pub struct DirArtifactWriter {
    root: PathBuf,
}

impl DirArtifactWriter {
    /// Creates a writer that writes validated relative paths under `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// The output root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl ArtifactWriter for DirArtifactWriter {
    fn write(&self, relative_path: &str, bytes: &[u8]) -> Result<()> {
        let rel = validate_artifact_path(relative_path)?;
        let dest = self.root.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| PluginError::with_source("artifact mkdir failed", e))?;
        }
        std::fs::write(&dest, bytes)
            .map_err(|e| PluginError::with_source("artifact write failed", e))
    }
}

/// In-memory [`ArtifactWriter`] for unit and integration tests.
#[derive(Debug, Default)]
pub struct MemoryArtifactWriter {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MemoryArtifactWriter {
    /// Creates an empty in-memory artifact store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cloned copy of the artifact stored at `relative_path`, if any.
    #[must_use]
    pub fn get(&self, relative_path: &str) -> Option<Vec<u8>> {
        crate::lock_unpoisoned(&self.files)
            .get(relative_path)
            .cloned()
    }

    /// Snapshots all stored artifacts keyed by relative path.
    #[must_use]
    pub fn files(&self) -> BTreeMap<String, Vec<u8>> {
        crate::lock_unpoisoned(&self.files).clone()
    }
}

impl ArtifactWriter for MemoryArtifactWriter {
    fn write(&self, relative_path: &str, bytes: &[u8]) -> Result<()> {
        let _rel = validate_artifact_path(relative_path)?;
        crate::lock_unpoisoned(&self.files).insert(relative_path.to_owned(), bytes.to_vec());
        Ok(())
    }
}
