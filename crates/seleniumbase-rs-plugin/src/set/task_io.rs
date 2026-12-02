//! Result sinks, interactive prompts, and batch job runner traits.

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
