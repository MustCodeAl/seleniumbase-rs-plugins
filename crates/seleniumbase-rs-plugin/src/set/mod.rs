//! Plugin trait, task context, and [`PluginSet`] orchestration.

mod audit;
mod core;
mod nav;
mod task_io;
mod testhook;
mod verify;

pub use audit::AuditRow;
pub use core::{Plugin, PluginSet, PluginSetBuilder, Task, TaskContext};
pub use nav::{MAX_REDIRECTS, NavDecision, NavOrigin, NavOutcome, Navigation};
pub use task_io::{
    ArtifactWriter, DirArtifactWriter, JobRunner, MemoryArtifactWriter, NoPrompt, NullSink, Prompt,
    Sink, validate_artifact_path,
};
pub use testhook::{TestInfo, TestOutcome, TestVerdict};
