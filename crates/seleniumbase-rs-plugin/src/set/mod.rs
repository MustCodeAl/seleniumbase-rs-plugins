//! Plugin trait, task context, and [`PluginSet`] orchestration.

#[cfg(not(target_arch = "wasm32"))]
mod atomic_file;
mod audit;
mod builder;
mod core;
mod entry;
mod hooks;
mod lifecycle;
mod nav;
mod network;
mod origin;
mod quick;
mod task_io;
mod testhook;
mod verify;

#[cfg(not(target_arch = "wasm32"))]
pub use atomic_file::{PrivateFilePolicy, write_atomic_private};
pub use audit::AuditRow;
pub use core::{Plugin, PluginSet, PluginSetBuilder, Task, TaskContext};
pub use nav::{MAX_REDIRECTS, NavDecision, NavOrigin, NavOutcome, Navigation};
pub use origin::{HttpScheme, OriginError, format_http_origin, http_origin, url_origin};
pub use quick::QuickPlugin;
pub use task_io::{
    ArtifactWriter, DirArtifactWriter, JobRunner, MemoryArtifactWriter, NoPrompt, NullSink, Prompt,
    Sink, validate_artifact_path,
};
pub use testhook::{TestInfo, TestOutcome, TestVerdict};
