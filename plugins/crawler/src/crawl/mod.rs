//! Breadth-first crawl runner, queue state, hooks, artifacts, and page inspection helpers.

mod artifacts;
mod hooks;
mod page;
mod runner;
mod types;

pub use page::page_snapshot_script;
pub use runner::Crawler;
pub use types::{MAX_EDGES, MAX_QUEUE};
