//! Breadth-first crawl runner, queue state, and page inspection helpers.

mod page;
mod runner;
mod types;

pub use runner::Crawler;
pub use types::{MAX_EDGES, MAX_QUEUE};
