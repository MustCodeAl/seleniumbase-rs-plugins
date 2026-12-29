//! Crawlee-inspired crawl primitives: requests, storages, routing, sessions, proxies,
//! adaptive concurrency, and statistics.

pub mod autoscaled;
pub mod proxy;
pub mod request;
pub mod router;
pub mod session_pool;
pub mod statistics;
pub mod storages;
