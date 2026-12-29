//! Containerized persistent session storage: cookies, per-origin Web Storage
//! (`localStorage` and `sessionStorage`), open tab URLs, container identity
//! metadata, and TTL expiry.
//!
//! Files are written atomically with owner-only (`0600`) permissions on Unix.
//! Cookie values and storage values are credentials and are never printed in
//! errors, logs, or `Debug` output.

mod cookies;
mod store;
mod types;

pub(crate) use cookies::{capture_cookies, restore_cookies};
pub(crate) use store::Store;
pub use types::{ContainerIdentity, OriginStorage, SaveSummary};
pub(crate) use types::{ContainerSnapshot, is_http_url, unix_millis};

pub(crate) const MS_PER_SECOND: u64 = 1_000;
