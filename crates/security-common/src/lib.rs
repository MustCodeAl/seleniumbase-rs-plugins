//! Shared internal utilities for `seleniumbase-rs` security community plugins
//! (`burp`, `zap`, and `owasp`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

#[cfg(feature = "proxy")]
pub mod proxy;
pub mod sarif;
