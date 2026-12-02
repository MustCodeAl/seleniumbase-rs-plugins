//! Guarded handle wrappers and Chrome DevTools Protocol policy rules.

pub(crate) mod cdp;
pub(crate) mod handles;

pub use cdp::cdp_policy;
pub use handles::Guarded;
