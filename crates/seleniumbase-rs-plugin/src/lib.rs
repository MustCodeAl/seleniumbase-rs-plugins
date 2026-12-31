//! The plugin API of [seleniumbase-rs](https://github.com/MustCodeAl/seleniumbase-rs).
//!
//! A plugin is a type that implements [`Plugin`]. Its hooks run at fixed points:
//! before a browser starts ([`Plugin::before_launch`]), once it runs
//! ([`Plugin::on_browser`]), for every new tab ([`Plugin::on_page_created`]) and
//! before it closes ([`Plugin::on_close`]). Every hook is optional. A
//! [`PluginSet`] holds the plugins a program uses, checks their dependencies and
//! requirements, and calls them in order; seleniumbase-rs calls the set.
//!
//! A plugin depends only on this crate, never on seleniumbase-rs: the browser
//! and the tab reach it as [`BrowserHandle`] and [`PageHandle`], which both of
//! seleniumbase-rs's engines implement. `seleniumbase-rs-plugin-testing` has
//! recording fakes of them, so a plugin is tested without a browser.
//!
//! For everyday plugin authoring, import [`prelude`] (`use seleniumbase_rs_plugin::prelude::*;`). For one-off launch
//! switches, init scripts, and URL rules without implementing [`Plugin`], see
//! [`QuickPlugin`].
//!
//! # Example
//!
//! ```
//! use seleniumbase_rs_plugin::{async_trait, PageHandle, Plugin, PluginSet, Result};
//!
//! struct Hello;
//!
//! #[async_trait]
//! impl Plugin for Hello {
//!     fn name(&self) -> &str {
//!         "hello"
//!     }
//!
//!     async fn on_page_created(&self, page: &dyn PageHandle) -> Result<()> {
//!         page.add_init_script("console.log('hello from a plugin')").await
//!     }
//! }
//!
//! let set = PluginSet::new().with(Hello)?;
//! assert_eq!(set.names(), ["hello"]);
//! # Ok::<(), seleniumbase_rs_plugin::PluginError>(())
//! ```

//! # More hooks
//!
//! Since 0.1.3 a plugin can also watch and steer what the browser does:
//!
//! - **Navigation.** [`Plugin::before_navigate`] may let a navigation the
//!   program starts go on, redirect it or cancel it; [`Plugin::after_navigate`]
//!   sees how it ended.
//! - **Network.** [`Plugin::network`] declares what the plugin cares about:
//!   rules the host runs (block a URL, add a header) and filters for
//!   [`Plugin::on_request`] (may block) and [`Plugin::on_response`] (only
//!   watches). The host merges the declarations of all plugins
//!   ([`PluginSet::interest`]) so the browser pauses only matching requests.
//! - **Contexts.** [`Plugin::before_context`] changes the settings of a new
//!   browser context, such as its proxy; [`Plugin::on_context_created`] and
//!   [`Plugin::on_context_closed`] follow it.
//! - **Tests.** [`Plugin::on_test_end`] sees a finished test, with its page
//!   still open, and may fail it.
//! - **Tasks.** [`Plugin::task`] is work the user starts by name, and
//!   [`Plugin::job_runner`] a kind of job that a batching plugin hands out.
//!
//! Each hook that matters for security sits behind a capability: a plugin that
//! does not hold [`Capability::Contexts`], [`Capability::NetIntercept`],
//! [`Capability::NetObserve`] or [`Capability::TestHooks`] is not called for
//! the hooks they guard. Every new trait method has a default body, so a plugin
//! written for 0.1.0 compiles and behaves as before.
//!
//! ```
//! use seleniumbase_rs_plugin::{
//!     async_trait, Capability, Category, Metadata, NavDecision, Navigation, NetRule,
//!     NetworkInterest, PageHandle, Plugin, PluginSet, RequestDecision, RequestFilter,
//!     RequestView, ResourceKind, Result,
//! };
//! use seleniumbase_rs_plugin_testing::{block_on, drive_request, RecordingPage};
//!
//! /// Keeps tests away from production and blocks a tracker.
//! struct Fence;
//!
//! #[async_trait]
//! impl Plugin for Fence {
//!     fn name(&self) -> &str {
//!         "fence"
//!     }
//!
//!     fn metadata(&self) -> Metadata {
//!         Metadata::new(Category::Core).capability(Capability::NetIntercept)
//!     }
//!
//!     // The host blocks these without calling the plugin.
//!     fn network(&self) -> NetworkInterest {
//!         NetworkInterest::none().rule(NetRule::block(
//!             RequestFilter::any().url("https://tracker.example/*"),
//!         ))
//!     }
//!
//!     async fn before_navigate(
//!         &self,
//!         _page: &dyn PageHandle,
//!         navigation: &Navigation,
//!     ) -> Result<NavDecision> {
//!         Ok(if navigation.url.starts_with("https://prod.example/") {
//!             NavDecision::Cancel("tests must not touch production".into())
//!         } else {
//!             NavDecision::Continue
//!         })
//!     }
//! }
//!
//! let set = PluginSet::strict().with(Fence)?;
//!
//! let page = RecordingPage::new();
//! let error = block_on(set.before_navigate(&page, &Navigation::program("https://prod.example/pay")))
//!     .expect_err("navigation to production should be cancelled");
//! assert_eq!(
//!     error.to_string(),
//!     "navigation to https://prod.example/pay cancelled by plugin fence: tests must not touch production"
//! );
//!
//! let request = RequestView::new("https://tracker.example/t.js", "GET", ResourceKind::Script);
//! assert!(matches!(drive_request(&set, request), RequestDecision::Block(_)));
//! # Ok::<(), seleniumbase_rs_plugin::PluginError>(())
//! ```

#![forbid(unsafe_code)]

mod capability;
pub mod config;
mod error;
mod guard;
mod handles;
mod host;
mod launch;
mod metadata;
mod network;
mod policy;
pub mod prelude;
mod set;
pub mod switch_policy;
mod timer;
#[cfg(feature = "wasm")]
pub mod wasm;

pub use async_trait::async_trait;
pub use capability::{
    Capability, CapabilitySet, Enforcement, HostScope, NetScope, ParseCapabilityError, PathScope,
    RawKind, Risk, RuntimeKind,
};
/// Pure-Rust X.509 certificate SPKI SHA-256 pin extraction and validation.
pub use seleniumbase_rs_cert_trust as cert_trust;

pub use config::{Configurable, Descriptor, PluginSpec, Registry};
pub use error::{PluginError, Result};
pub use guard::{Guarded, cdp_policy};
pub use handles::{
    BrowserFamily, BrowserHandle, BrowserId, ContextHandle, ContextId, ContextSettings, Engine,
    ExtensionWorker, LoadedExtension, PageHandle, PageId,
};
pub use host::{HostInfo, HostKind};
pub use launch::{
    CaptchaOutcome, CaptchaSignal, ConnectionMode, DisplayMode, HumanInputRequest, LaunchContext,
    LaunchSettings, Package, ProfileView, Requirements, WebRtcPolicy,
};
pub use metadata::{
    Budgets, Category, Metadata, OptionRequirement, OptionSpec, OptionType, Phase, Seals,
};
pub use network::{
    BodyTruncation, FulfilledResponse, NavigationKind, NetRule, NetworkInterest, Outcome,
    ProtocolEvent, REDACTED, RequestDecision, RequestFilter, RequestView, ResourceKind,
    ResponseView, RuleAction, glob_match,
};
pub use seleniumbase_rs_cert_trust::{
    CertTrustError, SPKI_SHA256_PIN_LEN, is_valid_spki_sha256_pin, merge_spki_pins,
    spki_sha256_pin_from_cert_bytes, spki_sha256_pin_from_der, spki_sha256_pin_from_pem,
    spki_sha256_pins_from_bytes, spki_sha256_pins_from_pem, validate_spki_sha256_pin,
};
pub use set::QuickPlugin;
pub use set::{
    ArtifactWriter, AuditRow, DirArtifactWriter, HttpScheme, JobRunner, MAX_REDIRECTS,
    MemoryArtifactWriter, NavDecision, NavOrigin, NavOutcome, Navigation, NoPrompt, NullSink,
    OriginError, Plugin, PluginSet, PluginSetBuilder, Prompt, Sink, Task, TaskContext, TestInfo,
    TestOutcome, TestVerdict, format_http_origin, http_origin, url_origin, validate_artifact_path,
};
#[cfg(not(target_arch = "wasm32"))]
pub use set::{PrivateFilePolicy, write_atomic_private};
pub use timer::{Clock, Timer, try_join_all};

/// Acquires a [`std::sync::Mutex`] guard, recovering cleanly if another task panicked while
/// holding the lock.
///
/// Centralized here so individual plugins do not scatter `PoisonError::into_inner` calls across
/// hook implementations; every caller holds the guard only for short in-memory state updates.
#[expect(
    clippy::disallowed_methods,
    reason = "centralized single-operation lock helper so a panicking hook does not poison plugin state"
)]
pub fn lock_unpoisoned<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
