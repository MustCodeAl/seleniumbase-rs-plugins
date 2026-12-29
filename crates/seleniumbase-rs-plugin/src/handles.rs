//! Browser, context, and tab handles exposed to plugins.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;

use crate::error::{PluginError, Result};
use crate::timer::Clock;

/// Which of seleniumbase-rs's engines runs the browser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Engine {
    /// The pure Chrome DevTools Protocol engine (`sb_cdp`).
    Cdp,
    /// The WebDriver engine (`BaseCase`).
    WebDriver,
}

/// The family of the browser a plugin runs with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum BrowserFamily {
    /// Chrome, Chromium, Edge, Brave, Opera.
    #[default]
    Chromium,
    /// Mozilla Firefox and Gecko-based browsers.
    Firefox,
    /// Apple Safari and WebKit-based browsers.
    Safari,
    /// A webview embedded in an app, such as Tauri's.
    Embedded,
}

macro_rules! id_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(Arc<str>);

        impl $name {
            /// An identifier with this text.
            #[must_use]
            pub fn new(id: impl AsRef<str>) -> Self {
                Self(Arc::from(id.as_ref()))
            }

            /// The identifier of a thing the host cannot name.
            #[must_use]
            pub fn unknown() -> Self {
                Self::new("unknown")
            }

            /// The text.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

id_type!(
    /// Names a browser, for logs and for telling two browsers of a pool apart.
    BrowserId
);
id_type!(
    /// Names a tab.
    PageId
);
id_type!(
    /// Names a browser context.
    ContextId
);

/// What a new browser context is made with. Plugins change it in
/// [`Plugin::before_context`](crate::Plugin::before_context).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContextSettings {
    /// The proxy server for this context, such as `socks5://127.0.0.1:1080`.
    pub proxy: Option<String>,
    /// Hosts the proxy is not used for.
    pub bypass: Vec<String>,
}

impl ContextSettings {
    /// Settings with no proxy.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures an outbound proxy URL for contexts built from these settings.
    #[must_use]
    pub fn proxy(mut self, proxy: impl Into<String>) -> Self {
        self.proxy = Some(proxy.into());
        self
    }

    /// Sets the hosts the proxy is not used for.
    #[must_use]
    pub fn bypass<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.bypass = hosts.into_iter().map(Into::into).collect();
        self
    }
}

/// An extension the browser loaded, as the host reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoadedExtension {
    /// The extension's id.
    pub id: String,
    /// The folder it was loaded from.
    pub path: PathBuf,
}

impl LoadedExtension {
    /// An extension with this id, loaded from `path`.
    #[must_use]
    pub fn new(id: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        Self {
            id: id.into(),
            path: path.into(),
        }
    }
}

/// A running service worker of an extension the browser loaded, as the host
/// reports it. See [`BrowserHandle::extension_workers`](crate::BrowserHandle::extension_workers).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtensionWorker {
    /// The id of the extension the worker belongs to.
    pub id: String,
    /// The address of the worker's script, such as
    /// `chrome-extension://<id>/background.js`.
    pub url: String,
}

impl ExtensionWorker {
    /// A worker of the extension `id` whose script is at `url`.
    #[must_use]
    pub fn new(id: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            url: url.into(),
        }
    }
}

/// A browser context, as a plugin sees it. Always borrowed: a plugin cannot
/// keep one.
#[async_trait]
pub trait ContextHandle: Send + Sync {
    /// The context's id.
    fn id(&self) -> &ContextId;

    /// Opens a tab in this context, at `url` if given.
    ///
    /// # Errors
    ///
    /// The host's error, or [`PluginError::NotSupported`].
    async fn new_page<'a>(&'a self, url: Option<&str>) -> Result<Box<dyn PageHandle + 'a>>;

    /// Closes the context and its tabs.
    ///
    /// # Errors
    ///
    /// The host's error.
    async fn dispose(&self) -> Result<()>;
}

/// The running browser, as a plugin sees it.
#[async_trait]
pub trait BrowserHandle: Send + Sync {
    /// The engine that runs the browser.
    fn engine(&self) -> Engine;

    /// The browser's family.
    fn family(&self) -> BrowserFamily;

    /// A name for this browser in logs; it tells the browsers of a pool apart.
    fn id(&self) -> BrowserId {
        BrowserId::unknown()
    }

    /// The extensions the browser loaded, with the ids it gave them.
    fn extensions(&self) -> Vec<LoadedExtension> {
        Vec::new()
    }

    /// The service workers of the extensions this browser loaded that are
    /// running now: one entry per worker, so an extension whose worker has not
    /// started (or has stopped) has none. Call it again to see a later state.
    ///
    /// # Errors
    ///
    /// [`PluginError::NotSupported`] unless the host can list them, which is
    /// the default. [`Guarded`](crate::guard::Guarded) also refuses a plugin that does not hold
    /// [`Capability::LaunchExtensions`](crate::Capability::LaunchExtensions).
    async fn extension_workers(&self) -> Result<Vec<ExtensionWorker>> {
        Err(PluginError::unsupported("extension_workers"))
    }

    /// A clock for sleeping and time limits inside a hook, such as
    /// [`Plugin::on_browser`](crate::Plugin::on_browser), which gets no [`TaskContext`](crate::TaskContext). `None` when the
    /// host has none. [`Guarded`](crate::guard::Guarded) gives it only to a plugin that holds
    /// [`Capability::Clock`](crate::Capability::Clock), and it is the clock of the plugin set
    /// ([`PluginSetBuilder::timer`](crate::PluginSetBuilder::timer)) when the set has a timer.
    fn clock(&self) -> Option<Clock> {
        None
    }

    /// Makes a browser context. The handle is borrowed: a plugin cannot keep it.
    ///
    /// # Errors
    ///
    /// [`PluginError::NotSupported`] unless the host offers contexts.
    async fn new_context<'a>(
        &'a self,
        _settings: ContextSettings,
    ) -> Result<Box<dyn ContextHandle + 'a>> {
        Err(PluginError::unsupported("new_context"))
    }

    /// Opens a tab outside any context, at `url` if given.
    ///
    /// # Errors
    ///
    /// [`PluginError::NotSupported`] unless the host lets plugins open tabs.
    async fn new_page<'a>(&'a self, _url: Option<&str>) -> Result<Box<dyn PageHandle + 'a>> {
        Err(PluginError::unsupported("new_page"))
    }

    /// Sends a browser-level Chrome DevTools Protocol command and returns its
    /// result. Browsers without the protocol return an error.
    async fn send(&self, method: &str, params: Value) -> Result<Value>;
}

/// A tab, as a plugin sees it.
#[async_trait]
pub trait PageHandle: Send + Sync {
    /// The engine that runs the tab.
    fn engine(&self) -> Engine;

    /// The browser family that runs the tab. Defaults to [`BrowserFamily::Chromium`].
    fn family(&self) -> BrowserFamily {
        BrowserFamily::Chromium
    }

    /// Sends a Chrome DevTools Protocol command to this tab and returns its
    /// result. Browsers without the protocol return an error.
    async fn send(&self, method: &str, params: Value) -> Result<Value>;

    /// Runs `source` in every document this tab loads from now on, before the
    /// page's own scripts.
    async fn add_init_script(&self, source: &str) -> Result<()>;

    /// Evaluates `expression` in the current document and returns its value.
    async fn evaluate(&self, expression: &str) -> Result<Value>;

    /// A name for this tab in logs.
    fn id(&self) -> PageId {
        PageId::unknown()
    }

    /// The browser context the tab belongs to, if it has one.
    fn context(&self) -> Option<ContextId> {
        None
    }

    /// The tab's current address. The default evaluates `location.href`.
    ///
    /// # Errors
    ///
    /// If the evaluation fails or does not give text.
    async fn url(&self) -> Result<String> {
        match self.evaluate("location.href").await? {
            Value::String(url) => Ok(url),
            other => Err(PluginError::other(format!(
                "the tab's address is not text: {other}"
            ))),
        }
    }

    /// Navigates the tab to `url`. The host runs
    /// [`Plugin::before_navigate`](crate::Plugin::before_navigate) first, so a plugin cannot call this from
    /// inside that hook.
    ///
    /// # Errors
    ///
    /// [`PluginError::NotSupported`] unless the host lets plugins navigate.
    async fn navigate(&self, _url: &str) -> Result<()> {
        Err(PluginError::unsupported("navigate"))
    }

    /// Blocks requests whose URL matches these patterns. The host keeps one
    /// list per tab and adds each plugin's patterns to it.
    ///
    /// # Errors
    ///
    /// [`PluginError::NotSupported`] unless the host offers it.
    async fn block_urls(&self, _patterns: &[String]) -> Result<()> {
        Err(PluginError::unsupported("block_urls"))
    }

    /// Closes the tab.
    ///
    /// # Errors
    ///
    /// [`PluginError::NotSupported`] unless the host lets plugins close tabs.
    async fn close(&self) -> Result<()> {
        Err(PluginError::unsupported("close"))
    }
}
