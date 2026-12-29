//! The built-in seleniumbase-rs plugins, one cargo feature each, and a
//! [`registry`] of the ones that are on.
//!
//! | Feature | Plugin | Crate |
//! |---|---|---|
//! | `shield` | `shield`, privacy hardening with optional local Tor SOCKS5 routing and per-context circuit isolation (`tor` feature, on by default) | `seleniumbase-rs-plugin-shield` |
//! | `browser` | `browser`, containerized persistent browser sessions (cookies, storage, open tabs, identity, TTL, geo targeting, IP rotation, SPA flows) and Chromium extension loading (`.crx`, `.zip`, unpacked MV3 via `crx` feature, on by default) | `seleniumbase-rs-plugin-browser` |
//! | `fetcher` | `fetcher`, request rules, response records and a fetch task | `seleniumbase-rs-plugin-fetcher` |
//! | `extractor` | `extractor`, finds and extracts structured data from pages | `seleniumbase-rs-plugin-extractor` |
//! | `batcher` | `batcher`, runs a list of jobs in tabs, in chunks, with retries and resume | `seleniumbase-rs-plugin-batcher` |
//! | `crawler` | `crawler`, crawls a site you own or may test and reports broken pages | `seleniumbase-rs-plugin-crawler` |
//! | `json-capture` | `json-capture`, captures, diffs, and replays JSON network payloads | `seleniumbase-rs-plugin-json-capture` |
//! | `proxy-health` | `proxy-health`, tracks proxy health, degrades or bans failing proxies, and swaps proxies per profile | `seleniumbase-rs-plugin-proxy-health` |
//! | `renderer` | `renderer`, unified HTTP rendering and Prerender.io service and task for HTML, screenshot, PDF, bot detection, `<meta name="prerender-*">` directives, and TTL caching | `seleniumbase-rs-plugin-renderer` |
//! | `response-cache` | `response-cache`, caches HTTP responses on disk and replays cache hits offline | `seleniumbase-rs-plugin-response-cache` |
//!
//! Community plugins (`block-resources`, `burp`, `checkout`, `imap`,
//! `antibot-detector`, `behavior-dataset`, `cloud-logging`, `langchain`,
//! `ocr`, `owasp`, `visual-cloud`, `zap`) live as standalone crates in the same
//! repository. The sandboxed WebAssembly plugin host is an opt-in feature
//! (`wasm`) of `seleniumbase-rs-plugin`.
//!
//! ```
//! let registry = seleniumbase_rs_plugins_builtin::registry();
//! for name in registry.names() {
//!     println!("{name}");
//! }
//! ```

pub use seleniumbase_rs_plugin::{Descriptor, PluginSpec, Registry};

#[cfg(feature = "batcher")]
pub use seleniumbase_rs_plugin_batcher as batcher;
#[cfg(feature = "browser")]
pub use seleniumbase_rs_plugin_browser as browser;
#[cfg(feature = "crawler")]
pub use seleniumbase_rs_plugin_crawler as crawler;
#[cfg(feature = "extractor")]
pub use seleniumbase_rs_plugin_extractor as extractor;
#[cfg(feature = "fetcher")]
pub use seleniumbase_rs_plugin_fetcher as fetcher;
#[cfg(feature = "json-capture")]
pub use seleniumbase_rs_plugin_json_capture as json_capture;
#[cfg(feature = "proxy-health")]
pub use seleniumbase_rs_plugin_proxy_health as proxy_health;
#[cfg(feature = "renderer")]
pub use seleniumbase_rs_plugin_renderer as renderer;
#[cfg(feature = "response-cache")]
pub use seleniumbase_rs_plugin_response_cache as response_cache;
#[cfg(feature = "shield")]
pub use seleniumbase_rs_plugin_shield as shield;

/// A registry of every built-in plugin whose feature is on, in the order
/// `shield`, `fetcher`, `extractor`, `batcher`, `crawler`, `browser`,
/// `json-capture`, `proxy-health`, `response-cache`, `renderer`.
/// Empty when no feature is on.
#[must_use]
pub fn registry() -> Registry {
    let registry = Registry::new();
    #[cfg(feature = "shield")]
    let registry = registry.with(Descriptor::of::<shield::Shield>());
    #[cfg(feature = "fetcher")]
    let registry = registry.with(Descriptor::of::<fetcher::Fetcher>());
    #[cfg(feature = "extractor")]
    let registry = registry.with(Descriptor::of::<extractor::Extractor>());
    #[cfg(feature = "batcher")]
    let registry = registry.with(Descriptor::of::<batcher::Batcher>());
    #[cfg(feature = "crawler")]
    let registry = registry.with(Descriptor::of::<crawler::Crawler>());
    #[cfg(feature = "browser")]
    let registry = registry.with(Descriptor::of::<browser::BrowserSession>());
    #[cfg(feature = "json-capture")]
    let registry = registry.with(Descriptor::of::<json_capture::JsonCapture>());
    #[cfg(feature = "proxy-health")]
    let registry = registry.with(Descriptor::of::<proxy_health::ProxyHealth>());
    #[cfg(feature = "response-cache")]
    let registry = registry.with(Descriptor::of::<response_cache::ResponseCache>());
    #[cfg(feature = "renderer")]
    let registry = registry.with(Descriptor::of::<renderer::RendererPlugin>());
    registry
}
