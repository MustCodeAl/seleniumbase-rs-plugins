//! HTTP rendering microservice and `seleniumbase-rs` plugin for HTML, screenshot, and PDF capture.
//!
//! Inspired by `puppeteer-renderer`, this crate exposes:
//!
//! - Typed request options ([`RenderOptions`], [`ScreenshotOptions`], [`PdfOptions`]) that parse
//!   both POST JSON payloads and GET dot-notation query strings (`viewport.width=1920`,
//!   `credentials.username=user`, `clip.x=0`, `margin.top=10mm`).
//! - Security-by-default [`RenderPolicy`] enforcing an `http`/`https` scheme allowlist,
//!   [`SsrfPolicy::PublicOnly`] private/loopback/metadata IP blocking, and safe
//!   `Content-Disposition` PDF filename sanitization.
//! - Pluggable async [`RenderBackend`] with a CDP [`PageRenderBackend`] adapter and deterministic
//!   [`MockRenderBackend`].
//! - Prerender.io-style crawler detection ([`BotDetector`], [`check_request_headers`]),
//!   `<meta name="prerender-*">` directive parsing and optional executable `<script>` stripping
//!   ([`parse_meta_directives`], [`strip_executable_scripts`]), bounded LRU TTL caching
//!   ([`PrerenderCache`]), and `X-Prerender-Recache` support.
//! - Axum 0.8 [`build_router`] / [`build_router_with_cache`] serving `GET /health`,
//!   `GET/POST /render`, `GET/POST /html`, `GET/POST /screenshot`, `GET/POST /pdf`,
//!   `GET /prerender`, and path-prefixed `GET /{*target}` with bounded concurrency semaphore
//!   enforcement and typed JSON errors (`400`/`403`/`502`/`504`).
//! - Built-in [`RendererPlugin`] implementing [`Plugin`](seleniumbase_rs_plugin::Plugin),
//!   [`Task`](seleniumbase_rs_plugin::Task) (`name = "renderer"`), and
//!   [`Configurable`](seleniumbase_rs_plugin::Configurable).
//!
//! ```
//! use seleniumbase_rs_plugin::PluginSet;
//! use seleniumbase_rs_plugin_renderer::{RendererConfig, RendererPlugin};
//!
//! let plugin = RendererPlugin::new(RendererConfig::default())?;
//! let set = PluginSet::strict().with(plugin)?;
//! assert_eq!(set.names(), ["renderer"]);
//! assert_eq!(set.task_names(), ["renderer"]);
//! # Ok::<(), seleniumbase_rs_plugin::PluginError>(())
//! ```

#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

pub mod backend;
pub mod bots;
pub mod cache;
pub mod meta;
pub mod options;
pub mod plugin;
pub mod policy;
pub mod prerender;
pub mod server;

pub use backend::{
    MockFailure, MockRenderBackend, PageRenderBackend, RecordedRenderCall, RenderBackend,
    RenderHtmlResult, RenderPdfResult, RenderScreenshotResult,
};
pub use bots::{
    BotCheckRequest, BotDetector, DEFAULT_BOT_USER_AGENTS, DEFAULT_IGNORED_EXTENSIONS,
    PassThroughReason, PrerenderDecision, TriggerReason,
};
pub use cache::{
    CacheConfig, CacheLookup, CacheMode, CacheStats, CacheStatus, CachedPage,
    DEFAULT_CACHE_MAX_ENTRIES, DEFAULT_CACHE_TTL_SECS, DEFAULT_CACHEABLE_STATUSES, PrerenderCache,
};
pub use meta::{
    MetaDirectives, PrerenderHeader, ScriptStripping, parse_meta_directives,
    strip_executable_scripts,
};
pub use options::{
    BackgroundGraphics, BackgroundMode, CaptureScope, ClipRegion, Credentials, DeviceProfile,
    EmulateMedia, HeaderFooterMode, MAX_DELAY_MS, PageSizeMode, PdfMargin, PdfOptions,
    PdfOrientation, RenderOptions, ScreenshotEncoding, ScreenshotFormat, ScreenshotOptions,
    Viewport, WaitUntil, parse_css_length_inches,
};
pub use plugin::{NAME, RendererConfig, RendererPlugin, RendererTaskInput};
pub use policy::{
    DEFAULT_MAX_CONCURRENT, DEFAULT_PDF_FILENAME, DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS, RenderError,
    RenderPolicy, SsrfPolicy, is_forbidden_response_header, sanitize_filename,
    validate_header_pair,
};
pub use prerender::{PrerenderOutput, PrerenderRequest, finalize_prerender};
pub use server::{build_router, build_router_with_cache, check_request_headers};
