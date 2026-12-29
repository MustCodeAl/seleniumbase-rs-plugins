//! [`RendererPlugin`] implementing [`Plugin`], [`Task`], and [`Configurable`] (`name = "renderer"`).

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use seleniumbase_rs_plugin::{
    BrowserHandle, Capability, Category, Configurable, Metadata, OptionSpec, OptionType, Plugin,
    PluginError, Requirements, Result, Task, TaskContext, async_trait, config::options,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::backend::{
    RenderBackend, prerender_on_page, render_html_on_page, render_pdf_on_page,
    render_screenshot_on_page,
};
use crate::cache::{
    CacheConfig, CacheLookup, CacheMode, CachedPage, DEFAULT_CACHE_MAX_ENTRIES,
    DEFAULT_CACHE_TTL_SECS, PrerenderCache,
};
use crate::meta::ScriptStripping;
use crate::options::{PdfOptions, RenderOptions, ScreenshotOptions, Viewport};
use crate::policy::{
    DEFAULT_MAX_CONCURRENT, DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS, RenderPolicy, SsrfPolicy,
};
use crate::prerender::PrerenderRequest;
use crate::server::build_router_with_cache;

/// Plugin registry and task name.
pub const NAME: &str = "renderer";

/// Configuration for [`RendererPlugin`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RendererConfig {
    /// SSRF URL guard policy (`public-only` by default).
    pub ssrf: SsrfPolicy,
    /// Default render timeout in milliseconds.
    pub default_timeout_ms: u64,
    /// Upper bound for per-request render timeouts in milliseconds.
    pub max_timeout_ms: u64,
    /// Optional allowlist of target hostnames.
    pub allowed_hosts: Vec<String>,
    /// Optional denylist of target hostnames.
    pub blocked_hosts: Vec<String>,
    /// Maximum number of concurrent render executions enforced by the HTTP service semaphore.
    pub max_concurrent: usize,
    /// Optional default URL patterns blocked when a request omits `block_resources`.
    pub default_block_resources: Vec<String>,
    /// Optional default viewport applied when a task request omits `viewport`.
    pub default_viewport: Option<Viewport>,
    /// Default script-stripping mode applied to `prerender` task requests.
    pub script_stripping: ScriptStripping,
    /// Time-to-live in seconds for cached `prerender` snapshots.
    pub cache_ttl_secs: u64,
    /// Maximum number of cached `prerender` snapshots retained in memory.
    pub cache_max_entries: usize,
}

impl Default for RendererConfig {
    fn default() -> Self {
        Self {
            ssrf: SsrfPolicy::PublicOnly,
            default_timeout_ms: DEFAULT_TIMEOUT_MS,
            max_timeout_ms: MAX_TIMEOUT_MS,
            allowed_hosts: Vec::new(),
            blocked_hosts: Vec::new(),
            max_concurrent: DEFAULT_MAX_CONCURRENT,
            default_block_resources: Vec::new(),
            default_viewport: None,
            script_stripping: ScriptStripping::Preserve,
            cache_ttl_secs: DEFAULT_CACHE_TTL_SECS,
            cache_max_entries: DEFAULT_CACHE_MAX_ENTRIES,
        }
    }
}

impl RendererConfig {
    /// Validates timeouts and default viewport bounds.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if any timeout or viewport value is invalid.
    pub fn validate(&self) -> Result<()> {
        if self.default_timeout_ms == 0 || self.default_timeout_ms > MAX_TIMEOUT_MS {
            return Err(PluginError::Config(format!(
                "{NAME}: default_timeout_ms must be between 1 and {MAX_TIMEOUT_MS}"
            )));
        }
        if self.max_timeout_ms == 0 || self.max_timeout_ms > MAX_TIMEOUT_MS {
            return Err(PluginError::Config(format!(
                "{NAME}: max_timeout_ms must be between 1 and {MAX_TIMEOUT_MS}"
            )));
        }
        if self.default_timeout_ms > self.max_timeout_ms {
            return Err(PluginError::Config(format!(
                "{NAME}: default_timeout_ms must not exceed max_timeout_ms"
            )));
        }
        if self.max_concurrent == 0 {
            return Err(PluginError::Config(format!(
                "{NAME}: max_concurrent must be at least 1"
            )));
        }
        if let Some(viewport) = &self.default_viewport {
            viewport.validate().map_err(PluginError::from)?;
        }
        Ok(())
    }

    /// Converts cache fields into a [`CacheConfig`].
    #[must_use]
    pub fn to_cache_config(&self) -> CacheConfig {
        CacheConfig::new()
            .with_ttl(Duration::from_secs(self.cache_ttl_secs))
            .with_max_entries(self.cache_max_entries)
    }

    /// Converts this configuration into a [`RenderPolicy`].
    #[must_use]
    pub fn to_policy(&self) -> RenderPolicy {
        RenderPolicy {
            ssrf: self.ssrf,
            allowed_hosts: self.allowed_hosts.clone(),
            blocked_hosts: self.blocked_hosts.clone(),
            default_timeout: Duration::from_millis(self.default_timeout_ms),
            max_timeout: Duration::from_millis(self.max_timeout_ms),
            max_concurrent: self.max_concurrent.max(1),
        }
    }
}

/// Task input accepted by [`RendererPlugin`]'s [`Task::run`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum RendererTaskInput {
    /// Render target URL and return DOM HTML.
    Html(RenderOptions),
    /// Render target URL and capture a screenshot.
    Screenshot(ScreenshotOptions),
    /// Render target URL and print to PDF.
    Pdf(PdfOptions),
    /// Render target URL with Prerender.io `<meta>` directive parsing and TTL caching.
    Prerender(PrerenderRequest),
}

impl RendererTaskInput {
    fn parse(input: &Value) -> Result<Self> {
        if input.is_null() {
            return Err(PluginError::Config(format!(
                "{NAME}: task input must be a JSON object with `url`"
            )));
        }
        if input.get("mode").is_none() {
            let render: RenderOptions = serde_json::from_value(input.clone()).map_err(|error| {
                PluginError::config_source(format!("{NAME}: bad task input"), error)
            })?;
            return Ok(Self::Html(render));
        }
        serde_json::from_value(input.clone())
            .map_err(|error| PluginError::config_source(format!("{NAME}: bad task input"), error))
    }
}

/// Built-in `renderer` plugin exposing a browser rendering [`Task`] and Axum router builder.
#[derive(Clone, Debug)]
pub struct RendererPlugin {
    config: RendererConfig,
    policy: RenderPolicy,
    cache: Arc<PrerenderCache>,
}

impl RendererPlugin {
    /// Constructs a validated [`RendererPlugin`] from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] when `config` fails validation.
    pub fn new(config: RendererConfig) -> Result<Self> {
        config.validate()?;
        let policy = config.to_policy();
        let cache = Arc::new(PrerenderCache::new(config.to_cache_config()));
        Ok(Self {
            config,
            policy,
            cache,
        })
    }

    /// Returns the plugin's configuration.
    #[must_use]
    pub const fn config(&self) -> &RendererConfig {
        &self.config
    }

    /// Returns the derived [`RenderPolicy`] enforced by this plugin.
    #[must_use]
    pub const fn policy(&self) -> &RenderPolicy {
        &self.policy
    }

    /// Returns the shared [`PrerenderCache`] backing `prerender` tasks and HTTP routes.
    #[must_use]
    pub fn cache(&self) -> &Arc<PrerenderCache> {
        &self.cache
    }

    /// Builds an Axum [`Router`] wired to `backend`, this plugin's [`RenderPolicy`], and cache.
    pub fn build_router(&self, backend: Arc<dyn RenderBackend>) -> Router {
        build_router_with_cache(backend, self.policy.clone(), Arc::clone(&self.cache))
    }

    fn apply_defaults(&self, render: &mut RenderOptions) {
        if render.viewport.is_none()
            && let Some(default_vp) = &self.config.default_viewport
        {
            render.viewport = Some(default_vp.clone());
        }
        if render.block_resources.is_empty() && !self.config.default_block_resources.is_empty() {
            render
                .block_resources
                .clone_from(&self.config.default_block_resources);
        }
    }

    fn prepare_task_request(&self, request: &mut RendererTaskInput) -> Option<u64> {
        match request {
            RendererTaskInput::Html(opts) => {
                self.apply_defaults(opts);
                opts.timeout_ms
            }
            RendererTaskInput::Screenshot(opts) => {
                self.apply_defaults(&mut opts.render);
                opts.render.timeout_ms
            }
            RendererTaskInput::Pdf(opts) => {
                self.apply_defaults(&mut opts.render);
                opts.render.timeout_ms
            }
            RendererTaskInput::Prerender(opts) => {
                if opts.block_resources.is_empty()
                    && !self.config.default_block_resources.is_empty()
                {
                    opts.block_resources
                        .clone_from(&self.config.default_block_resources);
                }
                if opts.script_stripping == ScriptStripping::Preserve {
                    opts.script_stripping = self.config.script_stripping;
                }
                opts.timeout_ms
            }
        }
    }

    async fn execute_on_page(
        &self,
        cx: &TaskContext<'_>,
        page: &dyn seleniumbase_rs_plugin::PageHandle,
        request: &RendererTaskInput,
        timeout: Duration,
        prerender_cache_key: Option<String>,
    ) -> Result<Value> {
        match request {
            RendererTaskInput::Html(opts) => {
                let res = cx
                    .clock()
                    .timeout(timeout, render_html_on_page(page, opts, &self.policy))
                    .await?
                    .map_err(PluginError::from)?;
                Ok(json!({
                    "mode": "html", "url": opts.url, "final_url": res.final_url,
                    "html": res.html, "elapsed_ms": res.elapsed_ms,
                }))
            }
            RendererTaskInput::Screenshot(opts) => {
                let res = cx
                    .clock()
                    .timeout(timeout, render_screenshot_on_page(page, opts, &self.policy))
                    .await?
                    .map_err(PluginError::from)?;
                let byte_len = res.decoded_len();
                let data_base64 = res
                    .base64_data
                    .unwrap_or_else(|| BASE64_STANDARD.encode(&res.bytes));
                Ok(json!({
                    "mode": "screenshot", "url": opts.render.url, "format": res.format,
                    "media_type": res.format.media_type(), "bytes": byte_len,
                    "data_base64": data_base64, "elapsed_ms": res.elapsed_ms,
                }))
            }
            RendererTaskInput::Pdf(opts) => {
                let res = cx
                    .clock()
                    .timeout(timeout, render_pdf_on_page(page, opts, &self.policy))
                    .await?
                    .map_err(PluginError::from)?;
                Ok(json!({
                    "mode": "pdf", "url": opts.render.url, "filename": res.filename,
                    "bytes": res.bytes.len(), "data_base64": BASE64_STANDARD.encode(&res.bytes),
                    "elapsed_ms": res.elapsed_ms,
                }))
            }
            RendererTaskInput::Prerender(opts) => {
                let cache_key = prerender_cache_key.unwrap_or_else(|| opts.url.clone());
                let res = cx
                    .clock()
                    .timeout(timeout, prerender_on_page(page, opts, &self.policy))
                    .await?
                    .map_err(PluginError::from)?;
                let cached = Arc::new(res.into_cached());
                let _ = self.cache.insert(cache_key, Arc::clone(&cached));
                Ok(prerender_task_output(&opts.url, &cached, "miss"))
            }
        }
    }
}

fn prerender_task_output(url: &str, page: &CachedPage, cache_status: &'static str) -> Value {
    json!({
        "mode": "prerender",
        "url": url,
        "final_url": page.final_url,
        "status_code": page.status_code,
        "headers": page.headers,
        "html": page.html,
        "elapsed_ms": page.elapsed_ms,
        "cache": cache_status,
    })
}

#[async_trait]
impl Plugin for RendererPlugin {
    fn name(&self) -> &str {
        NAME
    }

    fn requirements(&self) -> Requirements {
        Requirements::CHROMIUM_ONLY
    }

    fn metadata(&self) -> Metadata {
        Self::describe()
    }

    fn task(&self) -> Option<&dyn Task> {
        Some(self)
    }
}

#[async_trait]
impl Task for RendererPlugin {
    async fn run(&self, cx: &TaskContext<'_>) -> Result<Value> {
        let mut request = RendererTaskInput::parse(cx.input())?;
        let requested_timeout_ms = self.prepare_task_request(&mut request);
        let timeout = self
            .policy
            .resolve_timeout(requested_timeout_ms)
            .map_err(PluginError::from)?;

        let mut prerender_cache_key = None;
        if let RendererTaskInput::Prerender(opts) = &request {
            opts.validate().map_err(PluginError::from)?;
            let cache_key = self
                .policy
                .validate_url(&opts.url)
                .map_err(PluginError::from)?
                .to_string();
            if opts.cache_mode == CacheMode::Enabled
                && let CacheLookup::Hit(cached) = self.cache.get(&cache_key)
            {
                let output = prerender_task_output(&opts.url, &cached, "hit");
                cx.sink().record(&output)?;
                return Ok(output);
            }
            prerender_cache_key = Some(cache_key);
        }

        let browser = cx.plugins().guarded_browser(NAME, cx.browser())?;
        let page = browser.new_page(None).await?;
        let render_result = self
            .execute_on_page(cx, &*page, &request, timeout, prerender_cache_key)
            .await;

        if let Err(close_error) = page.close().await {
            tracing::debug!(%close_error, "renderer task could not close temporary tab cleanly");
        }

        let output = render_result?;
        cx.sink().record(&output)?;
        Ok(output)
    }
}

impl Configurable for RendererPlugin {
    const NAME: &'static str = NAME;

    fn describe() -> Metadata {
        Metadata::new(Category::Core)
            .version(env!("CARGO_PKG_VERSION"))
            .summary(
                "Renders web pages to HTML, screenshots, and PDFs via CDP or an Axum HTTP service",
            )
            .capabilities([
                Capability::Task,
                Capability::PageNavigate,
                Capability::PageEvaluate,
                Capability::Cdp("Page".into()),
                Capability::Cdp("Emulation".into()),
            ])
            .optional(Capability::Cdp("Network".into()))
            .options([
                OptionSpec::new(
                    "ssrf",
                    OptionType::Enum(vec!["public-only".into(), "allow-all".into()]),
                )
                .default_value("public-only")
                .description("SSRF URL guard policy applied before navigating"),
                OptionSpec::new("default_timeout_ms", OptionType::Integer)
                    .default_value("30000")
                    .description("Default per-render timeout in milliseconds"),
                OptionSpec::new("max_timeout_ms", OptionType::Integer)
                    .default_value("120000")
                    .description("Maximum allowed render timeout in milliseconds"),
                OptionSpec::new("allowed_hosts", OptionType::StringList)
                    .description("Optional hostnames allowed for rendering"),
                OptionSpec::new("blocked_hosts", OptionType::StringList)
                    .description("Optional hostnames blocked from rendering"),
                OptionSpec::new("max_concurrent", OptionType::Integer)
                    .default_value("8")
                    .description(
                        "Maximum number of concurrent renders permitted by the HTTP service",
                    ),
                OptionSpec::new("default_block_resources", OptionType::StringList)
                    .description("Default URL patterns blocked when requests omit block_resources"),
                OptionSpec::new("default_viewport", OptionType::Object)
                    .description("Default viewport override applied when requests omit viewport"),
                OptionSpec::new(
                    "script_stripping",
                    OptionType::Enum(vec!["preserve".into(), "strip".into()]),
                )
                .default_value("preserve")
                .description("Whether prerender mode strips executable <script> tags"),
                OptionSpec::new("cache_ttl_secs", OptionType::Integer)
                    .default_value("300")
                    .description("TTL in seconds for cached prerender snapshots"),
                OptionSpec::new("cache_max_entries", OptionType::Integer)
                    .default_value("512")
                    .description("Maximum cached prerender snapshots retained in memory"),
            ])
    }

    fn configure(value: &Value) -> Result<Self> {
        Self::new(options(NAME, value)?)
    }
}
