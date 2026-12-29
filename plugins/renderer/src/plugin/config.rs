//! Configuration and option specification for [`RendererPlugin`](super::RendererPlugin).

use std::time::Duration;

use seleniumbase_rs_plugin::{OptionSpec, OptionType, PluginError, Result};
use serde::{Deserialize, Serialize};

use crate::cache::{CacheConfig, DEFAULT_CACHE_MAX_ENTRIES, DEFAULT_CACHE_TTL_SECS};
use crate::meta::ScriptStripping;
use crate::options::Viewport;
use crate::policy::{
    DEFAULT_MAX_CONCURRENT, DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS, RenderPolicy, SsrfPolicy,
};

/// Plugin registry and task name.
pub const NAME: &str = "renderer";

/// Configuration for [`RendererPlugin`](super::RendererPlugin).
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
        for (field, value) in [
            ("default_timeout_ms", self.default_timeout_ms),
            ("max_timeout_ms", self.max_timeout_ms),
        ] {
            if value == 0 || value > MAX_TIMEOUT_MS {
                return Err(PluginError::Config(format!(
                    "{NAME}: {field} must be between 1 and {MAX_TIMEOUT_MS}"
                )));
            }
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

/// Option specifications advertised by [`RendererPlugin`](super::RendererPlugin).
pub(super) fn option_specs() -> [OptionSpec; 11] {
    [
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
            .description("Maximum number of concurrent renders permitted by the HTTP service"),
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
    ]
}
