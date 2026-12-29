//! Proxy URL pool with round-robin rotation, session stickiness, tiered fallback,
//! and credential redaction in [`fmt::Debug`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use seleniumbase_rs_plugin::{PluginError, Result};

const ALLOWED_PROXY_SCHEMES: [&str; 4] = ["http://", "https://", "socks5://", "socks5h://"];

/// Redacts embedded `user:pass@` credentials in a proxy URL for safe logging and `Debug` output.
#[must_use]
pub fn redact_proxy_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(authority_end);
    let Some((_, host_port)) = authority.rsplit_once('@') else {
        return url.to_owned();
    };
    format!("{scheme}://***:***@{host_port}{suffix}")
}

fn validate_proxy_url(url: &str) -> Result<()> {
    if url.is_empty() || url.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(PluginError::Config(
            "crawler: proxy URL must be non-empty and contain no whitespace or control characters"
                .to_owned(),
        ));
    }
    let lower = url.to_ascii_lowercase();
    let Some(scheme) = ALLOWED_PROXY_SCHEMES
        .iter()
        .find(|prefix| lower.starts_with(**prefix))
    else {
        return Err(PluginError::Config(format!(
            "crawler: unsupported proxy scheme in `{}` (expected http, https, socks5, or socks5h)",
            redact_proxy_url(url)
        )));
    };
    let after_scheme = &url[scheme.len()..];
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if host_port.is_empty() {
        return Err(PluginError::Config(format!(
            "crawler: proxy URL `{}` is missing a host",
            redact_proxy_url(url)
        )));
    }
    Ok(())
}

/// One tier of proxy URLs (for example datacenter in tier `0`, residential in tier `1`).
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyTier {
    urls: Vec<String>,
}

impl ProxyTier {
    /// Creates a validated proxy tier containing at least one proxy URL.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if `urls` is empty or contains an invalid proxy URL.
    pub fn new(urls: impl IntoIterator<Item = String>) -> Result<Self> {
        let collected: Vec<String> = urls.into_iter().collect();
        if collected.is_empty() {
            return Err(PluginError::Config(
                "crawler: proxy tier must contain at least one URL".to_owned(),
            ));
        }
        for url in &collected {
            validate_proxy_url(url)?;
        }
        Ok(Self { urls: collected })
    }

    /// Number of proxy URLs in this tier.
    #[must_use]
    pub fn len(&self) -> usize {
        self.urls.len()
    }

    /// Returns `true` when this tier contains no URLs.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.urls.is_empty()
    }
}

impl fmt::Debug for ProxyTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted: Vec<String> = self.urls.iter().map(|u| redact_proxy_url(u)).collect();
        f.debug_struct("ProxyTier")
            .field("urls", &redacted)
            .finish()
    }
}

/// Selected proxy assignment returned by [`ProxyConfiguration`].
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyInfo {
    url: String,
    tier: usize,
    session_id: Option<String>,
}

impl ProxyInfo {
    /// Raw proxy URL for configuring a browser context or HTTP client.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Credential-redacted representation safe for logs and diagnostics.
    #[must_use]
    pub fn redacted_url(&self) -> String {
        redact_proxy_url(&self.url)
    }

    /// Zero-based tier index this proxy was selected from.
    #[must_use]
    pub const fn tier(&self) -> usize {
        self.tier
    }

    /// Session identifier this proxy is pinned to, if any.
    #[must_use]
    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }
}

impl fmt::Debug for ProxyInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyInfo")
            .field("url", &redact_proxy_url(&self.url))
            .field("tier", &self.tier)
            .field("session_id", &self.session_id)
            .finish()
    }
}

/// Crawlee-inspired proxy pool supporting round-robin rotation, session-pinned
/// stickiness, tiered fallback, and credential redaction in [`fmt::Debug`].
#[derive(Clone)]
pub struct ProxyConfiguration {
    tiers: Vec<ProxyTier>,
    cursors: Vec<usize>,
    session_pins: BTreeMap<String, (usize, String)>,
    failed: BTreeSet<String>,
}

impl fmt::Debug for ProxyConfiguration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let failed: Vec<String> = self.failed.iter().map(|u| redact_proxy_url(u)).collect();
        let pinned_sessions: Vec<&str> = self.session_pins.keys().map(String::as_str).collect();
        f.debug_struct("ProxyConfiguration")
            .field("tiers", &self.tiers)
            .field("pinned_sessions", &pinned_sessions)
            .field("failed", &failed)
            .finish_non_exhaustive()
    }
}

impl ProxyConfiguration {
    /// Creates a single-tier [`ProxyConfiguration`] from `urls`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if `urls` is empty or contains an invalid proxy URL.
    pub fn new(urls: impl IntoIterator<Item = String>) -> Result<Self> {
        let tier = ProxyTier::new(urls)?;
        Self::with_tiers(vec![tier])
    }

    /// Creates a multi-tier [`ProxyConfiguration`] where tier `0` is tried first
    /// and higher tiers serve as fallback pools.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if `tiers` is empty.
    pub fn with_tiers(tiers: Vec<ProxyTier>) -> Result<Self> {
        if tiers.is_empty() {
            return Err(PluginError::Config(
                "crawler: proxy configuration requires at least one tier".to_owned(),
            ));
        }
        let cursors = vec![0; tiers.len()];
        Ok(Self {
            tiers,
            cursors,
            session_pins: BTreeMap::new(),
            failed: BTreeSet::new(),
        })
    }

    /// Number of configured proxy tiers.
    #[must_use]
    pub fn tier_count(&self) -> usize {
        self.tiers.len()
    }

    fn pick_from_tier(&mut self, tier_index: usize) -> Option<String> {
        let tier = self.tiers.get(tier_index)?;
        let len = tier.urls.len();
        let start = self.cursors[tier_index] % len;
        for offset in 0..len {
            let idx = (start + offset) % len;
            let candidate = &tier.urls[idx];
            if !self.failed.contains(candidate) {
                self.cursors[tier_index] = (idx + 1) % len;
                return Some(candidate.clone());
            }
        }
        None
    }

    fn pick_starting_at(&mut self, min_tier: usize) -> Option<(usize, String)> {
        for tier_idx in min_tier..self.tiers.len() {
            if let Some(url) = self.pick_from_tier(tier_idx) {
                return Some((tier_idx, url));
            }
        }
        // If every proxy was marked failed, fall back round-robin in the highest available tier.
        let fallback_tier = min_tier.min(self.tiers.len().saturating_sub(1));
        let tier = self.tiers.get(fallback_tier)?;
        let idx = self.cursors[fallback_tier] % tier.urls.len();
        self.cursors[fallback_tier] = (idx + 1) % tier.urls.len();
        Some((fallback_tier, tier.urls[idx].clone()))
    }

    /// Selects the next proxy via round-robin rotation starting at tier `0`,
    /// automatically escalating to higher tiers when all proxies in a lower tier are marked failed.
    pub fn next_proxy(&mut self) -> Option<ProxyInfo> {
        let (tier, url) = self.pick_starting_at(0)?;
        Some(ProxyInfo {
            url,
            tier,
            session_id: None,
        })
    }

    /// Selects a proxy from at least `min_tier`, falling back to higher tiers as needed.
    pub fn proxy_for_tier(
        &mut self,
        min_tier: usize,
        session_id: Option<&str>,
    ) -> Option<ProxyInfo> {
        if let Some(sid) = session_id
            && let Some((pinned_tier, pinned_url)) = self.session_pins.get(sid)
            && *pinned_tier >= min_tier
            && !self.failed.contains(pinned_url)
        {
            return Some(ProxyInfo {
                url: pinned_url.clone(),
                tier: *pinned_tier,
                session_id: Some(sid.to_owned()),
            });
        }
        let (tier, url) = self.pick_starting_at(min_tier)?;
        if let Some(sid) = session_id {
            self.session_pins
                .insert(sid.to_owned(), (tier, url.clone()));
        }
        Some(ProxyInfo {
            url,
            tier,
            session_id: session_id.map(str::to_owned),
        })
    }

    /// Returns a session-pinned proxy for `session_id`, reusing the same proxy URL
    /// across calls until the session is unpinned or the proxy is marked failed.
    pub fn proxy_for_session(&mut self, session_id: &str) -> Option<ProxyInfo> {
        self.proxy_for_tier(0, Some(session_id))
    }

    /// Removes any sticky proxy pin associated with `session_id`.
    pub fn unpin_session(&mut self, session_id: &str) -> bool {
        self.session_pins.remove(session_id).is_some()
    }

    /// Marks `proxy_url` as unhealthy so subsequent selections skip it and fall back
    /// to healthy peers or higher tiers.
    pub fn mark_proxy_failed(&mut self, proxy_url: &str) {
        self.failed.insert(proxy_url.to_owned());
        self.session_pins.retain(|_, (_, url)| url != proxy_url);
    }

    /// Restores `proxy_url` back to healthy status.
    pub fn mark_proxy_healthy(&mut self, proxy_url: &str) {
        self.failed.remove(proxy_url);
    }
}
