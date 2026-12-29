//! Error types, SSRF URL policy enforcement, header validation, and safe filename sanitization.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use seleniumbase_rs_plugin::PluginError;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

/// Default per-render timeout in milliseconds (30 seconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;
/// Maximum permitted render timeout in milliseconds (120 seconds).
pub const MAX_TIMEOUT_MS: u64 = 120_000;
/// Default maximum number of concurrent render operations permitted by the HTTP service.
pub const DEFAULT_MAX_CONCURRENT: usize = 8;
/// Default fallback filename for PDF responses when a requested name is empty or unsafe.
pub const DEFAULT_PDF_FILENAME: &str = "render.pdf";
const MAX_FILENAME_LEN: usize = 128;

/// Failure returned by rendering option parsers, URL policy guards, backends, and HTTP handlers.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RenderError {
    /// Caller supplied malformed or out-of-range options, query parameters, or JSON.
    #[error("invalid render request: {0}")]
    InvalidInput(String),
    /// Caller supplied a malformed URL that failed parsing.
    #[error("invalid render request: invalid url `{url}`: {source}")]
    InvalidUrl {
        /// The raw URL string that failed parsing.
        url: String,
        /// Underlying URL parse error.
        #[source]
        source: url::ParseError,
    },
    /// Target URL was rejected by the scheme allowlist, host list, or SSRF guard.
    #[error("forbidden render URL: {0}")]
    ForbiddenUrl(String),
    /// Render operation exceeded its configured time limit.
    #[error("render timed out after {0:?}")]
    Timeout(Duration),
    /// Underlying browser or rendering backend failed.
    #[error("render backend error: {0}")]
    Backend(String),
    /// Underlying browser or rendering backend failed with a preserved error source.
    #[error("render backend error: {context}: {source}")]
    BackendSource {
        /// Operation context describing the failed step.
        context: String,
        /// Preserved underlying error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// Internal response assembly failure.
    #[error("render internal error: {0}")]
    Internal(String),
    /// Internal response assembly failure with a preserved error source.
    #[error("render internal error: {context}: {source}")]
    InternalSource {
        /// Operation context describing the failed internal step.
        context: String,
        /// Preserved underlying error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

impl RenderError {
    pub(crate) fn backend_source(
        context: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::BackendSource {
            context: context.into(),
            source: Box::new(source),
        }
    }

    pub(crate) fn internal_source(
        context: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::InternalSource {
            context: context.into(),
            source: Box::new(source),
        }
    }
}

impl From<RenderError> for PluginError {
    fn from(error: RenderError) -> Self {
        match error {
            RenderError::InvalidInput(msg) => Self::Config(msg),
            RenderError::InvalidUrl { url, source } => {
                Self::config_source(format!("invalid url `{url}`"), source)
            }
            RenderError::Timeout(limit) => Self::Timeout(limit),
            other => Self::from_source(other),
        }
    }
}

/// Server-Side Request Forgery (SSRF) protection policy applied before rendering a URL.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SsrfPolicy {
    /// Permit any `http` or `https` host, including loopback and private RFC-1918 addresses.
    AllowAll,
    /// Reject loopback, private, link-local, cloud metadata, and local-only hostnames.
    #[default]
    PublicOnly,
}

/// Security and timeout policy enforced by the renderer service and plugin task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderPolicy {
    /// SSRF guard mode (`PublicOnly` by default).
    pub ssrf: SsrfPolicy,
    /// Optional host allowlist (when non-empty, only matching hosts or subdomains are allowed).
    pub allowed_hosts: Vec<String>,
    /// Optional host denylist (matching hosts or subdomains are always rejected).
    pub blocked_hosts: Vec<String>,
    /// Default timeout applied when a request omits `timeout_ms`.
    pub default_timeout: Duration,
    /// Hard upper bound on per-request timeouts.
    pub max_timeout: Duration,
    /// Maximum number of concurrent render executions enforced by the HTTP service semaphore.
    pub max_concurrent: usize,
}

impl Default for RenderPolicy {
    fn default() -> Self {
        Self {
            ssrf: SsrfPolicy::PublicOnly,
            allowed_hosts: Vec::new(),
            blocked_hosts: Vec::new(),
            default_timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            max_timeout: Duration::from_millis(MAX_TIMEOUT_MS),
            max_concurrent: DEFAULT_MAX_CONCURRENT,
        }
    }
}

impl RenderPolicy {
    /// Creates a policy with [`SsrfPolicy::PublicOnly`] and standard timeouts.
    #[must_use]
    pub fn public_only() -> Self {
        Self::default()
    }

    /// Creates a policy with [`SsrfPolicy::AllowAll`] (for trusted local or test targets).
    #[must_use]
    pub fn allow_all() -> Self {
        Self {
            ssrf: SsrfPolicy::AllowAll,
            ..Self::default()
        }
    }

    /// Restricts rendering to the provided hostnames (exact match or subdomain).
    #[must_use]
    pub fn with_allowed_hosts(mut self, hosts: impl IntoIterator<Item = String>) -> Self {
        self.allowed_hosts = hosts.into_iter().collect();
        self
    }

    /// Blocks rendering of the provided hostnames (exact match or subdomain).
    #[must_use]
    pub fn with_blocked_hosts(mut self, hosts: impl IntoIterator<Item = String>) -> Self {
        self.blocked_hosts = hosts.into_iter().collect();
        self
    }

    /// Overrides the default and maximum render timeouts.
    #[must_use]
    pub fn with_timeouts(mut self, default_timeout: Duration, max_timeout: Duration) -> Self {
        self.default_timeout = default_timeout;
        self.max_timeout = max_timeout.max(default_timeout);
        self
    }

    /// Overrides the maximum concurrent render slots (clamped to at least `1`).
    #[must_use]
    pub fn with_max_concurrent(mut self, max_concurrent: usize) -> Self {
        self.max_concurrent = max_concurrent.max(1);
        self
    }

    /// Resolves and bounds a requested timeout in milliseconds.
    ///
    /// # Errors
    ///
    /// Returns [`RenderError::InvalidInput`] if `requested_ms` is `Some(0)`.
    pub fn resolve_timeout(&self, requested_ms: Option<u64>) -> Result<Duration, RenderError> {
        match requested_ms {
            None => Ok(self.default_timeout.min(self.max_timeout)),
            Some(0) => Err(RenderError::InvalidInput(
                "timeout_ms must be greater than 0".to_owned(),
            )),
            Some(ms) => Ok(Duration::from_millis(ms).min(self.max_timeout)),
        }
    }

    /// Validates `raw` against the `http`/`https` allowlist, host lists, and SSRF policy.
    ///
    /// # Errors
    ///
    /// Returns [`RenderError::InvalidInput`] for missing or unparseable URLs, or
    /// [`RenderError::ForbiddenUrl`] when the scheme or host violates the policy.
    pub fn validate_url(&self, raw: &str) -> Result<Url, RenderError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(RenderError::InvalidInput("url is required".to_owned()));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(RenderError::InvalidInput(
                "url must not contain control characters".to_owned(),
            ));
        }
        let parsed = Url::parse(trimmed).map_err(|source| RenderError::InvalidUrl {
            url: trimmed.to_owned(),
            source,
        })?;
        let scheme = parsed.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(RenderError::ForbiddenUrl(format!(
                "unsupported scheme `{scheme}`; only http and https are allowed"
            )));
        }
        let Some(host) = parsed.host() else {
            return Err(RenderError::InvalidInput(
                "url must include a host".to_owned(),
            ));
        };
        let host_text = match &host {
            Host::Domain(domain) => domain.trim_end_matches('.').to_ascii_lowercase(),
            Host::Ipv4(ip) => ip.to_string(),
            Host::Ipv6(ip) => ip.to_string(),
        };
        if self
            .blocked_hosts
            .iter()
            .any(|blocked| host_matches(&host_text, blocked))
        {
            return Err(RenderError::ForbiddenUrl(format!(
                "host `{host_text}` is blocked by policy"
            )));
        }
        if !self.allowed_hosts.is_empty()
            && !self
                .allowed_hosts
                .iter()
                .any(|allowed| host_matches(&host_text, allowed))
        {
            return Err(RenderError::ForbiddenUrl(format!(
                "host `{host_text}` is not in allowed_hosts"
            )));
        }
        if self.ssrf == SsrfPolicy::PublicOnly {
            check_public_host(&host, &host_text)?;
        }
        Ok(parsed)
    }
}

fn host_matches(host_lower: &str, rule: &str) -> bool {
    let rule_lower = rule.trim().trim_end_matches('.').to_ascii_lowercase();
    if rule_lower.is_empty() {
        return false;
    }
    host_lower == rule_lower
        || host_lower
            .strip_suffix(&rule_lower)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn check_public_host(host: &Host<&str>, host_lower: &str) -> Result<(), RenderError> {
    match host {
        Host::Ipv4(ip) => {
            if is_non_public_ipv4(*ip) {
                return Err(RenderError::ForbiddenUrl(format!(
                    "IPv4 address `{ip}` is not publicly routable"
                )));
            }
        }
        Host::Ipv6(ip) => {
            if is_non_public_ipv6(*ip) {
                return Err(RenderError::ForbiddenUrl(format!(
                    "IPv6 address `{ip}` is not publicly routable"
                )));
            }
        }
        Host::Domain(_) => {
            const LOCAL_SUFFIXES: &[&str] = &[".localhost", ".local", ".internal", ".home.arpa"];
            if host_lower == "localhost"
                || LOCAL_SUFFIXES
                    .iter()
                    .any(|suffix| host_lower.ends_with(suffix))
            {
                return Err(RenderError::ForbiddenUrl(format!(
                    "local or internal hostname `{host_lower}` is forbidden by PublicOnly policy"
                )));
            }
            if let Ok(ip) = host_lower.parse::<IpAddr>() {
                let forbidden = match ip {
                    IpAddr::V4(v4) => is_non_public_ipv4(v4),
                    IpAddr::V6(v6) => is_non_public_ipv6(v6),
                };
                if forbidden {
                    return Err(RenderError::ForbiddenUrl(format!(
                        "IP literal `{ip}` is not publicly routable"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240
}

fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_non_public_ipv4(mapped);
    }
    let segments = ip.segments();
    let is_unique_local = (segments[0] & 0xfe00) == 0xfc00;
    let is_link_local = (segments[0] & 0xffc0) == 0xfe80;
    let is_documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_unique_local
        || is_link_local
        || is_documentation
}

/// Sanitizes a requested filename for safe inclusion in a `Content-Disposition` header.
///
/// Strips directory components, quotes, semicolons, and control characters, ensures a
/// `.pdf` extension, and falls back to [`DEFAULT_PDF_FILENAME`] when nothing safe remains.
#[must_use]
pub fn sanitize_filename(raw: &str) -> String {
    let leaf = raw.rsplit(['/', '\\']).next().unwrap_or_default();
    let mut cleaned: String = leaf
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
        .collect();
    while cleaned.starts_with(['.', '-', '_']) {
        cleaned.remove(0);
    }
    if cleaned.is_empty() {
        return DEFAULT_PDF_FILENAME.to_owned();
    }
    let has_pdf_ext =
        cleaned.len() >= 4 && cleaned[cleaned.len() - 4..].eq_ignore_ascii_case(".pdf");
    if !has_pdf_ext {
        let max_stem = MAX_FILENAME_LEN.saturating_sub(4);
        if cleaned.len() > max_stem {
            cleaned.truncate(max_stem);
        }
        cleaned.push_str(".pdf");
    } else if cleaned.len() > MAX_FILENAME_LEN {
        let max_stem = MAX_FILENAME_LEN.saturating_sub(4);
        let stem = cleaned[..max_stem].to_owned();
        cleaned = format!("{stem}.pdf");
    }
    if cleaned.eq_ignore_ascii_case(".pdf") {
        DEFAULT_PDF_FILENAME.to_owned()
    } else {
        cleaned
    }
}

/// Validates a custom HTTP header name/value pair against CRLF injection and invalid token bytes.
///
/// # Errors
///
/// Returns [`RenderError::InvalidInput`] if `name` is empty/malformed or `value` contains CR, LF, or NUL.
pub fn validate_header_pair(name: &str, value: &str) -> Result<(), RenderError> {
    if name.is_empty()
        || !name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
    {
        return Err(RenderError::InvalidInput(format!(
            "invalid HTTP header name `{name}`"
        )));
    }
    if value
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        return Err(RenderError::InvalidInput(format!(
            "HTTP header `{name}` value contains forbidden control characters"
        )));
    }
    Ok(())
}

/// Returns `true` when `name` is a hop-by-hop or transport-critical header that
/// `<meta name="prerender-header">` must never inject into HTTP responses.
#[must_use]
pub fn is_forbidden_response_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "connection"
            | "content-length"
            | "host"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "set-cookie"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}
