//! Request, query, and status DTO types for [`ZapClient`](super::ZapClient).

use serde::{Deserialize, Serialize};

use crate::report::ZapRisk;

use super::COMPLETE_PERCENT;

/// Whether an active scan covers only the target URL or recurses across its subtree.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ActiveScanScope {
    /// Scan only the specified URL without recursing.
    #[default]
    SingleUrl,
    /// Recurse across paths beneath the specified URL.
    Subtree,
}

/// Whether an active scan restricts itself to URLs already in ZAP's configured context scope.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum InScopeFilter {
    /// Restrict active scan requests to ZAP's defined in-scope URLs.
    #[default]
    InScopeOnly,
    /// Scan the requested target even if no ZAP context scope was configured.
    AnyTarget,
}

/// Parameters for triggering an opt-in ZAP active scan via `/JSON/ascan/action/scan/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ActiveScanRequest {
    /// Authorized target URL to scan.
    pub url: String,
    /// Whether ZAP recurses under [`Self::url`].
    pub scope: ActiveScanScope,
    /// Whether ZAP limits scanning to configured in-scope URLs.
    pub in_scope_filter: InScopeFilter,
    /// Optional ZAP scan policy name.
    pub scan_policy_name: Option<String>,
    /// Optional HTTP method override.
    pub method: Option<String>,
    /// Optional POST request body.
    pub post_data: Option<String>,
}

impl ActiveScanRequest {
    /// Creates a new active scan request targeting `url` (`SingleUrl` + `InScopeOnly` defaults).
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            scope: ActiveScanScope::SingleUrl,
            in_scope_filter: InScopeFilter::InScopeOnly,
            scan_policy_name: None,
            method: None,
            post_data: None,
        }
    }

    /// Sets single-URL or subtree scan recursion.
    #[must_use]
    pub const fn with_scope(mut self, scope: ActiveScanScope) -> Self {
        self.scope = scope;
        self
    }

    /// Sets ZAP in-scope filtering behavior.
    #[must_use]
    pub const fn with_in_scope_filter(mut self, filter: InScopeFilter) -> Self {
        self.in_scope_filter = filter;
        self
    }

    /// Sets an optional ZAP scan policy name.
    #[must_use]
    pub fn with_scan_policy(mut self, policy: impl Into<String>) -> Self {
        self.scan_policy_name = Some(policy.into());
        self
    }
}

/// Progress snapshot returned by `/JSON/ascan/view/status/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ActiveScanStatus {
    /// Scan identifier returned by [`super::ZapClient::start_active_scan`].
    pub scan_id: String,
    /// Completion percentage (`0..=100`).
    pub percent: u8,
}

impl ActiveScanStatus {
    /// Returns `true` when ZAP reports `100%` completion.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.percent >= COMPLETE_PERCENT
    }
}

/// Optional filters passed to `/JSON/alert/view/alerts/`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AlertQuery {
    /// Filter alerts matching this base URL prefix.
    pub base_url: Option<String>,
    /// Zero-based pagination start offset.
    pub start: Option<u32>,
    /// Maximum number of alerts to fetch.
    pub count: Option<u32>,
    /// Optional risk filter.
    pub risk: Option<ZapRisk>,
}

impl AlertQuery {
    /// Creates an unfiltered alert query.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Filters alerts by base URL prefix.
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    /// Sets pagination start and count.
    #[must_use]
    pub const fn with_page(mut self, start: u32, count: u32) -> Self {
        self.start = Some(start);
        self.count = Some(count);
        self
    }

    /// Filters alerts by a specific [`ZapRisk`] rating.
    #[must_use]
    pub const fn with_risk(mut self, risk: ZapRisk) -> Self {
        self.risk = Some(risk);
        self
    }
}

/// Result returned after importing a HAR document into ZAP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ZapImportResult {
    /// Status string returned by ZAP (`"OK"` on success).
    pub result: String,
}
