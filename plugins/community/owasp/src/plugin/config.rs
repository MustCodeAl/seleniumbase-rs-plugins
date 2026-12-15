//! OWASP plugin configuration, thread-safe audit session state, and task input.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use seleniumbase_rs_plugin::{PluginError, Result as PluginResult};
use serde::{Deserialize, Serialize};

use crate::auditors::cookies::{CookieAuditContext, audit_set_cookie};
use crate::auditors::sca::DetectedComponent;
use crate::error::Result as OwaspResult;
use crate::ptk::{PtkExtensionConfig, PtkExtensionStatus};
use crate::report::OwaspAuditReport;
use crate::types::Finding;

/// Plugin identifier name.
pub const NAME: &str = "owasp";

/// Maximum observed HTTP responses kept in memory by default.
pub const DEFAULT_MAX_OBSERVED_RESPONSES: usize = 1_024;
/// Maximum passive findings kept in memory per session by default.
pub const DEFAULT_MAX_FINDINGS: usize = 2_048;

/// Configuration for [`OwaspPlugin`](super::OwaspPlugin).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OwaspConfig {
    /// Enable passive HTTP header, CSP, CORS, HSTS, and server banner auditing.
    pub headers: bool,
    /// Enable passive `Set-Cookie` and `document.cookie` attribute auditing.
    pub cookies: bool,
    /// Enable passive Base64URL JWT header/claims auditing.
    pub jwt: bool,
    /// Enable passive DOM, mixed content, SRI, storage, and `postMessage` auditing.
    pub dom: bool,
    /// Enable passive `<form>` and `<input>` posture auditing (transport, method, CSRF token, autocomplete).
    pub forms: bool,
    /// Enable passive client-side SCA library/version and EOL auditing.
    pub sca: bool,
    /// Optional OWASP PTK extension and `modules.json` configuration.
    pub ptk: Option<PtkExtensionConfig>,
    /// URL glob filters passed to [`NetworkInterest::observe`](seleniumbase_rs_plugin::NetworkInterest::observe) (empty observes all URLs).
    pub observe_urls: Vec<String>,
    /// Maximum observed response metadata records kept in [`AuditSession`].
    pub max_observed_responses: usize,
    /// Maximum passive findings kept in [`AuditSession`].
    pub max_findings: usize,
    /// Deduplicate identical findings when compiling [`OwaspAuditReport`].
    pub deduplicate: bool,
    /// Emit informational DOM sink inventory findings for inline scripts.
    pub inventory_dom_sinks: bool,
}

impl Default for OwaspConfig {
    fn default() -> Self {
        Self {
            headers: true,
            cookies: true,
            jwt: true,
            dom: true,
            forms: true,
            sca: true,
            ptk: None,
            observe_urls: Vec::new(),
            max_observed_responses: DEFAULT_MAX_OBSERVED_RESPONSES,
            max_findings: DEFAULT_MAX_FINDINGS,
            deduplicate: true,
            inventory_dom_sinks: true,
        }
    }
}

impl OwaspConfig {
    /// Creates a new configuration with all passive auditors enabled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures optional OWASP PTK extension & `modules.json` integration.
    #[must_use]
    pub fn ptk(mut self, ptk: PtkExtensionConfig) -> Self {
        self.ptk = Some(ptk);
        self
    }

    /// Restricts passive `on_response` observation to matching URL globs.
    #[must_use]
    pub fn observe_urls<I, S>(mut self, urls: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.observe_urls = urls.into_iter().map(Into::into).collect();
        self
    }

    /// Enables or disables header/CSP/CORS auditing.
    #[must_use]
    pub fn headers(mut self, enabled: bool) -> Self {
        self.headers = enabled;
        self
    }

    /// Enables or disables cookie auditing.
    #[must_use]
    pub fn cookies(mut self, enabled: bool) -> Self {
        self.cookies = enabled;
        self
    }

    /// Enables or disables passive JWT auditing.
    #[must_use]
    pub fn jwt(mut self, enabled: bool) -> Self {
        self.jwt = enabled;
        self
    }

    /// Enables or disables passive DOM/storage auditing.
    #[must_use]
    pub fn dom(mut self, enabled: bool) -> Self {
        self.dom = enabled;
        self
    }

    /// Enables or disables passive `<form>` and `<input>` posture auditing.
    #[must_use]
    pub fn forms(mut self, enabled: bool) -> Self {
        self.forms = enabled;
        self
    }

    /// Enables or disables passive client-side SCA auditing.
    #[must_use]
    pub fn sca(mut self, enabled: bool) -> Self {
        self.sca = enabled;
        self
    }

    /// Controls finding deduplication during report generation.
    #[must_use]
    pub fn deduplicate(mut self, deduplicate: bool) -> Self {
        self.deduplicate = deduplicate;
        self
    }

    /// Validates configuration invariants before building [`OwaspPlugin`].
    pub(crate) fn check(&self) -> PluginResult<()> {
        const MAX_CONFIG_LIMIT: usize = 100_000;
        if !(1..=MAX_CONFIG_LIMIT).contains(&self.max_observed_responses) {
            return Err(PluginError::Config(
                "owasp: `max_observed_responses` must be 1 to 100000".to_owned(),
            ));
        }
        if !(1..=MAX_CONFIG_LIMIT).contains(&self.max_findings) {
            return Err(PluginError::Config(
                "owasp: `max_findings` must be 1 to 100000".to_owned(),
            ));
        }
        if self.observe_urls.iter().any(|u| u.trim().is_empty()) {
            return Err(PluginError::Config(
                "owasp: `observe_urls` entries cannot be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Passive HTTP response metadata recorded by [`OwaspPlugin`](super::OwaspPlugin) via [`Plugin::on_response`](seleniumbase_rs_plugin::Plugin::on_response) or protocol events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ObservedResponse {
    /// Request URL.
    pub url: String,
    /// HTTP status code (`0` when blocked/failed before response).
    pub status: u16,
    /// Response MIME type.
    pub mime: String,
    /// Observed headers (`name`, `value`).
    pub headers: Vec<(String, String)>,
}

/// Thread-safe collector accumulating passive network observations and findings across hooks.
#[derive(Debug)]
pub struct AuditSession {
    max_responses: usize,
    max_findings: usize,
    responses: Mutex<VecDeque<ObservedResponse>>,
    findings: Mutex<Vec<Finding>>,
    components: Mutex<Vec<DetectedComponent>>,
    observed_count: AtomicUsize,
    dropped_findings: AtomicUsize,
    ptk_modules_loaded: AtomicUsize,
    last_target_url: Mutex<Option<String>>,
}

impl Default for AuditSession {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_OBSERVED_RESPONSES, DEFAULT_MAX_FINDINGS)
    }
}

impl AuditSession {
    /// Creates a bounded thread-safe audit session collector.
    #[must_use]
    pub fn new(max_responses: usize, max_findings: usize) -> Self {
        Self {
            max_responses: max_responses.max(1),
            max_findings: max_findings.max(1),
            responses: Mutex::new(VecDeque::new()),
            findings: Mutex::new(Vec::new()),
            components: Mutex::new(Vec::new()),
            observed_count: AtomicUsize::new(0),
            dropped_findings: AtomicUsize::new(0),
            ptk_modules_loaded: AtomicUsize::new(0),
            last_target_url: Mutex::new(None),
        }
    }

    fn responses_lock(&self) -> MutexGuard<'_, VecDeque<ObservedResponse>> {
        self.responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn findings_lock(&self) -> MutexGuard<'_, Vec<Finding>> {
        self.findings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn components_lock(&self) -> MutexGuard<'_, Vec<DetectedComponent>> {
        self.components
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Records a passively observed HTTP response and updates `last_target_url`.
    pub fn record_response(
        &self,
        url: String,
        status: u16,
        mime: String,
        headers: Vec<(String, String)>,
    ) {
        self.observed_count.fetch_add(1, Ordering::Relaxed);
        {
            let mut last = self
                .last_target_url
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if last.is_none() || mime.to_ascii_lowercase().contains("html") {
                *last = Some(url.clone());
            }
        }
        let mut guard = self.responses_lock();
        while guard.len() >= self.max_responses {
            guard.pop_front();
        }
        guard.push_back(ObservedResponse {
            url,
            status,
            mime,
            headers,
        });
    }

    /// Appends passive findings up to the configured session limit.
    pub fn record_findings(&self, new_findings: impl IntoIterator<Item = Finding>) {
        let mut guard = self.findings_lock();
        for finding in new_findings {
            if guard.len() < self.max_findings {
                guard.push(finding);
            } else {
                self.dropped_findings.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Records passively detected SCA components.
    pub fn record_components(&self, new_components: impl IntoIterator<Item = DetectedComponent>) {
        let mut guard = self.components_lock();
        for comp in new_components {
            if !guard
                .iter()
                .any(|c| c.name == comp.name && c.version == comp.version)
            {
                guard.push(comp);
            }
        }
    }

    /// Snapshot of all findings accumulated in this session.
    #[must_use]
    pub fn findings(&self) -> Vec<Finding> {
        self.findings_lock().clone()
    }

    /// Drains and returns all findings accumulated in this session.
    #[must_use]
    pub fn take_findings(&self) -> Vec<Finding> {
        std::mem::take(&mut *self.findings_lock())
    }

    /// Snapshot of all observed response metadata.
    #[must_use]
    pub fn observed_responses(&self) -> Vec<ObservedResponse> {
        self.responses_lock().iter().cloned().collect()
    }

    /// Total number of responses observed during this session.
    #[must_use]
    pub fn observed_count(&self) -> usize {
        self.observed_count.load(Ordering::Relaxed)
    }

    /// Count of findings dropped after reaching `max_findings`.
    #[must_use]
    pub fn dropped_findings(&self) -> usize {
        self.dropped_findings.load(Ordering::Relaxed)
    }

    /// Records the number of passive PTK modules loaded from `modules.json`.
    pub fn set_ptk_modules_loaded(&self, count: usize) {
        self.ptk_modules_loaded.store(count, Ordering::Relaxed);
    }

    /// Number of passive PTK modules loaded.
    #[must_use]
    pub fn ptk_modules_loaded(&self) -> usize {
        self.ptk_modules_loaded.load(Ordering::Relaxed)
    }

    pub(crate) fn record_extra_cookies(&self, headers: &[(String, String)]) {
        let url = self
            .last_target_url
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let ctx = CookieAuditContext::from_url(url.as_deref());
        let mut findings = Vec::new();
        for (header_name, header_val) in headers {
            if header_name.eq_ignore_ascii_case("set-cookie") {
                for line in header_val.lines() {
                    if !line.trim().is_empty() {
                        findings.extend(audit_set_cookie(line, &ctx));
                    }
                }
            }
        }
        self.record_findings(findings);
    }

    fn record_ptk_catalog(&self, status: &PtkExtensionStatus) {
        if let Some(catalog) = &status.catalog {
            self.ptk_modules_loaded
                .store(catalog.passive_modules().len(), Ordering::Relaxed);
        }
    }

    pub(crate) fn validate_ptk(&self, ptk: &PtkExtensionConfig) -> OwaspResult<PtkExtensionStatus> {
        let status = ptk.validate()?;
        self.record_ptk_catalog(&status);
        Ok(status)
    }

    pub(crate) async fn validate_ptk_for_launch(
        &self,
        ptk: PtkExtensionConfig,
    ) -> PluginResult<PtkExtensionStatus> {
        let status = tokio::task::spawn_blocking(move || ptk.validate_for_launch())
            .await
            .map_err(|err| PluginError::with_source("owasp", err))?
            .map_err(|err| PluginError::with_source("owasp", err))?;
        self.record_ptk_catalog(&status);
        Ok(status)
    }

    pub(crate) fn fork_empty(&self, max_responses: usize, max_findings: usize) -> Self {
        let session = Self::new(max_responses, max_findings);
        session.ptk_modules_loaded.store(
            self.ptk_modules_loaded.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        session
    }

    /// Clears collected responses, findings, and components.
    pub fn clear(&self) {
        self.responses_lock().clear();
        self.findings_lock().clear();
        self.components_lock().clear();
        self.observed_count.store(0, Ordering::Relaxed);
        self.dropped_findings.store(0, Ordering::Relaxed);
        *self
            .last_target_url
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Compiles an [`OwaspAuditReport`] from the current session state.
    #[must_use]
    pub fn build_report(&self, target_url: Option<String>, deduplicate: bool) -> OwaspAuditReport {
        let resolved_target = target_url.or_else(|| {
            self.last_target_url
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        });
        OwaspAuditReport::from_parts(
            resolved_target,
            self.findings(),
            self.components_lock().clone(),
            self.observed_count(),
            self.ptk_modules_loaded(),
            None,
            deduplicate,
        )
    }
}

/// Optional input accepted by [`OwaspPlugin`] `Task` and `JobRunner`.
#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct AuditTaskInput {
    /// Optional URL to navigate to before running the active page audit.
    #[serde(alias = "target_url")]
    pub(crate) url: Option<String>,
    /// Optional HTTP response headers supplied directly alongside page inspection.
    pub(crate) headers: Option<BTreeMap<String, String>>,
    /// Optional `Set-Cookie` header lines supplied directly.
    pub(crate) set_cookies: Vec<String>,
    /// Optional HTML override used only when the page returns no HTML.
    pub(crate) html: Option<String>,
}

impl fmt::Debug for AuditTaskInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditTaskInput")
            .field("url", &self.url)
            .field(
                "headers_count",
                &self.headers.as_ref().map_or(0, BTreeMap::len),
            )
            .field(
                "set_cookies",
                &format_args!("<{} redacted>", self.set_cookies.len()),
            )
            .field("has_html", &self.html.is_some())
            .finish()
    }
}
