//! Thread-safe passive observation session state and observed response metadata.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use seleniumbase_rs_plugin::{PluginError, Result as PluginResult};
use serde::{Deserialize, Serialize};

use crate::auditors::cookies::{CookieAuditContext, audit_set_cookie};
use crate::auditors::sca::DetectedComponent;
use crate::error::Result as OwaspResult;
use crate::ptk::{PtkExtensionConfig, PtkExtensionStatus, PtkModuleCatalog};
use crate::report::{IntoDeduplicationMode, OwaspAuditReport};
use crate::types::Finding;

use super::config::{DEFAULT_MAX_FINDINGS, DEFAULT_MAX_OBSERVED_RESPONSES};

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
    ptk_catalog: Mutex<Option<PtkModuleCatalog>>,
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
            ptk_catalog: Mutex::new(None),
            last_target_url: Mutex::new(None),
        }
    }

    fn responses_lock(&self) -> MutexGuard<'_, VecDeque<ObservedResponse>> {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.responses)
    }

    fn findings_lock(&self) -> MutexGuard<'_, Vec<Finding>> {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.findings)
    }

    pub(crate) fn components_lock(&self) -> MutexGuard<'_, Vec<DetectedComponent>> {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.components)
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
            let mut last = seleniumbase_rs_plugin::lock_unpoisoned(&self.last_target_url);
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

    pub(crate) fn components(&self) -> Vec<DetectedComponent> {
        self.components_lock().clone()
    }

    pub(crate) fn headers_for_url(&self, url: &str) -> Vec<(String, String)> {
        let guard = self.responses_lock();
        let mut headers = Vec::new();
        for resp in guard.iter() {
            if resp.url == url {
                headers.extend(
                    resp.headers
                        .iter()
                        .map(|(name, value)| (name.to_owned(), value.to_owned())),
                );
            }
        }
        headers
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
        let url = seleniumbase_rs_plugin::lock_unpoisoned(&self.last_target_url).clone();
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
            *seleniumbase_rs_plugin::lock_unpoisoned(&self.ptk_catalog) = Some(catalog.clone());
        }
    }

    pub(crate) fn evaluate_ptk_response(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: Option<&str>,
    ) -> Vec<Finding> {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.ptk_catalog)
            .as_ref()
            .map_or_else(Vec::new, |cat| cat.evaluate_response(url, headers, body))
    }

    pub(crate) fn evaluate_ptk_dom(&self, url: &str, html: &str) -> Vec<Finding> {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.ptk_catalog)
            .as_ref()
            .map_or_else(Vec::new, |cat| cat.evaluate_dom(url, html))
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
        let cloned_cat = seleniumbase_rs_plugin::lock_unpoisoned(&self.ptk_catalog).clone();
        *seleniumbase_rs_plugin::lock_unpoisoned(&session.ptk_catalog) = cloned_cat;
        session
    }

    /// Clears collected responses, findings, and components.
    pub fn clear(&self) {
        self.responses_lock().clear();
        self.findings_lock().clear();
        self.components_lock().clear();
        self.observed_count.store(0, Ordering::Relaxed);
        self.dropped_findings.store(0, Ordering::Relaxed);
        *seleniumbase_rs_plugin::lock_unpoisoned(&self.last_target_url) = None;
    }

    /// Compiles an [`OwaspAuditReport`] from the current session state.
    ///
    /// `deduplicate` accepts either [`DeduplicationMode`](crate::report::DeduplicationMode) or a `bool`.
    #[must_use]
    pub fn build_report(
        &self,
        target_url: Option<String>,
        deduplicate: impl IntoDeduplicationMode,
    ) -> OwaspAuditReport {
        let resolved_target = target_url
            .or_else(|| seleniumbase_rs_plugin::lock_unpoisoned(&self.last_target_url).clone());
        OwaspAuditReport::from_parts(
            resolved_target,
            self.findings(),
            self.components(),
            self.observed_count(),
            self.ptk_modules_loaded(),
            None,
            deduplicate,
        )
    }
}
