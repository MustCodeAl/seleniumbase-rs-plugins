//! OWASP plugin configuration, toggle types, and task input model.

use std::collections::BTreeMap;
use std::fmt;

use seleniumbase_rs_plugin::{PluginError, Result as PluginResult};
use serde::{Deserialize, Serialize};

use crate::ptk::PtkExtensionConfig;
use crate::report::IntoDeduplicationMode;
use crate::types::Severity;

/// Plugin identifier name.
pub const NAME: &str = "owasp";

/// Maximum observed HTTP responses kept in memory by default.
pub const DEFAULT_MAX_OBSERVED_RESPONSES: usize = 1_024;
/// Maximum passive findings kept in memory per session by default.
pub const DEFAULT_MAX_FINDINGS: usize = 2_048;

/// Enables or disables an individual passive OWASP auditor in [`OwaspConfig`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CheckToggle {
    /// Run this passive auditor.
    #[default]
    Enabled,
    /// Skip this passive auditor.
    Disabled,
}

impl CheckToggle {
    /// Returns `true` when this toggle is [`Self::Enabled`].
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for bool {}
    impl Sealed for super::CheckToggle {}
}

/// Accepts either [`CheckToggle`] or a `bool` (`true` maps to [`CheckToggle::Enabled`]).
pub trait IntoCheckToggle: sealed::Sealed {
    /// Converts this value into a [`CheckToggle`].
    fn into_check_toggle(self) -> CheckToggle;
}

impl IntoCheckToggle for CheckToggle {
    fn into_check_toggle(self) -> CheckToggle {
        self
    }
}

impl IntoCheckToggle for bool {
    fn into_check_toggle(self) -> CheckToggle {
        if self {
            CheckToggle::Enabled
        } else {
            CheckToggle::Disabled
        }
    }
}

/// Configuration for [`OwaspPlugin`](super::OwaspPlugin).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "public serde config toggles for each passive OWASP auditor and report option"
)]
pub struct OwaspConfig {
    /// Enable passive HTTP header, CSP, CORS, HSTS, and server banner auditing.
    pub headers: bool,
    /// Enable passive `Set-Cookie` and `document.cookie` attribute auditing.
    pub cookies: bool,
    /// Enable passive `Base64URL` JWT header/claims auditing.
    pub jwt: bool,
    /// Enable passive DOM, mixed content, SRI, storage, and `postMessage` auditing.
    pub dom: bool,
    /// Enable passive `<form>` and `<input>` posture auditing (transport, method, CSRF token, autocomplete).
    pub forms: bool,
    /// Enable passive endpoint, source map, error disclosure, and response-body secret auditing.
    pub exposure: bool,
    /// Enable passive client-side SCA library/version and EOL auditing.
    pub sca: bool,
    /// Optional severity gate causing `Task::run` to return an error when findings meet or exceed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_on: Option<Severity>,
    /// Optional OWASP PTK extension and `modules.json` configuration.
    pub ptk: Option<PtkExtensionConfig>,
    /// URL glob filters passed to [`NetworkInterest::observe`](seleniumbase_rs_plugin::NetworkInterest::observe) (empty observes all URLs).
    pub observe_urls: Vec<String>,
    /// Maximum observed response metadata records kept in [`AuditSession`](super::AuditSession).
    pub max_observed_responses: usize,
    /// Maximum passive findings kept in [`AuditSession`](super::AuditSession).
    pub max_findings: usize,
    /// Deduplicate identical findings when compiling [`OwaspAuditReport`](crate::OwaspAuditReport).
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
            exposure: true,
            sca: true,
            fail_on: None,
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
    ///
    /// Accepts either [`CheckToggle`] or a `bool`.
    #[must_use]
    pub fn headers(mut self, toggle: impl IntoCheckToggle) -> Self {
        self.headers = toggle.into_check_toggle().is_enabled();
        self
    }

    /// Enables or disables cookie auditing.
    ///
    /// Accepts either [`CheckToggle`] or a `bool`.
    #[must_use]
    pub fn cookies(mut self, toggle: impl IntoCheckToggle) -> Self {
        self.cookies = toggle.into_check_toggle().is_enabled();
        self
    }

    /// Enables or disables passive JWT auditing.
    ///
    /// Accepts either [`CheckToggle`] or a `bool`.
    #[must_use]
    pub fn jwt(mut self, toggle: impl IntoCheckToggle) -> Self {
        self.jwt = toggle.into_check_toggle().is_enabled();
        self
    }

    /// Enables or disables passive DOM/storage auditing.
    ///
    /// Accepts either [`CheckToggle`] or a `bool`.
    #[must_use]
    pub fn dom(mut self, toggle: impl IntoCheckToggle) -> Self {
        self.dom = toggle.into_check_toggle().is_enabled();
        self
    }

    /// Enables or disables passive `<form>` and `<input>` posture auditing.
    ///
    /// Accepts either [`CheckToggle`] or a `bool`.
    #[must_use]
    pub fn forms(mut self, toggle: impl IntoCheckToggle) -> Self {
        self.forms = toggle.into_check_toggle().is_enabled();
        self
    }

    /// Enables or disables passive client-side SCA auditing.
    ///
    /// Accepts either [`CheckToggle`] or a `bool`.
    #[must_use]
    pub fn sca(mut self, toggle: impl IntoCheckToggle) -> Self {
        self.sca = toggle.into_check_toggle().is_enabled();
        self
    }

    /// Controls finding deduplication during report generation.
    ///
    /// Accepts either [`DeduplicationMode`](crate::report::DeduplicationMode) or a `bool`.
    #[must_use]
    pub fn deduplicate(mut self, mode: impl IntoDeduplicationMode) -> Self {
        self.deduplicate = mode.into_deduplication_mode().should_deduplicate();
        self
    }

    /// Disables passive endpoint, source map, error disclosure, and response-body secret auditing.
    #[must_use]
    pub const fn without_exposure(mut self) -> Self {
        self.exposure = false;
        self
    }

    /// Sets a minimum [`Severity`] threshold that causes [`OwaspPlugin`](super::OwaspPlugin) task runs to fail.
    #[must_use]
    pub const fn fail_on(mut self, threshold: Severity) -> Self {
        self.fail_on = Some(threshold);
        self
    }

    /// Validates configuration invariants before building [`OwaspPlugin`](super::OwaspPlugin).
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

/// Optional input accepted by [`OwaspPlugin`](super::OwaspPlugin) `Task` and `JobRunner`.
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
