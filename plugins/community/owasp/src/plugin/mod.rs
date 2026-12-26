//! `OwaspPlugin`, thread-safe `AuditSession`, passive network observer, and `Task` runner.

mod audit;
mod config;
mod helpers;
mod session;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use seleniumbase_rs_plugin::{
    BrowserHandle, Capability, Category, Configurable, JobRunner, LaunchSettings, Metadata,
    NetworkInterest, PageHandle, PathScope, Plugin, PluginError, ProtocolEvent, RequestFilter,
    Requirements, ResponseView, Result as PluginResult, Task, TaskContext, config::options,
};
use serde_json::Value;

use crate::error::Result;
use crate::ptk::PtkExtensionStatus;
use crate::report::OwaspAuditReport;

use audit::{
    DEFAULT_MAX_BODY_BYTES, audit_observed_response, audit_page_with_input, handle_protocol_event,
};
use config::AuditTaskInput;
pub use config::{
    CheckToggle, DEFAULT_MAX_FINDINGS, DEFAULT_MAX_OBSERVED_RESPONSES, IntoCheckToggle, NAME,
    OwaspConfig,
};
use helpers::{asks_for_old_headless, parse_task_input, to_plugin_error};
pub use session::{AuditSession, ObservedResponse};

/// Defensive OWASP passive security auditing and OWASP PTK integration plugin.
#[derive(Debug)]
pub struct OwaspPlugin {
    config: OwaspConfig,
    interest: NetworkInterest,
    session: Arc<AuditSession>,
    ptk_status: Mutex<Option<PtkExtensionStatus>>,
}

impl Default for OwaspPlugin {
    fn default() -> Self {
        Self {
            config: OwaspConfig::default(),
            interest: NetworkInterest::none()
                .observe(RequestFilter::any().max_body(DEFAULT_MAX_BODY_BYTES)),
            session: Arc::new(AuditSession::default()),
            ptk_status: Mutex::new(None),
        }
    }
}

impl OwaspPlugin {
    /// Builds an [`OwaspPlugin`] from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] when bounds or URL filters are invalid.
    pub fn new(config: OwaspConfig) -> PluginResult<Self> {
        config.check()?;
        let mut interest = NetworkInterest::none();
        if config.observe_urls.is_empty() {
            interest = interest.observe(RequestFilter::any().max_body(DEFAULT_MAX_BODY_BYTES));
        } else {
            for glob in &config.observe_urls {
                interest = interest.observe(
                    RequestFilter::any()
                        .url(glob.as_str())
                        .max_body(DEFAULT_MAX_BODY_BYTES),
                );
            }
        }
        let session = Arc::new(AuditSession::new(
            config.max_observed_responses,
            config.max_findings,
        ));
        Ok(Self {
            config,
            interest,
            session,
            ptk_status: Mutex::new(None),
        })
    }

    /// Returns the plugin's configuration.
    #[must_use]
    pub fn config(&self) -> &OwaspConfig {
        &self.config
    }

    /// Returns the thread-safe passive [`AuditSession`] collector.
    #[must_use]
    pub fn session(&self) -> &AuditSession {
        &self.session
    }

    /// Returns the validated PTK extension status once `before_launch` or
    /// [`Self::validate_ptk`] has run.
    #[must_use]
    pub fn ptk_status(&self) -> Option<PtkExtensionStatus> {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.ptk_status).clone()
    }

    /// Validates configured PTK extension directory/archive and `modules.json` catalog.
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError`](crate::OwaspError) if extension validation or catalog parsing fails.
    pub fn validate_ptk(&self) -> Result<Option<PtkExtensionStatus>> {
        let Some(ptk) = &self.config.ptk else {
            return Ok(None);
        };
        let status = self.session.validate_ptk(ptk)?;
        *seleniumbase_rs_plugin::lock_unpoisoned(&self.ptk_status) = Some(status.clone());
        Ok(Some(status))
    }

    /// Passively inspects an open [`PageHandle`] via [`PageHandle::evaluate`], runs all enabled
    /// auditors, merges passive network findings from [`Self::session`], and returns a complete
    /// [`OwaspAuditReport`].
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError::Plugin`](crate::OwaspError::Plugin) if evaluating JavaScript on the page fails or lacks
    /// [`Capability::PageEvaluate`].
    pub async fn audit_page(&self, page: &dyn PageHandle) -> Result<OwaspAuditReport> {
        audit_page_with_input(
            &self.config,
            &self.session,
            page,
            &AuditTaskInput::default(),
        )
        .await
    }

    fn fresh(&self) -> Self {
        let session = Arc::new(
            self.session
                .fork_empty(self.config.max_observed_responses, self.config.max_findings),
        );
        Self {
            config: self.config.clone(),
            interest: self.interest.clone(),
            session,
            ptk_status: Mutex::new(self.ptk_status()),
        }
    }
}

impl Configurable for OwaspPlugin {
    const NAME: &'static str = NAME;

    fn describe() -> Metadata {
        Metadata::new(Category::Core)
            .version(env!("CARGO_PKG_VERSION"))
            .summary(
                "Defensive passive OWASP security auditing (headers, CSP, CORS, cookies, JWT, DOM, SCA) and OWASP PTK integration",
            )
            .capabilities([
                Capability::NetObserve,
                Capability::PageEvaluate,
                Capability::Task,
            ])
            .optional(Capability::NetSensitive)
            .optional(Capability::NetBodies)
            .optional(Capability::LaunchExtensions)
            .optional(Capability::PageNavigate)
            .optional(Capability::Cdp("Network".into()))
    }

    fn configure(value: &Value) -> PluginResult<Self> {
        Self::new(options::<OwaspConfig>(NAME, value)?)
    }
}

#[async_trait]
impl Plugin for OwaspPlugin {
    fn name(&self) -> &str {
        NAME
    }

    fn requirements(&self) -> Requirements {
        if self
            .config
            .ptk
            .as_ref()
            .is_some_and(|p| p.extension_dir.is_some())
        {
            Requirements::CHROMIUM_ONLY | Requirements::LAUNCH_ONLY
        } else {
            Requirements::CHROMIUM_ONLY
        }
    }

    fn metadata(&self) -> Metadata {
        let mut meta = Self::describe();
        if let Some(ptk) = &self.config.ptk {
            if ptk.extension_dir.is_some() {
                meta = meta.capability(Capability::LaunchExtensions);
            }
            let paths = ptk.declared_paths();
            if !paths.is_empty() {
                meta = meta.capability(Capability::HostFsRead(PathScope::Declared(paths)));
            }
        }
        meta
    }

    fn per_launch(&self) -> Option<Arc<dyn Plugin>> {
        Some(Arc::new(self.fresh()))
    }

    fn network(&self) -> NetworkInterest {
        self.interest.clone()
    }

    fn protocol_events(&self) -> &[&str] {
        &[
            "Network.responseReceived",
            "Network.responseReceivedExtraInfo",
        ]
    }

    fn task(&self) -> Option<&dyn Task> {
        Some(self)
    }

    fn job_runner(&self) -> Option<&dyn JobRunner> {
        Some(self)
    }

    async fn before_launch(&self, launch: &mut LaunchSettings) -> PluginResult<()> {
        let Some(ptk) = &self.config.ptk else {
            return Ok(());
        };
        if ptk.extension_dir.is_some() && asks_for_old_headless(&launch.args) {
            return Err(PluginError::other(
                "owasp: PTK extension cannot be loaded in Chrome's old headless mode (--headless=old)",
            ));
        }
        let status = self.session.validate_ptk_for_launch(ptk.clone()).await?;
        if let Some(dir) = &status.extension_dir
            && !launch.extensions.contains(dir)
        {
            launch.extensions.push(dir.clone());
        }
        *seleniumbase_rs_plugin::lock_unpoisoned(&self.ptk_status) = Some(status);
        Ok(())
    }

    async fn on_response(&self, response: &ResponseView<'_>) -> PluginResult<()> {
        audit_observed_response(&self.config, &self.session, response);
        Ok(())
    }

    async fn on_protocol_event(
        &self,
        _browser: &dyn BrowserHandle,
        event: &ProtocolEvent,
    ) -> PluginResult<()> {
        handle_protocol_event(&self.config, &self.session, event);
        Ok(())
    }
}

#[async_trait]
impl JobRunner for OwaspPlugin {
    async fn run_job(&self, page: &dyn PageHandle, job: &Value) -> PluginResult<Value> {
        let input = parse_task_input(job)?;
        if let Some(url) = &input.url {
            page.navigate(url).await?;
        }
        let report = audit_page_with_input(&self.config, &self.session, page, &input)
            .await
            .map_err(to_plugin_error)?;
        serde_json::to_value(&report)
            .map_err(|err| PluginError::with_source("owasp: failed to serialize report", err))
    }
}

#[async_trait]
impl Task for OwaspPlugin {
    async fn run(&self, cx: &TaskContext<'_>) -> PluginResult<Value> {
        let input = parse_task_input(cx.input())?;
        let browser = cx.plugins().guarded_browser(NAME, cx.browser())?;
        let page = browser.new_page(None).await?;

        let audit_res = async {
            if let Some(url) = &input.url {
                page.navigate(url).await?;
            }
            audit_page_with_input(&self.config, &self.session, &*page, &input)
                .await
                .map_err(to_plugin_error)
        }
        .await;

        if page.close().await.is_err() {
            // Best-effort tab cleanup; preserve audit_res as the returned outcome.
        }
        let report = audit_res?;

        for finding in &report.findings {
            let line = serde_json::to_value(finding).map_err(|err| {
                PluginError::with_source("owasp: failed to serialize finding", err)
            })?;
            cx.sink().record(&line)?;
        }

        if let Some(threshold) = self.config.fail_on
            && report.exceeds_threshold(threshold)
        {
            let highest = report.highest_severity().unwrap_or(threshold);
            return Err(PluginError::other(format!(
                "owasp: security gate failed with {} total finding(s); highest severity `{highest}` met or exceeded `fail_on` threshold `{threshold}`",
                report.summary.total
            )));
        }

        serde_json::to_value(&report)
            .map_err(|err| PluginError::with_source("owasp: failed to serialize report", err))
    }
}
