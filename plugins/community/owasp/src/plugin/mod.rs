//! `OwaspPlugin`, thread-safe `AuditSession`, passive network observer, and `Task` runner.

mod config;
mod helpers;

use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use seleniumbase_rs_plugin::{
    BrowserHandle, Capability, Category, Configurable, JobRunner, LaunchSettings, Metadata,
    NetworkInterest, PageHandle, PathScope, Plugin, PluginError, ProtocolEvent, RequestFilter,
    Requirements, ResourceKind, ResponseView, Result as PluginResult, Task, TaskContext,
    config::options,
};
use serde_json::Value;

use crate::auditors::cookies::{CookieAuditContext, audit_cookies, audit_set_cookie};
use crate::auditors::dom::{DomAuditOptions, DomSnapshot, audit_dom};
use crate::auditors::forms::{audit_forms, parse_forms_from_value};
use crate::auditors::headers::{HeaderAuditContext, audit_headers};
use crate::auditors::sca::audit_sca;
use crate::error::Result;
use crate::ptk::{PtkAgentSnapshot, PtkExtensionStatus};
use crate::report::OwaspAuditReport;
use crate::types::{AuditorKind, Finding};

use config::AuditTaskInput;
pub use config::{
    AuditSession, DEFAULT_MAX_FINDINGS, DEFAULT_MAX_OBSERVED_RESPONSES, NAME, ObservedResponse,
    OwaspConfig,
};
use helpers::{
    PAGE_AUDIT_JS, ResponseKind, asks_for_old_headless, extract_cdp_header_pairs,
    parse_document_cookie_str, parse_task_input, to_plugin_error,
};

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
            interest: NetworkInterest::none().observe(RequestFilter::any()),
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
            interest = interest.observe(RequestFilter::any());
        } else {
            for glob in &config.observe_urls {
                interest = interest.observe(RequestFilter::any().url(glob.as_str()));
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
        self.ptk_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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
        *self
            .ptk_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(status.clone());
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
        self.audit_page_with_input(page, &AuditTaskInput::default())
            .await
    }

    async fn audit_page_with_input(
        &self,
        page: &dyn PageHandle,
        input: &AuditTaskInput,
    ) -> Result<OwaspAuditReport> {
        let eval_reply = page.evaluate(PAGE_AUDIT_JS).await?;
        let page_url = eval_reply
            .get("url")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| input.url.clone());

        let resolved_url = match page_url {
            Some(u) => u,
            None => page
                .url()
                .await
                .unwrap_or_else(|_| "about:blank".to_owned()),
        };

        let mut snapshot = if eval_reply.is_object() {
            DomSnapshot::from_value(&resolved_url, &eval_reply)
        } else if let Some(html) = &input.html {
            DomSnapshot::from_html(resolved_url.clone(), html.clone())
        } else {
            DomSnapshot::new(resolved_url.clone())
        };
        if snapshot.html.is_empty()
            && let Some(html) = &input.html
        {
            let fallback = DomSnapshot::from_html(resolved_url.clone(), html.clone());
            if snapshot.scripts.is_empty() {
                snapshot.scripts = fallback.scripts;
            }
            if snapshot.stylesheets.is_empty() {
                snapshot.stylesheets = fallback.stylesheets;
            }
            if snapshot.links.is_empty() {
                snapshot.links = fallback.links;
            }
            if snapshot.comments.is_empty() {
                snapshot.comments = fallback.comments;
            }
            if snapshot.active_elements.is_empty() {
                snapshot.active_elements = fallback.active_elements;
            }
            if snapshot.passive_elements.is_empty() {
                snapshot.passive_elements = fallback.passive_elements;
            }
            if snapshot.password_inputs.is_empty() {
                snapshot.password_inputs = fallback.password_inputs;
            }
        }

        let mut findings = self.session.findings();
        let mut components = self.session.components_lock().clone();

        // Collect headers associated with this URL from passive network observation + optional input.
        let mut combined_headers: Vec<(String, String)> = Vec::new();
        for resp in self.session.observed_responses() {
            if resp.url == resolved_url {
                combined_headers.extend(resp.headers);
            }
        }
        if let Some(extra_headers) = &input.headers {
            for (k, v) in extra_headers {
                combined_headers.push((k.clone(), v.clone()));
            }
            let pairs: Vec<(String, String)> = extra_headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            self.run_header_pipeline(
                &resolved_url,
                200,
                "text/html",
                ResponseKind::Document,
                &pairs,
                &mut findings,
            );
        }
        for sc in &input.set_cookies {
            if self.config.cookies {
                let ctx = CookieAuditContext::from_url(Some(&resolved_url));
                findings.extend(audit_set_cookie(sc, &ctx));
            }
        }

        // Cookies from `document.cookie`
        if self.config.cookies
            && let Some(cookie_str) = eval_reply.get("documentCookie").and_then(Value::as_str)
            && !cookie_str.trim().is_empty()
        {
            let parsed_cookies = parse_document_cookie_str(cookie_str);
            let ctx = CookieAuditContext::from_url(Some(&resolved_url));
            findings.extend(audit_cookies(&parsed_cookies, &ctx));
        }

        // Passive DOM, storage, SRI, mixed-content, tabnabbing, postMessage audit
        if self.config.dom {
            let dom_opts = DomAuditOptions {
                inventory_dom_sinks: self.config.inventory_dom_sinks,
                audit_storage: true,
            };
            findings.extend(audit_dom(&snapshot, &dom_opts));
        }

        // Passive `<form>` and `<input>` posture audit
        if self.config.forms {
            let forms = parse_forms_from_value(&eval_reply);
            if !forms.is_empty() {
                findings.extend(audit_forms(&resolved_url, &forms));
            }
        }

        // Passive SCA library/version & EOL advisory audit
        if self.config.sca {
            let sca_res = audit_sca(&snapshot, &combined_headers);
            findings.extend(sca_res.findings);
            for comp in sca_res.components {
                if !components
                    .iter()
                    .any(|c| c.name == comp.name && c.version == comp.version)
                {
                    components.push(comp);
                }
            }
        }

        // Optional passive PTK page bridge (`window.PTK_AGENT`) findings
        let ptk_agent = if let Some(agent_val) = eval_reply.get("ptkAgent").filter(|v| !v.is_null())
        {
            let parsed = PtkAgentSnapshot::from_value(agent_val)?;
            findings.extend(parsed.to_findings());
            Some(parsed)
        } else {
            None
        };

        if !self.config.jwt {
            findings.retain(|f| f.auditor != AuditorKind::Jwt);
        }

        Ok(OwaspAuditReport::from_parts(
            Some(resolved_url),
            findings,
            components,
            self.session.observed_count(),
            self.session.ptk_modules_loaded(),
            ptk_agent,
            self.config.deduplicate,
        ))
    }

    fn run_header_pipeline(
        &self,
        url: &str,
        status: u16,
        mime: &str,
        kind: ResponseKind,
        headers: &[(String, String)],
        out: &mut Vec<Finding>,
    ) {
        if self.config.headers {
            let req_origin = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
                .map(|(_, v)| v.as_str());
            let mut hdr_findings = audit_headers(&HeaderAuditContext {
                url,
                status,
                mime,
                is_document: kind.is_document(),
                headers,
                request_origin: req_origin,
            });
            if !self.config.cookies {
                hdr_findings.retain(|f| f.auditor != AuditorKind::Cookies);
            }
            if !self.config.jwt {
                hdr_findings.retain(|f| f.auditor != AuditorKind::Jwt);
            }
            out.extend(hdr_findings);
        } else if self.config.cookies {
            let cookie_ctx = CookieAuditContext::from_url(Some(url));
            for (k, v) in headers {
                if k.eq_ignore_ascii_case("set-cookie") {
                    out.extend(audit_set_cookie(v, &cookie_ctx));
                }
            }
        }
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
        *self
            .ptk_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(status);
        Ok(())
    }

    async fn on_response(&self, response: &ResponseView<'_>) -> PluginResult<()> {
        let pairs: Vec<(String, String)> = response
            .request
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        self.session.record_response(
            response.request.url.clone(),
            response.status,
            response.mime.to_owned(),
            pairs.clone(),
        );

        let mut findings = Vec::new();
        let kind = if response.request.kind == ResourceKind::Document {
            ResponseKind::Document
        } else {
            ResponseKind::Subresource
        };
        self.run_header_pipeline(
            &response.request.url,
            response.status,
            response.mime,
            kind,
            &pairs,
            &mut findings,
        );

        if self.config.sca && !pairs.is_empty() {
            let empty_snap = DomSnapshot::new(response.request.url.clone());
            let sca_res = audit_sca(&empty_snap, &pairs);
            findings.extend(sca_res.findings);
            self.session.record_components(sca_res.components);
        }

        if !self.config.jwt {
            findings.retain(|f| f.auditor != AuditorKind::Jwt);
        }
        self.session.record_findings(findings);
        Ok(())
    }

    async fn on_protocol_event(
        &self,
        _browser: &dyn BrowserHandle,
        event: &ProtocolEvent,
    ) -> PluginResult<()> {
        match event.method.as_str() {
            "Network.responseReceived" => {
                let resp = &event.params["response"];
                let Some(url) = resp["url"].as_str() else {
                    return Ok(());
                };
                let status = resp["status"]
                    .as_u64()
                    .and_then(|s| u16::try_from(s).ok())
                    .unwrap_or(0);
                let mime = resp["mimeType"].as_str().unwrap_or("");
                let kind = if event.params["type"]
                    .as_str()
                    .is_some_and(|t| t.eq_ignore_ascii_case("Document"))
                {
                    ResponseKind::Document
                } else {
                    ResponseKind::Subresource
                };
                let headers = extract_cdp_header_pairs(&resp["headers"]);
                self.session.record_response(
                    url.to_owned(),
                    status,
                    mime.to_owned(),
                    headers.clone(),
                );
                let mut findings = Vec::new();
                self.run_header_pipeline(url, status, mime, kind, &headers, &mut findings);
                self.session.record_findings(findings);
            }
            "Network.responseReceivedExtraInfo" => {
                let headers = extract_cdp_header_pairs(&event.params["headers"]);
                if headers.is_empty() {
                    return Ok(());
                }
                if self.config.cookies {
                    self.session.record_extra_cookies(&headers);
                }
            }
            _ => {}
        }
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
        let report = self
            .audit_page_with_input(page, &input)
            .await
            .map_err(to_plugin_error)?;
        serde_json::to_value(&report)
            .map_err(|err| PluginError::with_source("owasp: failed to serialize report", err))
    }
}

#[async_trait]
impl Task for OwaspPlugin {
    async fn run(&self, cx: &TaskContext<'_>) -> PluginResult<Value> {
        let input = parse_task_input(cx.input)?;
        let browser = cx.plugins.guarded_browser(NAME, cx.browser)?;
        let page = browser.new_page(None).await?;

        let audit_res = async {
            if let Some(url) = &input.url {
                page.navigate(url).await?;
            }
            self.audit_page_with_input(&*page, &input)
                .await
                .map_err(to_plugin_error)
        }
        .await;

        let _ = page.close().await;
        let report = audit_res?;

        for finding in &report.findings {
            let line = serde_json::to_value(finding).map_err(|err| {
                PluginError::with_source("owasp: failed to serialize finding", err)
            })?;
            cx.sink.record(&line)?;
        }

        serde_json::to_value(&report)
            .map_err(|err| PluginError::with_source("owasp: failed to serialize report", err))
    }
}
