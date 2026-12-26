//! [`ZapPlugin`] implementation (`Plugin`, `Configurable`, and `Task`).

use std::path::PathBuf;
use std::sync::Mutex;

use async_trait::async_trait;
use seleniumbase_rs_plugin::{
    Capability, Category, Configurable, LaunchSettings, Metadata, NetScope, OptionSpec, OptionType,
    PathScope, Plugin, PluginError, Requirements, Result as PluginResult, Task, TaskContext,
    config::options, lock_unpoisoned,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::fs;

use crate::client::{ActiveScanRequest, ActiveScanScope, AlertQuery, InScopeFilter, ZapClient};
use crate::config::{
    CaCertSource, DEFAULT_API_KEY_ENV, DEFAULT_HTTP_TIMEOUT_SECS, DEFAULT_PROXY_URL,
    LOOPBACK_PROXY_BYPASS_SWITCH, LoopbackBypass, NAME, PassiveScanWait, ZapConfig, ZapScanMode,
};
use crate::error::ZapError;
use crate::report::ZapRisk;

/// Community plugin connecting `seleniumbase-rs` launches to a local OWASP ZAP daemon.
#[derive(Debug)]
pub struct ZapPlugin {
    config: ZapConfig,
    resolved_spki_pin: Mutex<Option<String>>,
}

impl Default for ZapPlugin {
    fn default() -> Self {
        Self {
            config: ZapConfig::default(),
            resolved_spki_pin: Mutex::new(None),
        }
    }
}

impl ZapPlugin {
    /// Builds a validated [`ZapPlugin`] from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::ConfigSource`] when `config` fails validation.
    pub fn new(config: ZapConfig) -> PluginResult<Self> {
        config
            .validate()
            .map_err(|err| PluginError::config_source("invalid zap plugin configuration", err))?;
        Ok(Self {
            config,
            resolved_spki_pin: Mutex::new(None),
        })
    }

    /// Returns the plugin configuration.
    #[must_use]
    pub fn config(&self) -> &ZapConfig {
        &self.config
    }

    /// Returns the SHA-256 SPKI pin resolved during `before_launch`, if it has run.
    #[must_use]
    pub fn resolved_spki_pin(&self) -> Option<String> {
        lock_unpoisoned(&self.resolved_spki_pin).clone()
    }

    /// Builds a [`ZapClient`] configured for this plugin instance.
    ///
    /// # Errors
    ///
    /// Returns [`ZapError`] if client setup fails.
    pub fn client(&self) -> crate::error::Result<ZapClient> {
        ZapClient::from_config(&self.config)
    }

    async fn resolve_ca_pin(&self) -> crate::error::Result<String> {
        match &self.config.ca_source {
            CaCertSource::PinnedSpki { pin } => {
                seleniumbase_rs_plugin::validate_spki_sha256_pin(pin)?;
                Ok(pin.clone())
            }
            CaCertSource::LocalFile { path } => {
                let bytes = fs::read(path).await?;
                Ok(seleniumbase_rs_plugin::spki_sha256_pin_from_cert_bytes(
                    &bytes,
                )?)
            }
            CaCertSource::LiveEndpoint => {
                let client = self.client()?;
                client.fetch_root_ca_spki_pin().await
            }
        }
    }
}

impl Configurable for ZapPlugin {
    const NAME: &'static str = NAME;

    fn describe() -> Metadata {
        Metadata::new(Category::Environment)
            .version(env!("CARGO_PKG_VERSION"))
            .summary(
                "OWASP ZAP local proxy, scoped CA SPKI trust, REST API client, and SARIF/JSON/Markdown alert reporter",
            )
            .capabilities([
                Capability::LaunchProxy,
                Capability::LaunchCertTrust,
                Capability::LaunchArgs,
                Capability::Task,
                Capability::HostNet(NetScope::Loopback),
            ])
            .optional(Capability::HostNet(NetScope::Any))
            .options([
                OptionSpec::new("proxy_url", OptionType::String)
                    .default_value(DEFAULT_PROXY_URL)
                    .description("Local OWASP ZAP HTTP proxy URL"),
                OptionSpec::new("api_url", OptionType::String)
                    .description("Optional separate ZAP REST API base URL (defaults to proxy_url)"),
                OptionSpec::new("api_key_env", OptionType::String)
                    .default_value(DEFAULT_API_KEY_ENV)
                    .description("Environment variable read for the ZAP API key"),
                OptionSpec::new("ca_source", OptionType::Object)
                    .default_value("live-endpoint")
                    .description("CA SPKI pin source: live-endpoint, local-file, or pinned-spki"),
                OptionSpec::new(
                    "scan_mode",
                    OptionType::Enum(vec!["passive-only".into(), "active-opt-in".into()]),
                )
                .default_value("passive-only")
                .description("Passive-only alert retrieval or opt-in active scanning"),
                OptionSpec::new(
                    "passive_scan_wait",
                    OptionType::Enum(vec!["skip".into(), "wait-until-drained".into()]),
                )
                .default_value("skip")
                .description("Whether to poll ZAP passive scan queue before exporting alerts"),
                OptionSpec::new("http_timeout_secs", OptionType::Integer)
                    .default_value(DEFAULT_HTTP_TIMEOUT_SECS.to_string())
                    .description("Per-request HTTP timeout in seconds for ZAP API calls"),
                OptionSpec::new(
                    "loopback_bypass",
                    OptionType::Enum(vec!["route-through-proxy".into(), "direct".into()]),
                )
                .default_value("route-through-proxy")
                .description("Whether loopback traffic traverses the ZAP proxy"),
            ])
    }

    fn configure(value: &Value) -> PluginResult<Self> {
        Self::new(options::<ZapConfig>(NAME, value)?)
    }
}

#[async_trait]
impl Plugin for ZapPlugin {
    fn name(&self) -> &str {
        NAME
    }

    fn requirements(&self) -> Requirements {
        Requirements::LAUNCH_ONLY
    }

    fn metadata(&self) -> Metadata {
        let mut meta = Self::describe();
        if !self.config.is_loopback_api() {
            meta = meta.capability(Capability::HostNet(NetScope::Any));
        }
        if let CaCertSource::LocalFile { path } = &self.config.ca_source {
            meta = meta.capability(Capability::HostFsRead(PathScope::Declared(vec![
                path.clone(),
            ])));
        }
        meta
    }

    fn task(&self) -> Option<&dyn Task> {
        Some(self)
    }

    async fn before_launch(&self, launch: &mut LaunchSettings) -> PluginResult<()> {
        launch.proxy = Some(self.config.proxy_url.clone());
        if self.config.loopback_bypass == LoopbackBypass::RouteThroughProxy
            && !launch
                .args
                .iter()
                .any(|arg| arg == LOOPBACK_PROXY_BYPASS_SWITCH)
        {
            launch.args.push(LOOPBACK_PROXY_BYPASS_SWITCH.to_owned());
        }
        let pin = self
            .resolve_ca_pin()
            .await
            .map_err(|err| to_plugin_error("failed to resolve ZAP CA SPKI pin", err))?;
        launch
            .trust_ca_spki(pin.clone())
            .map_err(|err| to_plugin_error("failed to register ZAP CA SPKI pin", err))?;
        *lock_unpoisoned(&self.resolved_spki_pin) = Some(pin);
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
enum ZapTaskInput {
    Alerts {
        #[serde(default)]
        base_url: Option<String>,
        #[serde(default)]
        risk: Option<ZapRisk>,
        #[serde(default)]
        format: ReportFormat,
    },
    ImportHar {
        #[serde(default)]
        har_json: Option<String>,
        #[serde(default)]
        file_path: Option<PathBuf>,
    },
    PassiveWait,
    ActiveScan {
        url: String,
        #[serde(default)]
        scope: ActiveScanScope,
        #[serde(default)]
        in_scope_filter: InScopeFilter,
        #[serde(default)]
        scan_policy_name: Option<String>,
    },
    ActiveScanStatus {
        scan_id: String,
    },
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ReportFormat {
    #[default]
    Json,
    Sarif,
    Markdown,
}

#[async_trait]
impl Task for ZapPlugin {
    async fn run(&self, ctx: &TaskContext<'_>) -> PluginResult<Value> {
        let task_input: ZapTaskInput = serde_json::from_value(ctx.input().clone())
            .map_err(|err| PluginError::config_source("invalid zap task input", err))?;
        let client = self
            .client()
            .map_err(|err| to_plugin_error("failed to initialize ZAP client", err))?;

        let record = match task_input {
            ZapTaskInput::Alerts {
                base_url,
                risk,
                format,
            } => {
                if self.config.passive_scan_wait == PassiveScanWait::WaitUntilDrained {
                    client
                        .wait_for_passive_scan(
                            self.config.passive_scan_poll_interval(),
                            self.config.passive_scan_timeout(),
                        )
                        .await
                        .map_err(|err| to_plugin_error("passive scan wait failed", err))?;
                }
                let mut query = AlertQuery::new();
                if let Some(target) = base_url {
                    query = query.with_base_url(target);
                }
                if let Some(min_risk) = risk {
                    query = query.with_risk(min_risk);
                }
                let report = client
                    .fetch_report(&query, self.config.scan_mode)
                    .await
                    .map_err(|err| to_plugin_error("failed to fetch ZAP alerts", err))?;
                match format {
                    ReportFormat::Json => serde_json::to_value(&report)
                        .map_err(|err| to_plugin_error("failed to serialize ZAP report", err))?,
                    ReportFormat::Sarif => report.to_sarif(),
                    ReportFormat::Markdown => json!({
                        "format": "markdown",
                        "summary": report.summary,
                        "markdown": report.to_markdown(),
                    }),
                }
            }
            ZapTaskInput::ImportHar {
                har_json,
                file_path,
            } => {
                let res = match (har_json, file_path) {
                    (Some(raw), None) => client.import_har(&raw).await,
                    (None, Some(path)) => client.import_har_file(&path).await,
                    _ => Err(ZapError::InvalidConfig(
                        "import-har requires exactly one of `har_json` or `file_path`".to_owned(),
                    )),
                }
                .map_err(|err| to_plugin_error("ZAP HAR import failed", err))?;
                json!({ "result": res.result })
            }
            ZapTaskInput::PassiveWait => {
                client
                    .wait_for_passive_scan(
                        self.config.passive_scan_poll_interval(),
                        self.config.passive_scan_timeout(),
                    )
                    .await
                    .map_err(|err| to_plugin_error("passive scan wait failed", err))?;
                json!({ "records_to_scan": 0 })
            }
            ZapTaskInput::ActiveScan {
                url,
                scope,
                in_scope_filter,
                scan_policy_name,
            } => {
                if self.config.scan_mode != ZapScanMode::ActiveOptIn {
                    return Err(to_plugin_error(
                        "active scan refused",
                        ZapError::ActiveScanDisabled,
                    ));
                }
                let mut req = ActiveScanRequest::new(url)
                    .with_scope(scope)
                    .with_in_scope_filter(in_scope_filter);
                if let Some(policy) = scan_policy_name {
                    req = req.with_scan_policy(policy);
                }
                let scan_id = client
                    .start_active_scan(&req)
                    .await
                    .map_err(|err| to_plugin_error("failed to start ZAP active scan", err))?;
                json!({ "scan_id": scan_id })
            }
            ZapTaskInput::ActiveScanStatus { scan_id } => {
                let status = client.active_scan_status(&scan_id).await.map_err(|err| {
                    to_plugin_error("failed to query ZAP active scan status", err)
                })?;
                json!({
                    "scan_id": status.scan_id,
                    "percent": status.percent,
                    "complete": status.is_complete(),
                })
            }
        };
        ctx.sink().record(&record)?;
        Ok(record)
    }
}

fn to_plugin_error(
    context: &'static str,
    error: impl std::error::Error + Send + Sync + 'static,
) -> PluginError {
    PluginError::with_source(context, error)
}
