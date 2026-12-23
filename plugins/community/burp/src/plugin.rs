//! [`BurpPlugin`] implementation (`Plugin`, `Configurable`, and `Task`).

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

use crate::client::{BurpClient, BurpDestination, BurpForwardRequest, fetch_burp_ca_spki_pin};
use crate::config::{
    BurpCaSource, BurpConfig, BurpExportFormat, DEFAULT_API_KEY_ENV, DEFAULT_CA_CERT_URL,
    DEFAULT_HTTP_TIMEOUT_SECS, DEFAULT_PROXY_URL, LOOPBACK_PROXY_BYPASS_SWITCH, LoopbackBypass,
    NAME,
};
use crate::export::{
    BurpHttpItem, BurpXmlExport, NetscapeCookie, export_har_1_2_pretty, export_netscape_cookies,
};

/// Community plugin integrating `seleniumbase-rs` launches with Burp Suite.
#[derive(Debug)]
pub struct BurpPlugin {
    config: BurpConfig,
    resolved_spki_pin: Mutex<Option<String>>,
}

impl Default for BurpPlugin {
    fn default() -> Self {
        Self {
            config: BurpConfig::default(),
            resolved_spki_pin: Mutex::new(None),
        }
    }
}

impl BurpPlugin {
    /// Builds a validated [`BurpPlugin`] from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::ConfigSource`] when `config` fails validation.
    pub fn new(config: BurpConfig) -> PluginResult<Self> {
        config
            .validate()
            .map_err(|err| PluginError::config_source("invalid burp plugin configuration", err))?;
        Ok(Self {
            config,
            resolved_spki_pin: Mutex::new(None),
        })
    }

    /// Returns the plugin configuration.
    #[must_use]
    pub fn config(&self) -> &BurpConfig {
        &self.config
    }

    /// Returns the SHA-256 SPKI pin resolved during `before_launch`, if it has run.
    #[must_use]
    pub fn resolved_spki_pin(&self) -> Option<String> {
        lock_unpoisoned(&self.resolved_spki_pin).clone()
    }

    /// Builds an optional loopback [`BurpClient`] when `config.api_url` is configured.
    ///
    /// # Errors
    ///
    /// Returns [`BurpError::ApiNotConfigured`](crate::BurpError::ApiNotConfigured) when `api_url`
    /// is unset, or any validation/client error.
    pub fn api_client(&self) -> crate::error::Result<BurpClient> {
        BurpClient::from_config(&self.config)
    }

    async fn resolve_ca_pin(&self) -> crate::error::Result<String> {
        match &self.config.ca_source {
            BurpCaSource::PinnedSpki { pin } => {
                seleniumbase_rs_plugin::validate_spki_sha256_pin(pin)?;
                Ok(pin.clone())
            }
            BurpCaSource::LocalFile { path } => {
                let bytes = fs::read(path).await?;
                Ok(seleniumbase_rs_plugin::spki_sha256_pin_from_cert_bytes(
                    &bytes,
                )?)
            }
            BurpCaSource::LiveCertUrl { url } => {
                fetch_burp_ca_spki_pin(&self.config.proxy_url, url, self.config.http_timeout())
                    .await
            }
        }
    }
}

impl Configurable for BurpPlugin {
    const NAME: &'static str = NAME;

    fn describe() -> Metadata {
        Metadata::new(Category::Environment)
            .version(env!("CARGO_PKG_VERSION"))
            .summary(
                "Burp Suite proxy, scoped CA SPKI trust, XML/HAR/Netscape cookie exporters, and optional loopback API bridge",
            )
            .capabilities([
                Capability::LaunchProxy,
                Capability::LaunchCertTrust,
                Capability::LaunchArgs,
                Capability::Task,
                Capability::HostNet(NetScope::Loopback),
            ])
            .optional(Capability::HostNet(NetScope::Any))
            .optional(Capability::ArtifactsWrite)
            .options([
                OptionSpec::new("proxy_url", OptionType::String)
                    .default_value(DEFAULT_PROXY_URL)
                    .description("Local Burp Suite HTTP proxy URL"),
                OptionSpec::new("ca_source", OptionType::Object)
                    .default_value(DEFAULT_CA_CERT_URL)
                    .description("CA SPKI pin source: live-cert-url, local-file, or pinned-spki"),
                OptionSpec::new("api_url", OptionType::String)
                    .description("Optional loopback Burp REST / Montoya API base URL"),
                OptionSpec::new("api_key_env", OptionType::String)
                    .default_value(DEFAULT_API_KEY_ENV)
                    .description("Environment variable read for the Burp API key"),
                OptionSpec::new("export_output_path", OptionType::String)
                    .description("Optional default file path for Burp XML, HAR 1.2, or Netscape cookie exports"),
                OptionSpec::new("http_timeout_secs", OptionType::Integer)
                    .default_value(DEFAULT_HTTP_TIMEOUT_SECS.to_string())
                    .description("Per-request HTTP timeout in seconds for CA fetches and Burp API calls"),
                OptionSpec::new(
                    "loopback_bypass",
                    OptionType::Enum(vec!["route-through-proxy".into(), "direct".into()]),
                )
                .default_value("route-through-proxy")
                .description("Whether loopback traffic traverses the Burp proxy"),
            ])
    }

    fn configure(value: &Value) -> PluginResult<Self> {
        Self::new(options::<BurpConfig>(NAME, value)?)
    }
}

#[async_trait]
impl Plugin for BurpPlugin {
    fn name(&self) -> &str {
        NAME
    }

    fn requirements(&self) -> Requirements {
        Requirements::LAUNCH_ONLY
    }

    fn metadata(&self) -> Metadata {
        let mut meta = Self::describe();
        if !self.config.is_loopback_proxy() {
            meta = meta.capability(Capability::HostNet(NetScope::Any));
        }
        if let BurpCaSource::LocalFile { path } = &self.config.ca_source {
            meta = meta.capability(Capability::HostFsRead(PathScope::Declared(vec![
                path.clone(),
            ])));
        }
        if let Some(output_path) = &self.config.export_output_path {
            meta = meta.capability(Capability::HostFsWrite(PathScope::Declared(vec![
                output_path.clone(),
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
            .map_err(|err| to_plugin_error("failed to resolve Burp CA SPKI pin", err))?;
        launch
            .trust_ca_spki(pin.clone())
            .map_err(|err| to_plugin_error("failed to register Burp CA SPKI pin", err))?;
        *lock_unpoisoned(&self.resolved_spki_pin) = Some(pin);
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
enum BurpTaskInput {
    Export {
        format: BurpExportFormat,
        #[serde(default)]
        export_time: Option<String>,
        #[serde(default)]
        items: Vec<BurpHttpItem>,
        #[serde(default)]
        cookies: Vec<NetscapeCookie>,
        #[serde(default)]
        output_path: Option<PathBuf>,
    },
    CheckScope {
        url: String,
    },
    FetchIssues {
        #[serde(default)]
        url_prefix: Option<String>,
    },
    Forward {
        destination: BurpDestination,
        url: String,
        request_utf8: String,
        #[serde(default)]
        response_utf8: Option<String>,
        #[serde(default)]
        tab_name: Option<String>,
    },
}

#[async_trait]
impl Task for BurpPlugin {
    async fn run(&self, ctx: &TaskContext<'_>) -> PluginResult<Value> {
        let task_input: BurpTaskInput = serde_json::from_value(ctx.input.clone())
            .map_err(|err| PluginError::config_source("invalid burp task input", err))?;

        let record = match task_input {
            BurpTaskInput::Export {
                format,
                export_time,
                items,
                cookies,
                output_path,
            } => {
                let rendered = match format {
                    BurpExportFormat::BurpXml => {
                        let stamp =
                            export_time.unwrap_or_else(|| "1970-01-01T00:00:00Z".to_owned());
                        BurpXmlExport::new(stamp, items).to_xml()
                    }
                    BurpExportFormat::Har12 => export_har_1_2_pretty(&items)
                        .map_err(|err| to_plugin_error("failed to render HAR 1.2 export", err))?,
                    BurpExportFormat::NetscapeCookies => export_netscape_cookies(&cookies),
                };
                let target_path = output_path.or_else(|| self.config.export_output_path.clone());
                if let Some(path) = &target_path {
                    fs::write(path, rendered.as_bytes()).await.map_err(|err| {
                        to_plugin_error("failed to write Burp export artifact", err)
                    })?;
                }
                json!({
                    "format": format,
                    "bytes": rendered.len(),
                    "output_path": target_path.map(|path| path.display().to_string()),
                    "content": rendered,
                })
            }
            BurpTaskInput::CheckScope { url } => {
                let client = self
                    .api_client()
                    .map_err(|err| to_plugin_error("failed to initialize Burp API client", err))?;
                let scope = client
                    .check_scope(&url)
                    .await
                    .map_err(|err| to_plugin_error("Burp scope check failed", err))?;
                json!({ "url": scope.url, "in_scope": scope.in_scope })
            }
            BurpTaskInput::FetchIssues { url_prefix } => {
                let client = self
                    .api_client()
                    .map_err(|err| to_plugin_error("failed to initialize Burp API client", err))?;
                let issues = client
                    .fetch_issues(url_prefix.as_deref())
                    .await
                    .map_err(|err| to_plugin_error("Burp issue fetch failed", err))?;
                serde_json::to_value(&issues)
                    .map_err(|err| to_plugin_error("failed to serialize Burp issues", err))?
            }
            BurpTaskInput::Forward {
                destination,
                url,
                request_utf8,
                response_utf8,
                tab_name,
            } => {
                let client = self
                    .api_client()
                    .map_err(|err| to_plugin_error("failed to initialize Burp API client", err))?;
                let mut req = BurpForwardRequest::new(destination, url, request_utf8.into_bytes());
                if let Some(resp) = response_utf8 {
                    req = req.with_response(resp.into_bytes());
                }
                if let Some(name) = tab_name {
                    req = req.with_tab_name(name);
                }
                client
                    .forward(&req)
                    .await
                    .map_err(|err| to_plugin_error("Burp forward request failed", err))?
            }
        };
        ctx.sink.record(&record)?;
        Ok(record)
    }
}

fn to_plugin_error(
    context: &'static str,
    error: impl std::error::Error + Send + Sync + 'static,
) -> PluginError {
    PluginError::with_source(context, error)
}
