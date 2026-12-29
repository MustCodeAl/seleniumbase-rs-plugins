//! Cloud artifact uploader plugin (Google Cloud Storage, Azure Blob Storage,
//! and Amazon S3 / S3-compatible stores) for `seleniumbase-rs`.
//!
//! Migrated from core `gcp_logging_plugin`, `azure_logging_plugin`, and
//! `s3_logging_plugin` so cloud uploaders live as standalone
//! `seleniumbase-rs-plugin` crates without adding cloud SDK weight to
//! `seleniumbase-rs`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

mod providers;
mod s3;

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use reqwest::Client;
use seleniumbase_rs_plugin::{
    Capability, Category, Configurable, Metadata, NetScope, PathScope, Plugin, PluginError,
    Requirements, Result as PluginResult, Task, TaskContext, async_trait, config::options,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

pub use providers::{AzureBlobUploader, GcsUploader};
pub use s3::S3Uploader;

/// Canonical plugin identifier.
pub const NAME: &str = "cloud-logging";

/// Errors produced by [`CloudLoggingPlugin`], [`GcsUploader`],
/// [`AzureBlobUploader`], and [`S3Uploader`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CloudUploadError {
    /// A required environment variable was unset or blank.
    #[error("missing environment variable {0}")]
    MissingEnv(&'static str),
    /// A configured URL or target path was invalid.
    #[error("invalid cloud target: {0}")]
    InvalidTarget(String),
    /// A configured target URL could not be parsed.
    #[error("{context}: {source}")]
    InvalidTargetUrl {
        /// Description of the invalid cloud target URL.
        context: &'static str,
        /// Underlying URL parse error.
        #[source]
        source: url::ParseError,
    },
    /// Reading the local artifact file failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The cloud endpoint rejected the upload.
    #[error("upload failed: status={status} body={body}")]
    Upload {
        /// HTTP status code (`0` when not received).
        status: u16,
        /// Response body or diagnostic message.
        body: String,
    },
    /// Sending the HTTP request failed.
    #[error("request failed: {0}")]
    Request(#[from] reqwest::Error),
    /// Initializing the shared HTTP client failed.
    #[error("HTTP client initialization failed: {0}")]
    ClientInit(#[source] Arc<reqwest::Error>),
}

/// Result alias for `seleniumbase-rs-plugin-cloud-logging`.
pub type Result<T> = std::result::Result<T, CloudUploadError>;

/// Cloud storage provider backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CloudProvider {
    /// Google Cloud Storage JSON upload API (`SB_GCS_BUCKET`, `GCS_ACCESS_TOKEN`).
    #[default]
    Gcs,
    /// Azure Blob Storage SAS PUT API (`AZURE_BLOB_URL`).
    Azure,
    /// Amazon S3 / S3-compatible SigV4 PUT API (`SB_S3_BUCKET`, `AWS_ACCESS_KEY_ID`,
    /// `AWS_SECRET_ACCESS_KEY`, optional `SB_S3_REGION`/`AWS_REGION`, `AWS_ENDPOINT_URL`,
    /// `AWS_SESSION_TOKEN`).
    S3,
}

/// Configuration for [`CloudLoggingPlugin`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CloudLoggingConfig {
    /// Target cloud backend (`"gcs"`, `"azure"`, or `"s3"`).
    pub provider: CloudProvider,
    /// Optional local artifact path to upload on `on_close` or `Task::run`.
    pub artifact_path: Option<PathBuf>,
    /// Optional object key/name for GCS and S3 uploads (defaults to the file name).
    pub object_name: Option<String>,
}

/// Plugin and [`Task`] uploading test artifacts to GCS, Azure Blob Storage, or S3.
#[derive(Debug, Clone, Default)]
pub struct CloudLoggingPlugin {
    config: CloudLoggingConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TaskInput {
    provider: Option<CloudProvider>,
    artifact_path: Option<PathBuf>,
    object_name: Option<String>,
}

impl CloudLoggingPlugin {
    /// Creates a [`CloudLoggingPlugin`] from `config`.
    #[must_use]
    pub fn new(config: CloudLoggingConfig) -> Self {
        Self { config }
    }

    /// Configured defaults.
    #[must_use]
    pub const fn config(&self) -> &CloudLoggingConfig {
        &self.config
    }
}

impl Configurable for CloudLoggingPlugin {
    const NAME: &'static str = NAME;

    fn describe() -> Metadata {
        Metadata::new(Category::Core)
            .version(env!("CARGO_PKG_VERSION"))
            .summary("Uploads test artifacts to Google Cloud Storage, Azure Blob Storage, or S3")
            .capabilities([
                Capability::Task,
                Capability::HostNet(NetScope::Any),
                Capability::HostFsRead(PathScope::RunOutput),
            ])
    }

    fn configure(value: &Value) -> PluginResult<Self> {
        let config: CloudLoggingConfig = options(NAME, value)?;
        Ok(Self::new(config))
    }
}

#[async_trait]
impl Plugin for CloudLoggingPlugin {
    fn name(&self) -> &str {
        NAME
    }

    fn requirements(&self) -> Requirements {
        Requirements::empty()
    }

    fn metadata(&self) -> Metadata {
        Self::describe()
    }

    fn task(&self) -> Option<&dyn Task> {
        Some(self)
    }

    async fn on_close(&self) -> PluginResult<()> {
        let Some(path) = &self.config.artifact_path else {
            return Ok(());
        };
        upload_artifact(
            self.config.provider,
            path,
            self.config.object_name.as_deref(),
        )
        .await
        .map_err(|err| PluginError::with_source(NAME, err))
    }
}

#[async_trait]
impl Task for CloudLoggingPlugin {
    async fn run(&self, cx: &TaskContext<'_>) -> PluginResult<Value> {
        let input: TaskInput = if cx.input().is_null() {
            TaskInput::default()
        } else {
            options(NAME, cx.input())?
        };
        let provider = input.provider.unwrap_or(self.config.provider);
        let path = input
            .artifact_path
            .as_ref()
            .or(self.config.artifact_path.as_ref())
            .ok_or_else(|| PluginError::Config(format!("{NAME}: `artifact_path` is required")))?;
        let object_name = input
            .object_name
            .as_deref()
            .or(self.config.object_name.as_deref());

        upload_artifact(provider, path, object_name)
            .await
            .map_err(|err| PluginError::with_source(NAME, err))?;

        let summary = json!({
            "provider": match provider {
                CloudProvider::Gcs => "gcs",
                CloudProvider::Azure => "azure",
                CloudProvider::S3 => "s3",
            },
            "artifact_path": path.display().to_string(),
            "uploaded": true,
        });
        cx.sink().record(&summary)?;
        Ok(summary)
    }
}

async fn upload_artifact(
    provider: CloudProvider,
    path: &Path,
    object_name: Option<&str>,
) -> Result<()> {
    match provider {
        CloudProvider::Gcs => {
            let uploader = GcsUploader::from_env()?;
            let key = object_name
                .or_else(|| path.file_name().and_then(|n| n.to_str()))
                .unwrap_or("artifact.bin");
            uploader.upload(path, key).await
        }
        CloudProvider::Azure => {
            let uploader = AzureBlobUploader::from_env()?;
            uploader.upload(path).await
        }
        CloudProvider::S3 => {
            let uploader = S3Uploader::from_env()?;
            let key = object_name
                .or_else(|| path.file_name().and_then(|n| n.to_str()))
                .unwrap_or("artifact.bin");
            uploader.upload(path, key).await
        }
    }
}

pub(crate) fn shared_http_client() -> Result<&'static Client> {
    static CLIENT: OnceLock<std::result::Result<Client, Arc<reqwest::Error>>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            const CONNECT_TIMEOUT_SECS: u64 = 30;
            const READ_TIMEOUT_SECS: u64 = 120;
            #[expect(
                deprecated,
                reason = "ring keeps TLS pure-Rust without requiring aws-lc-sys C toolchains"
            )]
            let _ = rustls::crypto::ring::default_provider().install_default();
            Client::builder()
                .connect_timeout(std::time::Duration::from_secs(CONNECT_TIMEOUT_SECS))
                .read_timeout(std::time::Duration::from_secs(READ_TIMEOUT_SECS))
                .build()
                .map_err(Arc::new)
        })
        .as_ref()
        .map_err(|error| CloudUploadError::ClientInit(Arc::clone(error)))
}

pub(crate) fn optional_var(lookup: &impl Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    lookup(name).filter(|value| !value.trim().is_empty())
}

pub(crate) fn required_var(
    lookup: &impl Fn(&str) -> Option<String>,
    name: &'static str,
) -> Result<String> {
    optional_var(lookup, name).ok_or(CloudUploadError::MissingEnv(name))
}

#[cfg(test)]
mod tests;
