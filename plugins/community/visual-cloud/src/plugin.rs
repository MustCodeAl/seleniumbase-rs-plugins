//! [`VisualCloudPlugin`] (`Plugin`, `Configurable`, and `Task`) integration.

use seleniumbase_rs_plugin::{
    Capability, Category, Configurable, Metadata, NetScope, PathScope, Plugin, PluginError,
    Requirements, Result as PluginResult, Task, TaskContext, async_trait, config::options,
};
use serde_json::Value;
use tokio::fs;

use crate::{
    ApplitoolsUploader, NAME, PercyUploader, VisualCloudConfig, VisualCloudError, VisualProvider,
};

/// Community plugin uploading visual snapshots to Percy or Applitools Eyes.
#[derive(Debug, Default)]
pub struct VisualCloudPlugin {
    config: VisualCloudConfig,
}

impl VisualCloudPlugin {
    /// Creates a [`VisualCloudPlugin`] with default configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`VisualCloudPlugin`] with explicit `config`.
    #[must_use]
    pub const fn with_config(config: VisualCloudConfig) -> Self {
        Self { config }
    }

    /// Returns the active plugin configuration.
    #[must_use]
    pub const fn config(&self) -> &VisualCloudConfig {
        &self.config
    }
}

impl Configurable for VisualCloudPlugin {
    const NAME: &'static str = NAME;

    fn describe() -> Metadata {
        Metadata::new(Category::Core)
            .version(env!("CARGO_PKG_VERSION"))
            .summary("Upload visual regression snapshots to Percy or Applitools Eyes")
            .capabilities([
                Capability::Task,
                Capability::HostNet(NetScope::Any),
                Capability::HostFsRead(PathScope::RunOutput),
            ])
    }

    fn configure(value: &Value) -> PluginResult<Self> {
        let config: VisualCloudConfig = options(NAME, value)?;
        Ok(Self::with_config(config))
    }
}

#[async_trait]
impl Plugin for VisualCloudPlugin {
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
}

#[async_trait]
impl Task for VisualCloudPlugin {
    async fn run(&self, cx: &TaskContext<'_>) -> PluginResult<Value> {
        let cfg: VisualCloudConfig = if cx.input().is_null() {
            self.config.clone()
        } else {
            options(NAME, cx.input())?
        };
        let name = cfg
            .snapshot_name
            .clone()
            .unwrap_or_else(|| "snapshot".to_owned());

        let result = match cfg.provider {
            VisualProvider::Percy => {
                let mut uploader =
                    PercyUploader::from_env().map_err(|err| PluginError::with_source(NAME, err))?;
                if let Some(ep) = &cfg.endpoint_url {
                    uploader = uploader.endpoint(ep.clone());
                }
                let dom_path = cfg.dom_snapshot_path.as_ref().ok_or_else(|| {
                    PluginError::with_source(
                        NAME,
                        VisualCloudError::InvalidConfig(
                            "Percy upload requires dom_snapshot_path".to_owned(),
                        ),
                    )
                })?;
                let html = fs::read_to_string(dom_path)
                    .await
                    .map_err(|err| PluginError::with_source(NAME, err))?;
                let page_url = cfg.page_url.as_deref().unwrap_or("https://localhost/");
                uploader
                    .upload_snapshot(&name, &html, page_url, &cfg.widths)
                    .await
                    .map_err(|err| PluginError::with_source(NAME, err))?
            }
            VisualProvider::Applitools => {
                let mut uploader = ApplitoolsUploader::from_env()
                    .map_err(|err| PluginError::with_source(NAME, err))?;
                if let Some(ep) = &cfg.endpoint_url {
                    uploader = uploader.endpoint(ep.clone());
                }
                let png_path = cfg.screenshot_path.as_ref().ok_or_else(|| {
                    PluginError::with_source(
                        NAME,
                        VisualCloudError::InvalidConfig(
                            "Applitools upload requires screenshot_path".to_owned(),
                        ),
                    )
                })?;
                let png = fs::read(png_path)
                    .await
                    .map_err(|err| PluginError::with_source(NAME, err))?;
                let app = cfg.app_name.as_deref().unwrap_or("seleniumbase-rs");
                let test = cfg.test_name.as_deref().unwrap_or("visual-check");
                uploader
                    .upload_checkpoint(app, test, &name, &png)
                    .await
                    .map_err(|err| PluginError::with_source(NAME, err))?
            }
        };

        serde_json::to_value(result).map_err(|err| PluginError::with_source(NAME, err))
    }
}
