use seleniumbase_rs_plugin::{
    Capability, Category, Configurable, Metadata, Plugin, PluginError, Result, Task, TaskContext,
    async_trait, config::options,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::detector::AntibotDetector;
use crate::types::Page;

/// Plugin identifier name.
pub const NAME: &str = "antibot-detector";

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct AntibotDetectorOptions {}

impl Configurable for AntibotDetector {
    const NAME: &'static str = NAME;

    fn describe() -> Metadata {
        Metadata::new(Category::Core)
            .version(env!("CARGO_PKG_VERSION"))
            .capabilities([Capability::PageEvaluate, Capability::Task])
            .summary("Detects antibot systems, CAPTCHAs, and fingerprinting (Cloudflare, DataDome, Akamai, Kasada, PerimeterX, Imperva, AWS WAF, FingerprintJS)")
    }

    fn configure(config: &Value) -> Result<Self> {
        let _opts: AntibotDetectorOptions = options(NAME, config)?;
        Ok(Self::new())
    }
}

#[async_trait]
impl Plugin for AntibotDetector {
    fn name(&self) -> &str {
        Self::NAME
    }

    fn metadata(&self) -> Metadata {
        Self::describe()
    }

    fn task(&self) -> Option<&dyn Task> {
        Some(self)
    }
}

#[async_trait]
impl Task for AntibotDetector {
    async fn run(&self, cx: &TaskContext<'_>) -> Result<Value> {
        let page_box = cx.browser().new_page(None).await?;
        let page_handle = page_box.as_ref();
        let page = Page::from_handle(page_handle)
            .await
            .map_err(PluginError::from_source)?;

        let detections = self.detect(&page).map_err(PluginError::from_source)?;

        let value = serde_json::to_value(&detections).map_err(PluginError::from_source)?;

        cx.sink().record(&value)?;

        Ok(json!({
            "detections": detections,
            "blocked": detections.iter().any(|d| d.is_blocked),
        }))
    }
}

#[cfg(test)]
mod tests {
    use seleniumbase_rs_plugin::{Descriptor, PluginSpec, Registry};

    use super::*;

    #[test]
    fn configurable_constructs_via_registry_and_rejects_unknown_options() {
        let registry = Registry::new().with(Descriptor::of::<AntibotDetector>());
        assert_eq!(registry.names(), [NAME]);

        let spec = PluginSpec::new(NAME);
        let set = registry.plugin_set(&[spec]).expect("build plugin set");
        assert_eq!(set.names(), [NAME]);
        assert_eq!(set.task_names(), [NAME]);

        let configured = AntibotDetector::configure(&json!({})).expect("configure plugin");
        assert_eq!(configured.name(), NAME);

        let err = AntibotDetector::configure(&json!({ "unknown": true }))
            .expect_err("AntibotDetector::configure should fail");
        assert!(err.is_config(), "{err:?}");
    }
}
