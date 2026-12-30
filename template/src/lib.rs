//! A seleniumbase-rs plugin. Rename the crate to `seleniumbase-rs-plugin-<name>`.

use seleniumbase_rs_plugin::{
    Capability, Category, Metadata, PageHandle, Plugin, Result, async_trait,
};

/// Says hello in the console of every page.
#[derive(Clone, Copy, Debug, Default)]
pub struct Hello;

#[async_trait]
impl Plugin for Hello {
    fn name(&self) -> &str {
        "hello"
    }

    // Declare what the plugin is and needs. Without this it is a "legacy"
    // plugin, which a strict set (the command line, the MCP server) refuses.
    fn metadata(&self) -> Metadata {
        Metadata::new(Category::Testing)
            .version(env!("CARGO_PKG_VERSION"))
            .summary("Says hello in the console of every page")
            .capability(Capability::PageEvaluate)
    }

    async fn on_page_created(&self, page: &dyn PageHandle) -> Result<()> {
        page.add_init_script("console.log('hello from a plugin')")
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use seleniumbase_rs_plugin::{BrowserFamily, Engine, LaunchContext, PluginSet};
    use seleniumbase_rs_plugin_testing::{Call, RecordingPage, block_on};

    #[test]
    fn a_strict_set_accepts_it() {
        let set = PluginSet::strict()
            .with(Hello)
            .expect("register plugin in PluginSet");
        let context = LaunchContext {
            engine: Engine::Cdp,
            family: BrowserFamily::Chromium,
            headless: true,
            connecting: false,
        };
        set.check(&context)
            .expect("plugin compatibility check should succeed");
    }

    #[test]
    fn every_page_says_hello() {
        let page = RecordingPage::new();
        block_on(
            PluginSet::new()
                .with(Hello)
                .expect("register plugin in PluginSet")
                .on_page_created(&page),
        )
        .expect("on_page_created hook should succeed");
        assert_eq!(
            page.calls(),
            [Call::InitScript(
                "console.log('hello from a plugin')".into()
            )],
            "expected Hello plugin to register its init script"
        );
    }
}
