//! Declarative [`QuickPlugin`] builder for one-off launch switches, init scripts, and
//! network rules.
//!
//! Derives its [`Metadata`] and [`Capability`] declarations from the configured rules,
//! so [`PluginSet::strict`](crate::PluginSet::strict) audits and accepts it without a
//! handwritten [`Plugin`] implementation.

use async_trait::async_trait;

use crate::capability::{Capability, HostScope};
use crate::error::Result;
use crate::handles::PageHandle;
use crate::launch::LaunchSettings;
use crate::metadata::{Category, Metadata};
use crate::network::{NetRule, NetworkInterest, RequestFilter};
use crate::set::Plugin;

/// Declarative plugin builder for one-off launch switches, init scripts, and network rules.
///
/// Defaults to [`Category::Core`] and computes its declared [`Capability`] list from the
/// rules attached to it.
///
/// # Examples
///
/// ```
/// use seleniumbase_rs_plugin::{PluginSet, QuickPlugin};
///
/// let plugin = QuickPlugin::new("block-trackers")
///     .summary("Blocks analytics scripts and sets locale")
///     .launch_arg("--lang=en-US")
///     .init_script("window.__quick = true;")
///     .block_url("https://tracker.example/*");
///
/// let set = PluginSet::strict().with(plugin)?;
/// assert_eq!(set.names(), ["block-trackers"]);
/// # Ok::<(), seleniumbase_rs_plugin::PluginError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuickPlugin {
    name: String,
    category: Category,
    summary: String,
    launch_args: Vec<String>,
    init_scripts: Vec<String>,
    rules: Vec<NetRule>,
}

impl QuickPlugin {
    /// Creates a new declarative plugin named `name`.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            category: Category::Core,
            summary: String::from("Declarative quick plugin"),
            launch_args: Vec::new(),
            init_scripts: Vec::new(),
            rules: Vec::new(),
        }
    }

    /// Overrides the [`Category`] reported in [`Metadata`] (defaults to [`Category::Core`]).
    #[must_use]
    pub fn category(mut self, category: Category) -> Self {
        self.category = category;
        self
    }

    /// Sets a one-line summary shown in audit tables.
    #[must_use]
    pub fn summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = summary.into();
        self
    }

    /// Appends a browser launch switch (validated against
    /// [`REFUSED_SWITCHES`](crate::switch_policy::REFUSED_SWITCHES) at launch).
    #[must_use]
    pub fn launch_arg(mut self, arg: impl Into<String>) -> Self {
        self.launch_args.push(arg.into());
        self
    }

    /// Registers a JavaScript snippet to run on every new page before document scripts.
    #[must_use]
    pub fn init_script(mut self, js: impl Into<String>) -> Self {
        self.init_scripts.push(js.into());
        self
    }

    /// Blocks network requests whose URL matches `url_glob` (for example `"https://tracker.example/*"`).
    #[must_use]
    pub fn block_url(mut self, url_glob: impl Into<String>) -> Self {
        self.rules
            .push(NetRule::block(RequestFilter::any().url(url_glob)));
        self
    }

    /// Appends a custom [`NetRule`].
    #[must_use]
    pub fn rule(mut self, rule: NetRule) -> Self {
        self.rules.push(rule);
        self
    }
}

#[async_trait]
impl Plugin for QuickPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn metadata(&self) -> Metadata {
        let mut meta = Metadata::new(self.category)
            .version(env!("CARGO_PKG_VERSION"))
            .summary(self.summary.clone());
        if !self.launch_args.is_empty() {
            meta = meta.capability(Capability::LaunchArgs);
        }
        if !self.init_scripts.is_empty() {
            meta = meta.capability(Capability::PageScript(HostScope::Everywhere));
        }
        if !self.rules.is_empty() {
            meta = meta.capability(Capability::NetIntercept);
        }
        meta
    }

    fn network(&self) -> NetworkInterest {
        let mut interest = NetworkInterest::none();
        for rule in &self.rules {
            interest = interest.rule(rule.clone());
        }
        interest
    }

    async fn before_launch(&self, launch: &mut LaunchSettings) -> Result<()> {
        launch.args.extend_from_slice(&self.launch_args);
        Ok(())
    }

    async fn on_page_created(&self, page: &dyn PageHandle) -> Result<()> {
        for script in &self.init_scripts {
            page.add_init_script(script).await?;
        }
        Ok(())
    }
}
