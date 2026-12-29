//! [`TaskContext`], [`Task`], [`Plugin`], and [`PluginSet`] core contract.

use std::fmt;
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use serde_json::Value;

use crate::capability::{Capability, CapabilitySet};
use crate::error::{PluginError, Result};
use crate::handles::{BrowserHandle, ContextHandle, ContextId, ContextSettings, PageHandle};
use crate::launch::{
    CaptchaOutcome, CaptchaSignal, HumanInputRequest, LaunchSettings, Package, Requirements,
};
use crate::metadata::Metadata;
#[cfg(doc)]
use crate::metadata::{Budgets, Phase};
use crate::network::{NetworkInterest, ProtocolEvent, RequestDecision, RequestView, ResponseView};
use crate::timer::{Clock, Timer};

use super::entry::{Entry, default_grants};
use super::nav::{NavDecision, NavOutcome, Navigation};
use super::task_io::{ArtifactWriter, JobRunner, Prompt, Sink};
use super::testhook::{TestInfo, TestOutcome, TestVerdict};

/// What a task gets when it runs.
#[non_exhaustive]
pub struct TaskContext<'a> {
    /// The browser to work with.
    pub browser: &'a dyn BrowserHandle,
    /// The task's input, as the user gave it.
    pub input: &'a Value,
    /// Where results go.
    pub sink: &'a dyn Sink,
    /// The plugins of this run, to reach a [`JobRunner`] by name.
    pub plugins: &'a PluginSet,
    /// Sleeps, time limits and the time.
    pub clock: &'a Clock,
    /// How to ask a person for help.
    pub prompt: &'a dyn Prompt,
    artifacts: Option<Arc<dyn ArtifactWriter>>,
}

impl<'a> TaskContext<'a> {
    /// A context from its parts.
    #[must_use]
    pub fn new(
        browser: &'a dyn BrowserHandle,
        input: &'a Value,
        sink: &'a dyn Sink,
        plugins: &'a PluginSet,
        clock: &'a Clock,
        prompt: &'a dyn Prompt,
    ) -> Self {
        let artifacts = None;
        Self {
            browser,
            input,
            sink,
            plugins,
            clock,
            prompt,
            artifacts,
        }
    }
    /// Browser handle for this task.
    #[must_use]
    pub fn browser(&self) -> &'a dyn BrowserHandle {
        self.browser
    }
    /// JSON input supplied to this task.
    #[must_use]
    pub fn input(&self) -> &'a Value {
        self.input
    }
    /// Result sink for this task.
    #[must_use]
    pub fn sink(&self) -> &'a dyn Sink {
        self.sink
    }
    /// Active [`PluginSet`] for this run.
    #[must_use]
    pub fn plugins(&self) -> &'a PluginSet {
        self.plugins
    }
    /// Clock for sleeps and timeouts.
    #[must_use]
    pub fn clock(&self) -> &'a Clock {
        self.clock
    }
    /// Interactive prompt handle.
    #[must_use]
    pub fn prompt(&self) -> &'a dyn Prompt {
        self.prompt
    }
    /// Attaches a scoped [`ArtifactWriter`] for tasks granted [`Capability::ArtifactsWrite`].
    #[must_use]
    pub fn with_artifacts(mut self, artifacts: Arc<dyn ArtifactWriter>) -> Self {
        self.artifacts = Some(artifacts);
        self
    }
    /// Whether the host attached an [`ArtifactWriter`] to this task context.
    #[must_use]
    pub fn has_artifacts(&self) -> bool {
        self.artifacts.is_some()
    }
    fn checked_artifacts(&self, plugin: &str) -> Result<&Arc<dyn ArtifactWriter>> {
        let entry = &self.plugins.entries[self.plugins.named_index(plugin)?];
        if !entry.grants.covers(&Capability::ArtifactsWrite) {
            return Err(crate::error::denied(
                plugin,
                Capability::ArtifactsWrite,
                "it wrote an artifact without the capability",
            ));
        }
        self.artifacts
            .as_ref()
            .ok_or_else(|| PluginError::unsupported("artifacts.write"))
    }
    /// Scoped [`ArtifactWriter`] for `plugin` (requires [`Capability::ArtifactsWrite`]).
    /// # Errors
    /// [`PluginError::Config`], [`PluginError::Capability`], or [`PluginError::NotSupported`].
    pub fn artifacts(&self, plugin: &str) -> Result<&dyn ArtifactWriter> {
        self.checked_artifacts(plugin).map(Arc::as_ref)
    }
    /// Owned [`Arc`] [`ArtifactWriter`] for `plugin` (`spawn_blocking`).
    /// # Errors
    /// [`PluginError::Config`], [`PluginError::Capability`], or [`PluginError::NotSupported`].
    pub fn artifacts_shared(&self, plugin: &str) -> Result<Arc<dyn ArtifactWriter>> {
        self.checked_artifacts(plugin).map(Arc::clone)
    }
}

impl fmt::Debug for TaskContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaskContext")
            .field("plugins", &self.plugins.debug_names())
            .field("has_artifacts", &self.artifacts.is_some())
            .finish_non_exhaustive()
    }
}

/// Work a plugin does when the user starts it. The plugin needs [`Capability::Task`].
#[async_trait]
pub trait Task: Send + Sync {
    /// Does the work and returns a summary. Results go to `cx.sink` and stay there on error.
    /// # Errors
    /// Whatever stopped the task; the caller shows it.
    async fn run(&self, cx: &TaskContext<'_>) -> Result<Value>;
}

/// A plugin. Every hook is optional and does nothing by default.
#[async_trait]
pub trait Plugin: Send + Sync + 'static {
    /// The plugin's unique, lower-case name, such as `block-resources`.
    fn name(&self) -> &str;
    /// The names of the plugins this one needs in the same set.
    fn dependencies(&self) -> &[&str] {
        &[]
    }
    /// Conditions this plugin needs.
    fn requirements(&self) -> Requirements {
        Requirements::empty()
    }
    /// What the plugin declares about itself (default: legacy metadata).
    fn metadata(&self) -> Metadata {
        Metadata::legacy()
    }
    /// A fresh instance for one browser, for pools; `None` shares this one.
    fn per_launch(&self) -> Option<Arc<dyn Plugin>> {
        None
    }
    /// JavaScript and CSS to load into every new tab.
    fn packages(&self) -> Vec<Package> {
        Vec::new()
    }
    /// Changes start-up settings before launch.
    /// # Errors
    /// Returns [`PluginError`] to abort browser launch.
    async fn before_launch(&self, _launch: &mut LaunchSettings) -> Result<()> {
        Ok(())
    }
    /// The browser runs (started or attached).
    /// # Errors
    /// Returns [`PluginError`] to abort session startup.
    async fn on_browser(&self, _browser: &dyn BrowserHandle) -> Result<()> {
        Ok(())
    }
    /// Tab attached after [`packages`](Self::packages) ran.
    /// # Errors
    /// Returns [`PluginError`] to abort tab attachment.
    async fn on_page_created(&self, _page: &dyn PageHandle) -> Result<()> {
        Ok(())
    }
    /// What the plugin wants to know about the network (read once on addition).
    fn network(&self) -> NetworkInterest {
        NetworkInterest::none()
    }
    /// CDP event names requested for [`on_protocol_event`](Self::on_protocol_event).
    fn protocol_events(&self) -> &[&str] {
        &[]
    }
    /// The work this plugin does when started by name (needs [`Capability::Task`]).
    fn task(&self) -> Option<&dyn Task> {
        None
    }
    /// A kind of job that a batching plugin can hand to this one.
    fn job_runner(&self) -> Option<&dyn JobRunner> {
        None
    }
    /// Browser context about to be made (`Contexts`).
    /// # Errors
    /// Returns [`PluginError`] to abort context creation.
    async fn before_context(&self, _settings: &mut ContextSettings) -> Result<()> {
        Ok(())
    }
    /// Browser context exists (`Contexts`).
    /// # Errors
    /// Returns [`PluginError`] if context initialization fails.
    async fn on_context_created(&self, _context: &dyn ContextHandle) -> Result<()> {
        Ok(())
    }
    /// Browser context closed (`Contexts`); errors are logged.
    /// # Errors
    /// Returns [`PluginError`] if context cleanup fails.
    async fn on_context_closed(&self, _id: &ContextId) -> Result<()> {
        Ok(())
    }
    /// Before navigating `page` (`PageNavigate` for redirect).
    /// # Errors
    /// Returns [`PluginError`] to cancel navigation.
    async fn before_navigate(&self, _p: &dyn PageHandle, _n: &Navigation) -> Result<NavDecision> {
        Ok(NavDecision::Continue)
    }
    /// Navigation ended; errors are logged.
    /// # Errors
    /// Returns [`PluginError`] if post-navigation handling fails.
    async fn after_navigate(&self, _page: &dyn PageHandle, _outcome: &NavOutcome) -> Result<()> {
        Ok(())
    }
    /// Paused request matching [`network`](Self::network) `intercept` (`NetIntercept`).
    /// # Errors
    /// Returns [`PluginError`] to block the request.
    async fn on_request(&self, _request: &RequestView) -> Result<RequestDecision> {
        Ok(RequestDecision::Continue)
    }
    /// Response matching [`network`](Self::network) `observe` (`NetObserve`).
    /// # Errors
    /// Returns [`PluginError`] if response inspection fails.
    async fn on_response(&self, _response: &ResponseView<'_>) -> Result<()> {
        Ok(())
    }
    /// CDP event named in [`protocol_events`](Self::protocol_events) arrived.
    /// # Errors
    /// Returns [`PluginError`] if handling the protocol event fails.
    async fn on_protocol_event(&self, _b: &dyn BrowserHandle, _e: &ProtocolEvent) -> Result<()> {
        Ok(())
    }
    /// Browser about to close while still answering commands; [`on_close`](Self::on_close) follows.
    /// # Errors
    /// Returns [`PluginError`] if pre-close state capture fails.
    async fn before_close(&self, _browser: &dyn BrowserHandle) -> Result<()> {
        Ok(())
    }
    /// Test started (`TestHooks`); errors are logged.
    /// # Errors
    /// Returns [`PluginError`] if per-test setup fails.
    async fn on_test_start(&self, _test: &TestInfo) -> Result<()> {
        Ok(())
    }
    /// Test ended while `page` is still open (`TestHooks`).
    /// # Errors
    /// Returns [`PluginError`] if per-test teardown fails.
    async fn on_test_end(
        &self,
        _t: &TestInfo,
        _o: &TestOutcome,
        _p: Option<&dyn PageHandle>,
    ) -> Result<TestVerdict> {
        Ok(TestVerdict::Keep)
    }
    /// The browser is about to close.
    /// # Errors
    /// Returns [`PluginError`] if plugin teardown fails.
    async fn on_close(&self) -> Result<()> {
        Ok(())
    }
    /// Runs before a humanized input action on `page`.
    /// # Errors
    /// Returns [`PluginError`] if pre-input preparation fails.
    async fn before_human_input(&self, _p: &dyn PageHandle, _i: &HumanInputRequest) -> Result<()> {
        Ok(())
    }
    /// Runs when a CAPTCHA or challenge is detected on `page`.
    /// # Errors
    /// Returns [`PluginError`] if challenge handling fails.
    async fn on_captcha_detected(
        &self,
        _p: &dyn PageHandle,
        _s: &CaptchaSignal,
    ) -> Result<CaptchaOutcome> {
        Ok(CaptchaOutcome::Skipped)
    }
}

/// The plugins a program uses, ordered by [`Phase`] (or `Last` for [`Requirements::RUN_LAST`]),
/// `requires`/`after`/`before` edges, and insertion order.
#[derive(Clone, Default)]
pub struct PluginSet {
    pub(super) entries: Vec<Entry<dyn Plugin>>,
    pub(super) strict: bool,
    pub(super) timer: Option<Arc<dyn Timer>>,
    pub(super) order: OnceLock<Vec<usize>>,
}

impl fmt::Debug for PluginSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginSet")
            .field("plugins", &self.debug_names())
            .field("strict", &self.strict)
            .finish_non_exhaustive()
    }
}

impl PluginSet {
    pub(super) fn debug_names(&self) -> Vec<&str> {
        if let Some(order) = self.order.get() {
            order
                .iter()
                .map(|&i| self.entries[i].plugin.name())
                .collect()
        } else {
            self.entries.iter().map(|e| e.plugin.name()).collect()
        }
    }
    pub(super) fn named_index(&self, name: &str) -> Result<usize> {
        self.entries
            .iter()
            .position(|entry| entry.plugin.name() == name)
            .ok_or_else(|| PluginError::Config(format!("no plugin named `{name}` is in the set")))
    }
    /// An empty builder: no plugins, and not strict.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn builder() -> PluginSetBuilder {
        PluginSetBuilder::default()
    }
    /// A builder that starts from this set.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn into_builder(self) -> PluginSetBuilder {
        PluginSetBuilder { set: self }
    }
    /// Adds a plugin with default non-Critical grants.
    /// # Errors
    /// [`PluginError::DuplicateName`] on name collision.
    pub fn with(self, plugin: impl Plugin) -> Result<Self> {
        self.with_shared(Arc::new(plugin))
    }
    /// Adds a shared plugin with default grants.
    /// # Errors
    /// [`PluginError::DuplicateName`] on name collision.
    pub fn with_shared(self, plugin: Arc<dyn Plugin>) -> Result<Self> {
        let grants = default_grants(&plugin.metadata());
        self.with_grants_shared(plugin, grants)
    }
    /// Adds a plugin with default grants plus `trusted` (may include Critical).
    /// # Errors
    /// [`PluginError::DuplicateName`] on name collision.
    pub fn with_trusted(self, plugin: impl Plugin, trusted: &[Capability]) -> Result<Self> {
        let mut grants = default_grants(&plugin.metadata());
        for cap in trusted {
            grants.insert(cap.clone());
        }
        self.with_grants_shared(Arc::new(plugin), grants)
    }
    /// Adds a plugin with explicit `grants`.
    /// # Errors
    /// [`PluginError::DuplicateName`] on name collision.
    pub fn with_grants(self, plugin: impl Plugin, grants: CapabilitySet) -> Result<Self> {
        self.with_grants_shared(Arc::new(plugin), grants)
    }
    /// Adds a shared plugin with explicit `grants`.
    /// # Errors
    /// [`PluginError::DuplicateName`] on name collision.
    pub fn with_grants_shared(
        mut self,
        plugin: Arc<dyn Plugin>,
        grants: CapabilitySet,
    ) -> Result<Self> {
        let name = plugin.name();
        if self.entries.iter().any(|k| k.plugin.name() == name) {
            return Err(PluginError::DuplicateName(name.to_owned()));
        }
        let (interest, budgets) = (plugin.network(), plugin.metadata().budgets);
        self.order = OnceLock::new();
        self.entries
            .push(Entry::new(plugin, grants, interest, budgets));
        Ok(self)
    }
    /// The task of the plugin called `name`.
    /// # Errors
    /// [`PluginError::Config`] or [`PluginError::Capability`] if missing [`Capability::Task`].
    pub fn task(&self, name: &str) -> Result<&dyn Task> {
        let entry = &self.entries[self.named_index(name)?];
        let task = entry
            .plugin
            .task()
            .ok_or_else(|| PluginError::Config(format!("plugin `{name}` offers no task")))?;
        if !entry.grants.covers(&Capability::Task) {
            let reason = "it offers a task without the capability";
            return Err(crate::error::denied(name, Capability::Task, reason));
        }
        Ok(task)
    }
}

/// Builds a [`PluginSet`] via [`PluginSet::builder`] or [`PluginSet::into_builder`].
#[derive(Default)]
#[must_use = "a builder does nothing until `build` is called"]
pub struct PluginSetBuilder {
    set: PluginSet,
}

impl fmt::Debug for PluginSetBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginSetBuilder")
            .field("plugins", &self.set.debug_names())
            .field("strict", &self.set.strict)
            .field("has_timer", &self.set.timer.is_some())
            .finish()
    }
}

impl PluginSetBuilder {
    /// Gives the set a timer for [`PluginSet::clock`] and [`Budgets`].
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn timer(mut self, timer: Arc<dyn Timer>) -> Self {
        self.set.timer = Some(timer);
        self
    }
    /// The set, timer included. This does not fail.
    #[must_use]
    pub fn build(self) -> PluginSet {
        self.set
    }
}
