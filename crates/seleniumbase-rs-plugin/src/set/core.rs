//! Plugin trait, task context, [`PluginSet`], and hook/lifecycle dispatchers.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use serde_json::Value;

use crate::capability::{Capability, CapabilitySet, Risk};
use crate::error::{PluginError, Result};
use crate::guard::handles::{GuardPolicy, Guarded, Scope};
use crate::handles::{
    BrowserFamily, BrowserHandle, ContextHandle, ContextId, ContextSettings, PageHandle,
};
use crate::host::HostInfo;
use crate::launch::{
    CaptchaOutcome, CaptchaSignal, HumanInputRequest, LaunchContext, LaunchSettings, Package,
    Requirements,
};
use crate::metadata::{Budgets, Category, Metadata, Phase, Seals};
use crate::network::{
    FulfilledResponse, NetworkInterest, ProtocolEvent, RequestDecision, RequestView, ResponseView,
    RuleAction,
};
use crate::policy::{order, panic};
use crate::timer::{Clock, Timer};

use super::audit::{self, AuditRow};
use super::nav::{self, MAX_REDIRECTS, NavDecision, NavOutcome, Navigation};
use super::task_io::{ArtifactWriter, JobRunner, Prompt, Sink};
use super::testhook::{TestInfo, TestOutcome, TestVerdict};
use super::verify;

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
    /// Optional scoped artifact writer for tasks holding [`Capability::ArtifactsWrite`].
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
        Self {
            browser,
            input,
            sink,
            plugins,
            clock,
            prompt,
            artifacts: None,
        }
    }

    /// Returns the browser handle for this task.
    #[must_use]
    pub fn browser(&self) -> &'a dyn BrowserHandle {
        self.browser
    }

    /// Returns the JSON input supplied to this task.
    #[must_use]
    pub fn input(&self) -> &'a Value {
        self.input
    }

    /// Returns the result sink for this task.
    #[must_use]
    pub fn sink(&self) -> &'a dyn Sink {
        self.sink
    }

    /// Returns the active [`PluginSet`] for this run.
    #[must_use]
    pub fn plugins(&self) -> &'a PluginSet {
        self.plugins
    }

    /// Returns the clock for sleeps and timeouts.
    #[must_use]
    pub fn clock(&self) -> &'a Clock {
        self.clock
    }

    /// Returns the interactive prompt handle.
    #[must_use]
    pub fn prompt(&self) -> &'a dyn Prompt {
        self.prompt
    }

    /// Attaches a scoped [`ArtifactWriter`] for tasks granted
    /// [`Capability::ArtifactsWrite`].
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

    /// Returns the scoped [`ArtifactWriter`] for `plugin`, enforcing
    /// [`Capability::ArtifactsWrite`].
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if `plugin` is not in the set,
    /// [`PluginError::Capability`] if `plugin` was not granted
    /// [`Capability::ArtifactsWrite`], or [`PluginError::NotSupported`] if the
    /// host provided no artifact writer.
    pub fn artifacts(&self, plugin: &str) -> Result<&dyn ArtifactWriter> {
        let entry = self.plugins.named(plugin)?;
        if !entry.grants.covers(&Capability::ArtifactsWrite) {
            return Err(crate::error::denied(
                plugin,
                Capability::ArtifactsWrite,
                "it wrote an artifact without the capability",
            ));
        }
        self.artifacts
            .as_deref()
            .ok_or_else(|| PluginError::unsupported("artifacts.write"))
    }
}

impl fmt::Debug for TaskContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Omit `input` and handles because input may contain secrets and handles are trait objects.
        f.debug_struct("TaskContext")
            .field("plugins", &self.plugins.names())
            .field("has_artifacts", &self.artifacts.is_some())
            .finish_non_exhaustive()
    }
}

/// Work a plugin does when the user starts it. The plugin needs
/// [`Capability::Task`].
#[async_trait]
pub trait Task: Send + Sync {
    /// Does the work and returns a summary. Results that come one by one go to
    /// `cx.sink`; they stay there when the task fails.
    ///
    /// # Errors
    ///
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

    /// What the plugin declares about itself. The default is the legacy
    /// metadata: no category and the legacy capabilities.
    fn metadata(&self) -> Metadata {
        Metadata::legacy()
    }

    /// A fresh instance for one browser, for pools; `None` shares this one.
    /// It must have the same name.
    fn per_launch(&self) -> Option<Arc<dyn Plugin>> {
        None
    }

    /// JavaScript and CSS to load into every new tab.
    fn packages(&self) -> Vec<Package> {
        Vec::new()
    }

    /// Changes the start-up settings before the browser starts.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if launch settings cannot be prepared; aborts browser launch.
    async fn before_launch(&self, _launch: &mut LaunchSettings) -> Result<()> {
        Ok(())
    }

    /// The browser runs: started, or attached to.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if browser-level setup fails; aborts session startup.
    async fn on_browser(&self, _browser: &dyn BrowserHandle) -> Result<()> {
        Ok(())
    }

    /// A tab was attached, before any command of the program runs in it. The
    /// plugin's [`packages`](Self::packages) are already added.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if per-page setup fails; aborts tab attachment.
    async fn on_page_created(&self, _page: &dyn PageHandle) -> Result<()> {
        Ok(())
    }

    /// What the plugin wants to know about the network. The set reads it once,
    /// when the plugin is added. The default is nothing.
    fn network(&self) -> NetworkInterest {
        NetworkInterest::none()
    }

    /// The names of the Chrome DevTools Protocol events the plugin wants in
    /// [`on_protocol_event`](Self::on_protocol_event), such as
    /// `Log.entryAdded`.
    fn protocol_events(&self) -> &[&str] {
        &[]
    }

    /// The work this plugin does when the user starts it by name. It needs
    /// [`Capability::Task`].
    fn task(&self) -> Option<&dyn Task> {
        None
    }

    /// A kind of job that a batching plugin can hand to this one.
    fn job_runner(&self) -> Option<&dyn JobRunner> {
        None
    }

    /// A browser context is about to be made; the plugin may change its
    /// settings. Reaches only plugins that hold [`Capability::Contexts`]. An
    /// error stops the context from being made.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if context settings cannot be prepared.
    async fn before_context(&self, _settings: &mut ContextSettings) -> Result<()> {
        Ok(())
    }

    /// A browser context exists, before the program uses it. Reaches only
    /// plugins that hold [`Capability::Contexts`]. An error stops it.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if context initialization fails.
    async fn on_context_created(&self, _context: &dyn ContextHandle) -> Result<()> {
        Ok(())
    }

    /// A browser context is gone. Reaches only plugins that hold
    /// [`Capability::Contexts`]. An error is logged and teardown goes on.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if context cleanup fails.
    async fn on_context_closed(&self, _id: &ContextId) -> Result<()> {
        Ok(())
    }

    /// The program is about to navigate `page`. The plugin may let it go on,
    /// redirect it (it needs [`Capability::PageNavigate`]) or cancel it. An
    /// error cancels it too.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] to cancel the navigation with an error.
    async fn before_navigate(
        &self,
        _page: &dyn PageHandle,
        _navigation: &Navigation,
    ) -> Result<NavDecision> {
        Ok(NavDecision::Continue)
    }

    /// A navigation the program started has ended. An error is logged.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if post-navigation handling fails.
    async fn after_navigate(&self, _page: &dyn PageHandle, _outcome: &NavOutcome) -> Result<()> {
        Ok(())
    }

    /// A request the plugin declared in [`network`](Self::network)'s
    /// `intercept` filters is paused. Reaches only plugins that hold
    /// [`Capability::NetIntercept`]. An error blocks the request.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if request evaluation fails (blocks the request).
    async fn on_request(&self, _request: &RequestView) -> Result<RequestDecision> {
        Ok(RequestDecision::Continue)
    }

    /// A response the plugin declared in [`network`](Self::network)'s
    /// `observe` filters arrived. Reaches only plugins that hold
    /// [`Capability::NetObserve`]. An error is logged.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if response inspection fails.
    async fn on_response(&self, _response: &ResponseView<'_>) -> Result<()> {
        Ok(())
    }

    /// A Chrome DevTools Protocol event the plugin named in
    /// [`protocol_events`](Self::protocol_events) arrived. An error is logged.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if handling the protocol event fails.
    async fn on_protocol_event(
        &self,
        _browser: &dyn BrowserHandle,
        _event: &ProtocolEvent,
    ) -> Result<()> {
        Ok(())
    }

    /// The browser is about to close and still answers commands, so the plugin
    /// can save state. [`on_close`](Self::on_close) follows for cleanup. An
    /// error is logged.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if pre-close state capture fails.
    async fn before_close(&self, _browser: &dyn BrowserHandle) -> Result<()> {
        Ok(())
    }

    /// A test starts. Reaches only plugins that hold [`Capability::TestHooks`].
    /// An error is logged.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if per-test setup fails.
    async fn on_test_start(&self, _test: &TestInfo) -> Result<()> {
        Ok(())
    }

    /// A test ended; `page` is its tab, still open, when it has one. The plugin
    /// may fail the test. Reaches only plugins that hold
    /// [`Capability::TestHooks`]. An error is logged and does not fail the test.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if per-test teardown or evaluation fails.
    async fn on_test_end(
        &self,
        _test: &TestInfo,
        _outcome: &TestOutcome,
        _page: Option<&dyn PageHandle>,
    ) -> Result<TestVerdict> {
        Ok(TestVerdict::Keep)
    }

    /// The browser is about to close.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if plugin teardown fails.
    async fn on_close(&self) -> Result<()> {
        Ok(())
    }

    /// Runs before a humanized input action (click, type, scroll, move) on `page`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if pre-input preparation fails.
    async fn before_human_input(
        &self,
        _page: &dyn PageHandle,
        _input: &HumanInputRequest,
    ) -> Result<()> {
        Ok(())
    }

    /// Runs when a CAPTCHA or challenge is detected on `page`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if challenge handling fails.
    async fn on_captcha_detected(
        &self,
        _page: &dyn PageHandle,
        _signal: &CaptchaSignal,
    ) -> Result<CaptchaOutcome> {
        Ok(CaptchaOutcome::Skipped)
    }
}

/// One plugin in a set, with the capabilities it was granted.
#[derive(Clone)]
pub(super) struct Entry {
    pub(super) plugin: Arc<dyn Plugin>,
    pub(super) grants: CapabilitySet,
    /// What `plugin.network()` said when the plugin was added.
    pub(super) interest: NetworkInterest,
    /// The time limits the plugin asked for when it was added.
    pub(super) budgets: Budgets,
    /// Tracks whether a legacy-metadata deprecation warning was already logged.
    legacy_warned: Arc<AtomicBool>,
}

impl Entry {
    pub(super) fn new(plugin: Arc<dyn Plugin>, grants: CapabilitySet) -> Self {
        let interest = plugin.network();
        let budgets = plugin.metadata().budgets;

        Self {
            plugin,
            grants,
            interest,
            budgets,
            legacy_warned: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(super) fn warn_if_legacy(&self) {
        if !self.plugin.metadata().is_declared()
            && !self.legacy_warned.swap(true, Ordering::Relaxed)
        {
            let plugin = self.plugin.name();
            tracing::warn!(
                plugin,
                "plugin `{plugin}` uses deprecated Metadata::legacy(); declare Metadata::new(Category::...) and capabilities instead"
            );
        }
    }
}

/// The grants a plugin gets from `with`: what it declares, except Critical
/// capabilities. A plugin that declares nothing gets the legacy set.
pub(super) fn default_grants(meta: &Metadata) -> CapabilitySet {
    if meta.is_declared() {
        meta.capabilities.union(&meta.optional).without_critical()
    } else {
        CapabilitySet::legacy()
    }
}

/// The plugins a program uses, in the order their hooks run.
///
/// The order comes from each plugin's [`Phase`] (from its metadata, or its
/// category's default, or `Last` for [`Requirements::RUN_LAST`]), from
/// `requires`, `after` and `before` edges, and then from insertion order, so a
/// set of plugins without metadata runs in the order they were added, with the
/// `RUN_LAST` ones at the end. An error from
/// [`before_launch`](Self::before_launch), [`on_browser`](Self::on_browser) or
/// [`on_page_created`](Self::on_page_created) stops there and is returned: a
/// plugin that did not run must not leave a browser without what it adds.
#[derive(Clone, Default)]
pub struct PluginSet {
    pub(super) entries: Vec<Entry>,
    pub(super) strict: bool,
    /// For the time budgets of hooks and for tasks; see [`PluginSetBuilder::timer`].
    pub(super) timer: Option<Arc<dyn Timer>>,
    /// The run order, worked out on first use and thrown away when a plugin is
    /// added: hooks like `on_request` run for every request.
    pub(super) order: OnceLock<Vec<usize>>,
}

impl fmt::Debug for PluginSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginSet")
            .field("plugins", &self.names())
            .field("strict", &self.strict)
            .finish()
    }
}

impl PluginSet {
    /// An empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty strict set, which refuses plugins that declare no metadata.
    /// The command line and the MCP server use strict sets.
    #[must_use]
    pub fn strict() -> Self {
        Self {
            strict: true,
            ..Self::default()
        }
    }

    /// Adds a plugin and grants it what it declares, except Critical
    /// capabilities.
    ///
    /// # Errors
    ///
    /// [`PluginError::DuplicateName`] if a plugin with the same name is in the set.
    pub fn with(self, plugin: impl Plugin) -> Result<Self> {
        self.with_shared(Arc::new(plugin))
    }

    /// Adds a plugin that is shared with other sets, with default grants.
    ///
    /// # Errors
    ///
    /// [`PluginError::DuplicateName`] if a plugin with the same name is in the set.
    pub fn with_shared(self, plugin: Arc<dyn Plugin>) -> Result<Self> {
        let grants = default_grants(&plugin.metadata());
        self.with_grants_shared(plugin, grants)
    }

    /// Adds a plugin and, besides the default grants, the named capabilities,
    /// which may be Critical.
    ///
    /// # Errors
    ///
    /// [`PluginError::DuplicateName`] if a plugin with the same name is in the set.
    pub fn with_trusted(self, plugin: impl Plugin, trusted: &[Capability]) -> Result<Self> {
        let mut grants = default_grants(&plugin.metadata());
        for capability in trusted {
            grants.insert(capability.clone());
        }
        self.with_grants_shared(Arc::new(plugin), grants)
    }

    /// Adds a plugin with exactly these grants, as the command line does from
    /// the lockfile.
    ///
    /// # Errors
    ///
    /// [`PluginError::DuplicateName`] if a plugin with the same name is in the set.
    pub fn with_grants(self, plugin: impl Plugin, grants: CapabilitySet) -> Result<Self> {
        self.with_grants_shared(Arc::new(plugin), grants)
    }

    /// [`with_grants`](Self::with_grants) for a shared plugin.
    ///
    /// # Errors
    ///
    /// [`PluginError::DuplicateName`] if a plugin with the same name is in the set.
    pub fn with_grants_shared(
        mut self,
        plugin: Arc<dyn Plugin>,
        grants: CapabilitySet,
    ) -> Result<Self> {
        if self
            .entries
            .iter()
            .any(|known| known.plugin.name() == plugin.name())
        {
            return Err(PluginError::DuplicateName(plugin.name().to_owned()));
        }
        self.order = OnceLock::new();
        self.entries.push(Entry::new(plugin, grants));
        Ok(self)
    }

    /// Whether the set has no plugins.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The set for one browser: each plugin that offers
    /// [`Plugin::per_launch`] is replaced by its fresh instance, so pooled
    /// browsers do not share state. Grants are kept.
    #[must_use]
    pub fn for_launch(&self) -> Self {
        Self {
            strict: self.strict,
            timer: self.timer.clone(),
            order: OnceLock::new(),
            entries: self
                .entries
                .iter()
                .map(|entry| {
                    match entry
                        .plugin
                        .per_launch()
                        .filter(|fresh| fresh.name() == entry.plugin.name())
                    {
                        Some(fresh) => Entry::new(fresh, entry.grants.clone()),
                        None => entry.clone(),
                    }
                })
                .collect(),
        }
    }

    /// The plugins' names, in the order their hooks run.
    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        self.ordered().iter().map(|e| e.plugin.name()).collect()
    }

    pub(super) fn nodes(&self) -> Vec<order::Node> {
        let owned =
            |v: &[std::borrow::Cow<'static, str>]| v.iter().map(ToString::to_string).collect();
        self.entries
            .iter()
            .map(|entry| {
                let plugin = &entry.plugin;
                let meta = plugin.metadata();
                let phase = if plugin.requirements().contains(Requirements::RUN_LAST) {
                    Phase::Last
                } else {
                    meta.phase
                        .or_else(|| meta.category.map(Category::default_phase))
                        .unwrap_or(Phase::Normal)
                };
                let mut requires: Vec<String> = owned(&meta.requires);
                requires.extend(plugin.dependencies().iter().map(|d| (*d).to_owned()));
                order::Node {
                    name: plugin.name().to_owned(),
                    phase,
                    requires,
                    conflicts: owned(&meta.conflicts),
                    after: owned(&meta.after),
                    before: owned(&meta.before),
                }
            })
            .collect()
    }

    /// The entries in run order. A set that fails [`check`](Self::check) runs
    /// in insertion order with `RUN_LAST` plugins at the end.
    pub(super) fn ordered(&self) -> Vec<&Entry> {
        let order = self
            .order
            .get_or_init(|| match order::resolve(&self.nodes()) {
                Ok(order) => order,
                Err(_) => {
                    let last = |i: &usize| {
                        self.entries[*i]
                            .plugin
                            .requirements()
                            .contains(Requirements::RUN_LAST)
                    };
                    (0..self.entries.len())
                        .filter(|i| !last(i))
                        .chain((0..self.entries.len()).filter(|i| last(i)))
                        .collect()
                }
            });
        order.iter().map(|&i| &self.entries[i]).collect()
    }
}

/// Builds a [`PluginSet`]. [`PluginSet::builder`] starts empty and not strict;
/// [`PluginSet::into_builder`] starts from a set that already exists.
/// [`build`](Self::build) does not fail: the plugins are already in the set.
#[derive(Default)]
#[must_use = "a builder does nothing until `build` is called"]
pub struct PluginSetBuilder {
    set: PluginSet,
}

impl fmt::Debug for PluginSetBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginSetBuilder")
            .field("plugins", &self.set.names())
            .field("strict", &self.set.strict)
            .field("has_timer", &self.set.timer.is_some())
            .finish()
    }
}

impl PluginSetBuilder {
    /// Gives the set a timer. Tasks get a [`Clock`] over it
    /// ([`PluginSet::clock`]), and the time limits of the hooks ([`Budgets`])
    /// apply only to a set that has one: without a timer nothing times out.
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

/// What the set needs from a host and from a plugin's grants to run hooks.
impl PluginSet {
    /// An empty builder: no plugins, and not strict.
    /// [`into_builder`](Self::into_builder) starts from a set that already exists.
    /// Give it a timer with [`PluginSetBuilder::timer`].
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn builder() -> PluginSetBuilder {
        PluginSetBuilder::default()
    }

    /// A builder that starts from this set.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn into_builder(self) -> PluginSetBuilder {
        PluginSetBuilder { set: self }
    }

    /// A clock over the timer given to [`PluginSetBuilder::timer`], if any.
    #[must_use]
    pub fn clock(&self) -> Option<Clock> {
        self.timer.clone().map(Clock::new)
    }

    /// The plugins that hold `needed`, in run order. A hook that sits behind a
    /// capability reaches only these.
    pub(super) fn holding(&self, needed: &Capability) -> Vec<&Entry> {
        self.ordered()
            .into_iter()
            .filter(|entry| entry.grants.covers(needed))
            .collect()
    }

    /// The entry of the plugin called `name`.
    pub(super) fn named(&self, name: &str) -> Result<&Entry> {
        self.entries
            .iter()
            .find(|entry| entry.plugin.name() == name)
            .ok_or_else(|| PluginError::Config(format!("no plugin named `{name}` is in the set")))
    }

    /// Runs one hook of one plugin and names the plugin in its error. Every
    /// dispatcher of the hooks added in 0.1.3 calls its hooks through here, so
    /// that panic capture and time budgets have one place to go.
    ///
    /// A panic in the hook is caught and becomes [`PluginError::Panicked`].
    /// When the set has a timer, the hook gets the plugin's limit for it
    /// ([`Budgets::limit_for`]) and [`PluginError::Timeout`] comes back,
    /// unchanged, once the limit has passed: the hook's future is dropped. Any
    /// other error becomes a [`PluginError::Hook`] naming the plugin.
    pub(super) async fn run_hook<T>(
        &self,
        entry: &Entry,
        hook: &'static str,
        call: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        if !self.strict {
            entry.warn_if_legacy();
        }
        let caught = panic::catch(call);
        let outcome = match &self.timer {
            Some(timer) => {
                let limit = entry.budgets.limit_for(hook);
                Clock::new(Arc::clone(timer)).timeout(limit, caught).await?
            }
            None => caught.await,
        };
        match outcome {
            Ok(result) => result.map_err(|error| in_hook(entry.plugin.name(), hook, error)),
            Err(()) => Err(PluginError::Panicked {
                plugin: entry.plugin.name().to_owned(),
                hook,
            }),
        }
    }
}

/// `error` as a [`PluginError::Hook`] of `plugin`, unless it already is one.
pub(super) fn in_hook(plugin: &str, hook: &'static str, error: PluginError) -> PluginError {
    match error {
        PluginError::Hook { .. } => error,
        other => PluginError::Hook {
            plugin: plugin.to_owned(),
            hook,
            message: other.to_string(),
        },
    }
}

impl PluginSet {
    fn guard_policy<'a>(&'a self, entry: &'a Entry) -> GuardPolicy<'a> {
        let me = entry.plugin.name();
        let context_proxy_seal_owner = self
            .entries
            .iter()
            .find(|other| {
                other.plugin.name() != me
                    && other.plugin.metadata().seals.contains(Seals::CONTEXT_PROXY)
            })
            .map(|owner| owner.plugin.name());
        GuardPolicy {
            plugin: me,
            grants: &entry.grants,
            clock: self.clock(),
            context_proxy_seal_owner,
        }
    }

    /// `page` as the entry's plugin sees it in a hook.
    pub(super) fn guard_page<'a>(
        &'a self,
        entry: &'a Entry,
        scope: Scope,
        page: &'a dyn PageHandle,
    ) -> Guarded<'a, dyn PageHandle + 'a> {
        Guarded::wrap(page, self.guard_policy(entry), scope)
    }

    /// `browser` as the entry's plugin sees it in a hook.
    pub(super) fn guard_browser<'a>(
        &'a self,
        entry: &'a Entry,
        scope: Scope,
        browser: &'a dyn BrowserHandle,
    ) -> Guarded<'a, dyn BrowserHandle + 'a> {
        Guarded::wrap(browser, self.guard_policy(entry), scope)
    }

    /// `context` as the entry's plugin sees it in a hook.
    pub(super) fn guard_context<'a>(
        &'a self,
        entry: &'a Entry,
        scope: Scope,
        context: &'a dyn ContextHandle,
    ) -> Guarded<'a, dyn ContextHandle + 'a> {
        Guarded::wrap(context, self.guard_policy(entry), scope)
    }

    /// `browser` as the plugin called `plugin` sees it, for work outside the
    /// hooks, such as the browser in a [`TaskContext`](crate::TaskContext).
    /// Navigating and opening things are allowed, as far as the plugin's
    /// capabilities go.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] if no plugin has that name.
    pub fn guarded_browser<'a>(
        &'a self,
        plugin: &str,
        browser: &'a dyn BrowserHandle,
    ) -> Result<Guarded<'a, dyn BrowserHandle + 'a>> {
        Ok(self.guard_browser(self.named(plugin)?, Scope::Free, browser))
    }

    /// `page` as the plugin called `plugin` sees it, for work outside the
    /// hooks, such as the tab a [`JobRunner`](crate::JobRunner) gets.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] if no plugin has that name.
    pub fn guarded_page<'a>(
        &'a self,
        plugin: &str,
        page: &'a dyn PageHandle,
    ) -> Result<Guarded<'a, dyn PageHandle + 'a>> {
        Ok(self.guard_page(self.named(plugin)?, Scope::Free, page))
    }

    /// `context` as the plugin called `plugin` sees it, for work outside the
    /// hooks.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] if no plugin has that name.
    pub fn guarded_context<'a>(
        &'a self,
        plugin: &str,
        context: &'a dyn ContextHandle,
    ) -> Result<Guarded<'a, dyn ContextHandle + 'a>> {
        Ok(self.guard_context(self.named(plugin)?, Scope::Free, context))
    }
}

impl PluginSet {
    /// Lets every plugin that holds [`Capability::Contexts`] change the settings
    /// of a context about to be made, in order. After each plugin the change is
    /// checked: a new proxy or bypass list needs [`Capability::LaunchProxy`],
    /// the bypass list only grows, and a proxy another plugin sealed with
    /// [`Seals::CONTEXT_PROXY`] keeps its value.
    ///
    /// # Errors
    ///
    /// The first hook error, as [`PluginError::Hook`], or the first rule
    /// broken, as [`PluginError::Capability`] or [`PluginError::Sealed`]. No
    /// context is made then.
    pub async fn before_context(&self, settings: &mut ContextSettings) -> Result<()> {
        let mut sealed: Option<(String, Option<String>)> = None;
        for entry in self.holding(&Capability::Contexts) {
            let before = settings.clone();
            self.run_hook(
                entry,
                "before_context",
                entry.plugin.before_context(settings),
            )
            .await?;
            verify::verify_context(
                entry.plugin.name(),
                &entry.plugin.metadata(),
                &entry.grants,
                &before,
                settings,
                &mut sealed,
            )?;
        }
        Ok(())
    }

    /// Tells every plugin that holds [`Capability::Contexts`] that a context
    /// exists, before the program uses it.
    ///
    /// # Errors
    ///
    /// The first hook error, as [`PluginError::Hook`]; the caller disposes the
    /// half-made context.
    pub async fn on_context_created(&self, context: &dyn ContextHandle) -> Result<()> {
        for entry in self.holding(&Capability::Contexts) {
            self.run_hook(
                entry,
                "on_context_created",
                entry.plugin.on_context_created(&self.guard_context(
                    entry,
                    Scope::Hook("on_context_created"),
                    context,
                )),
            )
            .await?;
        }
        Ok(())
    }

    /// Tells every plugin that holds [`Capability::Contexts`] that a context is
    /// gone. Every plugin runs even when one fails; the failures are returned
    /// for the caller to log.
    pub async fn on_context_closed(&self, id: &ContextId) -> Vec<PluginError> {
        let mut failures = Vec::new();
        for entry in self.holding(&Capability::Contexts) {
            if let Err(error) = self
                .run_hook(
                    entry,
                    "on_context_closed",
                    entry.plugin.on_context_closed(id),
                )
                .await
            {
                failures.push(error);
            }
        }
        failures
    }
}

impl PluginSet {
    /// Asks every plugin, in order, whether a navigation may go on, and
    /// returns the navigation to carry out.
    ///
    /// - The first [`NavDecision::Cancel`] wins: no command is sent and the
    ///   caller gets [`PluginError::NavigationCancelled`].
    /// - A [`NavDecision::Redirect`] is applied at once, so each later plugin
    ///   sees the new address. It is refused unless the plugin holds
    ///   [`Capability::PageNavigate`] and the address starts with `http://`,
    ///   `https://` or `data:`, or is `about:blank`; at most [`MAX_REDIRECTS`]
    ///   are applied.
    ///
    /// # Errors
    ///
    /// [`PluginError::NavigationCancelled`], or a [`PluginError::Hook`] from a
    /// failing hook or a refused redirect. The navigation does not start.
    pub async fn before_navigate(
        &self,
        page: &dyn PageHandle,
        navigation: &Navigation,
    ) -> Result<Navigation> {
        let mut current = navigation.clone();
        let mut redirects = 0;
        for entry in self.ordered() {
            let decision = self
                .run_hook(
                    entry,
                    "before_navigate",
                    entry.plugin.before_navigate(
                        &self.guard_page(entry, Scope::BeforeNavigate, page),
                        &current,
                    ),
                )
                .await?;
            let name = entry.plugin.name();
            match decision {
                NavDecision::Continue => {}
                NavDecision::Cancel(reason) => {
                    return Err(PluginError::NavigationCancelled {
                        plugin: name.to_owned(),
                        url: current.url,
                        reason,
                    });
                }
                NavDecision::Redirect(url) => {
                    let refusal = if !entry.grants.covers(&Capability::PageNavigate) {
                        Some("it redirected a navigation without `page.navigate`".to_owned())
                    } else if !nav::redirect_allowed(&url) {
                        Some(format!(
                            "redirect to `{url}` refused: only http, https, about:blank and data: addresses are allowed"
                        ))
                    } else if redirects == MAX_REDIRECTS {
                        Some(format!(
                            "redirect to `{url}` refused: a navigation is redirected at most {MAX_REDIRECTS} times"
                        ))
                    } else {
                        None
                    };
                    if let Some(message) = refusal {
                        return Err(PluginError::Hook {
                            plugin: name.to_owned(),
                            hook: "before_navigate",
                            message,
                        });
                    }
                    if url != current.url {
                        redirects += 1;
                        current.url = url;
                    }
                }
            }
        }
        Ok(current)
    }

    /// Tells every plugin how a navigation ended. Every plugin runs even when
    /// one fails; the failures are returned for the caller to log.
    pub async fn after_navigate(
        &self,
        page: &dyn PageHandle,
        outcome: &NavOutcome,
    ) -> Vec<PluginError> {
        let mut failures = Vec::new();
        for entry in self.ordered() {
            if let Err(error) = self
                .run_hook(
                    entry,
                    "after_navigate",
                    entry.plugin.after_navigate(
                        &self.guard_page(entry, Scope::Hook("after_navigate"), page),
                        outcome,
                    ),
                )
                .await
            {
                failures.push(error);
            }
        }
        failures
    }
}

/// The request as a plugin holding `grants` may see it.
fn view_for<'a>(grants: &CapabilitySet, request: &'a RequestView) -> Cow<'a, RequestView> {
    if grants.covers(&Capability::NetSensitive) || !request.has_sensitive_headers() {
        Cow::Borrowed(request)
    } else {
        Cow::Owned(request.redacted())
    }
}

/// Whether a plugin holding `grants` may receive events named `method`. Events of the `Target`
/// and `Browser` domains name other tabs and need the matching capability.
fn event_allowed(grants: &CapabilitySet, method: &str) -> bool {
    let domain = method.split('.').next().unwrap_or_default();
    let capability = Capability::Cdp(Cow::Owned(domain.to_owned()));
    capability.risk() != Risk::Critical || grants.covers(&capability)
}

impl PluginSet {
    /// What the host has to watch for: the plugins' declarations merged, in run
    /// order, and cut down to what each plugin may use.
    ///
    /// - `rules` are those of plugins that hold [`Capability::NetIntercept`],
    ///   blocking rules first.
    /// - `intercept` filters are those of the same plugins.
    /// - `observe` filters are those of plugins that hold
    ///   [`Capability::NetObserve`]; the `max_body` of a plugin without
    ///   [`Capability::NetBodies`] is dropped.
    #[must_use]
    pub fn interest(&self) -> NetworkInterest {
        let mut blocking = Vec::new();
        let mut other = Vec::new();
        let mut merged = NetworkInterest::none();
        for entry in self.ordered() {
            let declared = &entry.interest;
            if entry.grants.covers(&Capability::NetIntercept) {
                for rule in &declared.rules {
                    if matches!(rule.action, RuleAction::Block) {
                        blocking.push(rule.clone());
                    } else {
                        other.push(rule.clone());
                    }
                }
                merged.intercept.extend(declared.intercept.iter().cloned());
            }
            if entry.grants.covers(&Capability::NetObserve) {
                let bodies = entry.grants.covers(&Capability::NetBodies);
                for filter in &declared.observe {
                    let mut filter = filter.clone();
                    if !bodies {
                        filter.max_body = None;
                    }
                    merged.observe.push(filter);
                }
            }
        }
        blocking.append(&mut other);
        merged.rules = blocking;
        merged
    }

    /// The event names the host has to deliver: those the plugins asked for in
    /// [`Plugin::protocol_events`](crate::Plugin::protocol_events), sorted,
    /// without the `Target` and `Browser` events of a plugin that does not hold
    /// the matching `cdp:` capability.
    #[must_use]
    pub fn protocol_events(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for entry in self.ordered() {
            for name in entry.plugin.protocol_events() {
                if event_allowed(&entry.grants, name) {
                    names.insert((*name).to_owned());
                }
            }
        }
        names.into_iter().collect()
    }

    /// Decides what happens to a request the host paused. Deny overrides: any
    /// block wins, whatever the order, so the result does not depend on it.
    ///
    /// For each plugin that holds [`Capability::NetIntercept`], in run order, a
    /// blocking rule that matches blocks the request, and so does
    /// [`Plugin::on_request`](crate::Plugin::on_request) when one of the
    /// plugin's `intercept` filters matches. A [`RequestDecision::Fulfill`] is
    /// accepted only when the plugin holds [`Capability::NetFulfill`] (first
    /// granted fulfill wins unless another plugin blocks); returning `Fulfill`
    /// without `Capability::NetFulfill` blocks the request. A hook that fails
    /// blocks too: the request does not go through a plugin that could not look
    /// at it. The message of [`RequestDecision::Block`] starts with the name of
    /// the first plugin, in run order, that blocked.
    pub async fn on_request(&self, request: &RequestView) -> RequestDecision {
        let mut blocked: Option<String> = None;
        let mut fulfilled: Option<FulfilledResponse> = None;
        for entry in self.holding(&Capability::NetIntercept) {
            let name = entry.plugin.name();
            let by_rule = entry.interest.rules.iter().any(|rule| {
                matches!(rule.action, RuleAction::Block) && rule.filter.matches(request)
            });
            if by_rule && blocked.is_none() {
                blocked = Some(format!("{name}: blocked by a network rule"));
            }
            if entry.interest.intercept.iter().any(|f| f.matches(request)) {
                let view = view_for(&entry.grants, request);
                let result = self
                    .run_hook(entry, "on_request", entry.plugin.on_request(&view))
                    .await;
                match result {
                    Ok(RequestDecision::Continue) => {}
                    Ok(RequestDecision::Block(reason)) => {
                        if blocked.is_none() {
                            blocked = Some(format!("{name}: {reason}"));
                        }
                    }
                    Ok(RequestDecision::Fulfill(response)) => {
                        if !entry.grants.covers(&Capability::NetFulfill) {
                            if blocked.is_none() {
                                blocked = Some(format!(
                                    "{name}: fulfilled a request without `{}`",
                                    Capability::NetFulfill
                                ));
                            }
                        } else if fulfilled.is_none() {
                            fulfilled = Some(response);
                        }
                    }
                    Err(PluginError::Timeout(limit)) => {
                        if blocked.is_none() {
                            blocked = Some(format!("{name}: on_request timed out after {limit:?}"));
                        }
                    }
                    Err(error) => {
                        if blocked.is_none() {
                            blocked = Some(error.to_string());
                        }
                    }
                }
            }
        }
        if let Some(reason) = blocked {
            RequestDecision::Block(reason)
        } else if let Some(response) = fulfilled {
            RequestDecision::Fulfill(response)
        } else {
            RequestDecision::Continue
        }
    }

    /// The headers the `SetHeaders` rules of plugins that hold
    /// [`Capability::NetIntercept`] add to a request. A later plugin's value
    /// wins over an earlier one's for the same name.
    #[must_use]
    pub fn extra_headers(&self, request: &RequestView) -> BTreeMap<String, String> {
        let mut headers = BTreeMap::new();
        for entry in self.holding(&Capability::NetIntercept) {
            for rule in &entry.interest.rules {
                if let RuleAction::SetHeaders(set) = &rule.action
                    && rule.filter.matches(request)
                {
                    headers.extend(set.iter().map(|(k, v)| (k.clone(), v.clone())));
                }
            }
        }
        headers
    }

    /// Gives a response to each plugin that holds [`Capability::NetObserve`]
    /// and has an `observe` filter that matches its request. The body reaches
    /// only plugins that hold [`Capability::NetBodies`], cut to the largest
    /// `max_body` of the filters that matched. Every plugin runs even when one
    /// fails; the failures are returned for the caller to log.
    pub async fn on_response(&self, response: &ResponseView<'_>) -> Vec<PluginError> {
        let mut failures = Vec::new();
        for entry in self.holding(&Capability::NetObserve) {
            let allow_body = entry.grants.covers(&Capability::NetBodies);
            let mut matched = false;
            let mut max_cap: Option<usize> = None;
            for filter in &entry.interest.observe {
                if !filter.matches(response.request) {
                    continue;
                }
                matched = true;
                if !allow_body {
                    break;
                }
                if let Some(bytes) = filter.max_body {
                    max_cap = Some(max_cap.map_or(bytes, |current| current.max(bytes)));
                }
            }
            if !matched {
                continue;
            }
            let (body, truncated) = match (response.body, max_cap) {
                (Some(body), Some(max)) if body.len() > max => (Some(&body[..max]), true),
                (Some(body), Some(_)) => (Some(body), response.truncated),
                _ => (None, false),
            };
            let request = view_for(&entry.grants, response.request);
            let view = ResponseView {
                request: &request,
                status: response.status,
                mime: response.mime,
                body,
                truncated,
                outcome: response.outcome.clone(),
            };
            if let Err(error) = self
                .run_hook(entry, "on_response", entry.plugin.on_response(&view))
                .await
            {
                failures.push(error);
            }
        }
        failures
    }

    /// Gives a protocol event to each plugin that asked for its name. Every
    /// plugin runs even when one fails; the failures are returned for the
    /// caller to log.
    pub async fn on_protocol_event(
        &self,
        browser: &dyn BrowserHandle,
        event: &ProtocolEvent,
    ) -> Vec<PluginError> {
        let mut failures = Vec::new();
        for entry in self.ordered() {
            if !entry
                .plugin
                .protocol_events()
                .contains(&event.method.as_str())
                || !event_allowed(&entry.grants, &event.method)
            {
                continue;
            }
            if let Err(error) = self
                .run_hook(
                    entry,
                    "on_protocol_event",
                    entry
                        .plugin
                        .on_protocol_event(&self.guard_browser(entry, Scope::Free, browser), event),
                )
                .await
            {
                failures.push(error);
            }
        }
        failures
    }
}

impl PluginSet {
    /// Tells every plugin that holds [`Capability::TestHooks`] a test starts.
    /// Every plugin runs even when one fails; the failures are returned for the
    /// caller to log.
    pub async fn on_test_start(&self, test: &TestInfo) -> Vec<PluginError> {
        let mut failures = Vec::new();
        for entry in self.holding(&Capability::TestHooks) {
            if let Err(error) = self
                .run_hook(entry, "on_test_start", entry.plugin.on_test_start(test))
                .await
            {
                failures.push(error);
            }
        }
        failures
    }

    /// Asks every plugin that holds [`Capability::TestHooks`] what it makes of a
    /// finished test, while its `page` is still open. The messages of the
    /// plugins that return [`TestVerdict::Fail`] are joined with `"; "`, in
    /// run order, into one [`TestVerdict::Fail`]; otherwise the verdict is
    /// [`TestVerdict::Keep`]. A plugin that errors does not change the verdict:
    /// its error is returned with the verdict for the caller to log.
    pub async fn on_test_end(
        &self,
        test: &TestInfo,
        outcome: &TestOutcome,
        page: Option<&dyn PageHandle>,
    ) -> (TestVerdict, Vec<PluginError>) {
        let mut messages = Vec::new();
        let mut failures = Vec::new();
        for entry in self.holding(&Capability::TestHooks) {
            match self
                .run_hook(
                    entry,
                    "on_test_end",
                    entry.plugin.on_test_end(
                        test,
                        outcome,
                        page.map(|page| self.guard_page(entry, Scope::Free, page))
                            .as_ref()
                            .map(|guarded| guarded as &dyn PageHandle),
                    ),
                )
                .await
            {
                Ok(TestVerdict::Keep) => {}
                Ok(TestVerdict::Fail(message)) => messages.push(message),
                Err(error) => failures.push(error),
            }
        }
        let verdict = if messages.is_empty() {
            TestVerdict::Keep
        } else {
            TestVerdict::Fail(messages.join("; "))
        };
        (verdict, failures)
    }
}

impl PluginSet {
    /// The task of the plugin called `name`.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] if no plugin has that name or it offers no task;
    /// [`PluginError::Capability`] if it does not hold [`Capability::Task`].
    pub fn task(&self, name: &str) -> Result<&dyn Task> {
        let entry = self.named(name)?;
        let task = entry
            .plugin
            .task()
            .ok_or_else(|| PluginError::Config(format!("plugin `{name}` offers no task")))?;
        if !entry.grants.covers(&Capability::Task) {
            return Err(crate::error::denied(
                name,
                Capability::Task,
                "it offers a task without the capability",
            ));
        }
        Ok(task)
    }

    /// The job runner of the plugin called `name`.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] if no plugin has that name or it offers no job
    /// runner.
    pub fn job_runner(&self, name: &str) -> Result<&dyn JobRunner> {
        self.named(name)?
            .plugin
            .job_runner()
            .ok_or_else(|| PluginError::Config(format!("plugin `{name}` offers no job runner")))
    }

    /// The names of the plugins that offer a task, in run order.
    #[must_use]
    pub fn task_names(&self) -> Vec<&str> {
        self.ordered()
            .into_iter()
            .filter(|entry| entry.plugin.task().is_some())
            .map(|entry| entry.plugin.name())
            .collect()
    }
}

impl PluginSet {
    /// Checks every plugin against the browser about to start on a host that
    /// supports everything ([`HostInfo::cdp`]). seleniumbase-rs calls it before
    /// [`before_launch`](Self::before_launch).
    ///
    /// # Errors
    ///
    /// See [`check_with`](Self::check_with).
    pub fn check(&self, context: &LaunchContext) -> Result<()> {
        self.check_with(context, &HostInfo::cdp())
    }

    /// Checks the order (cycles, missing `requires`, conflicts), every
    /// plugin's requirements and packages, that a strict set has only declared
    /// plugins, that the host supports each required capability, and that each
    /// required capability is granted.
    ///
    /// # Errors
    ///
    /// The first [`PluginError`] found; nothing has started.
    pub fn check_with(&self, context: &LaunchContext, host: &HostInfo) -> Result<()> {
        order::resolve(&self.nodes())?;
        for entry in self.ordered() {
            let plugin = &entry.plugin;
            let name = plugin.name();
            let meta = plugin.metadata();
            if !meta.is_declared() {
                if self.strict {
                    return Err(PluginError::Undeclared(name.to_owned()));
                }
                entry.warn_if_legacy();
            }
            let needs = plugin.requirements();
            let refusal = if needs.contains(Requirements::HEADFUL) && context.headless {
                Some("it needs a browser with a window, not a headless one")
            } else if needs.contains(Requirements::LAUNCH_ONLY) && context.connecting {
                Some("it only works with a browser the program starts, not one it attaches to")
            } else if needs.contains(Requirements::CHROMIUM_ONLY)
                && context.family != BrowserFamily::Chromium
            {
                Some("it needs a Chromium-based browser")
            } else if plugin
                .packages()
                .iter()
                .any(|package| package.init_script().is_none())
            {
                Some("one of its packages says neither `only_on` nor `everywhere`")
            } else {
                None
            };
            if let Some(reason) = refusal {
                return Err(PluginError::Requirement {
                    plugin: name.to_owned(),
                    reason: reason.to_owned(),
                });
            }
            audit::verify_declarations(
                name,
                &entry.interest,
                entry.plugin.task().is_some(),
                &entry.grants,
                host,
            )?;

            for capability in meta.capabilities.iter() {
                if !host.supports(capability) {
                    return Err(PluginError::Unsupported {
                        plugin: name.to_owned(),
                        capability: capability.to_string(),
                        host: host.name(),
                    });
                }
                if !entry.grants.covers(capability) {
                    return Err(PluginError::Capability {
                        plugin: name.to_owned(),
                        capability: capability.to_string(),
                        reason: "it is required but not granted".to_owned(),
                    });
                }
            }
        }
        Ok(())
    }

    /// One row for every capability each plugin requires or optionally uses:
    /// whether it is granted, its risk, and whether it is enforced.
    #[must_use]
    pub fn audit(&self) -> Vec<AuditRow> {
        let mut rows = Vec::new();
        for entry in self.ordered() {
            let meta = entry.plugin.metadata();
            for capability in meta.capabilities.union(&meta.optional).iter() {
                rows.push(AuditRow {
                    plugin: entry.plugin.name().to_owned(),
                    category: meta.category,
                    capability: capability.clone(),
                    risk: capability.risk(),
                    granted: entry.grants.covers(capability),
                    enforcement: capability.enforcement(/* wasm = */ false),
                });
            }
        }
        rows
    }

    /// Lets every plugin change the start-up settings, in order. After each
    /// plugin the change is checked: it needs the matching capability, list
    /// fields only grow, refused switches are refused unless the plugin holds
    /// `raw:switches`, `trusted_ca_spkis` entries require `launch.cert-trust`
    /// and valid 44-character SHA-256 Base64 pins, and a field another plugin
    /// sealed keeps its value. Once all plugins finish, `trusted_ca_spkis` is
    /// merged deterministically (sorted and deduplicated).
    ///
    /// # Errors
    ///
    /// The first hook error, as [`PluginError::Hook`], or the first rule
    /// broken, as [`PluginError::Capability`] or [`PluginError::Sealed`].
    pub async fn before_launch(&self, launch: &mut LaunchSettings) -> Result<()> {
        let mut sealed: Vec<(&'static str, String, String)> = Vec::new();
        for entry in self.ordered() {
            let before = launch.clone();
            self.run_hook(entry, "before_launch", entry.plugin.before_launch(launch))
                .await?;
            verify::verify_launch(
                entry.plugin.name(),
                &entry.plugin.metadata(),
                &entry.grants,
                &before,
                launch,
                &mut sealed,
            )?;
        }
        launch.normalize_trusted_ca_spkis();
        Ok(())
    }

    /// Tells every plugin the browser runs.
    ///
    /// # Errors
    ///
    /// The first hook error, as [`PluginError::Hook`].
    pub async fn on_browser(&self, browser: &dyn BrowserHandle) -> Result<()> {
        for entry in self.ordered() {
            self.run_hook(
                entry,
                "on_browser",
                entry
                    .plugin
                    .on_browser(&self.guard_browser(entry, Scope::Free, browser)),
            )
            .await?;
        }
        Ok(())
    }

    /// Adds every plugin's packages to a new tab and calls its
    /// [`Plugin::on_page_created`], plugin by plugin.
    ///
    /// # Errors
    ///
    /// The first error, as [`PluginError::Hook`].
    pub async fn on_page_created(&self, page: &dyn PageHandle) -> Result<()> {
        for entry in self.ordered() {
            let plugin = &entry.plugin;
            for script in plugin.packages().iter().filter_map(Package::init_script) {
                page.add_init_script(&script)
                    .await
                    .map_err(|error| in_hook(plugin.name(), "packages", error))?;
            }
            self.run_hook(
                entry,
                "on_page_created",
                plugin.on_page_created(&self.guard_page(
                    entry,
                    Scope::Hook("on_page_created"),
                    page,
                )),
            )
            .await?;
        }
        Ok(())
    }

    /// Tells every plugin the browser is about to close. Every plugin runs even
    /// when one fails; the failures are returned for the caller to log.
    pub async fn on_close(&self) -> Vec<PluginError> {
        let mut failures = Vec::new();
        for entry in self.ordered() {
            if let Err(error) = self
                .run_hook(entry, "on_close", entry.plugin.on_close())
                .await
            {
                failures.push(error);
            }
        }
        failures
    }

    /// Runs [`Plugin::before_human_input`] on every plugin in order.
    ///
    /// # Errors
    ///
    /// The first hook error, as [`PluginError::Hook`].
    pub async fn before_human_input(
        &self,
        page: &dyn PageHandle,
        input: &HumanInputRequest,
    ) -> Result<()> {
        for entry in self.ordered() {
            self.run_hook(
                entry,
                "before_human_input",
                entry.plugin.before_human_input(
                    &self.guard_page(entry, Scope::Hook("before_human_input"), page),
                    input,
                ),
            )
            .await?;
        }
        Ok(())
    }

    /// Runs [`Plugin::on_captcha_detected`] on each plugin until one solves or fails the challenge.
    ///
    /// # Errors
    ///
    /// The first hook error, as [`PluginError::Hook`].
    pub async fn on_captcha_detected(
        &self,
        page: &dyn PageHandle,
        signal: &CaptchaSignal,
    ) -> Result<CaptchaOutcome> {
        for entry in self.ordered() {
            let outcome = self
                .run_hook(
                    entry,
                    "on_captcha_detected",
                    entry.plugin.on_captcha_detected(
                        &self.guard_page(entry, Scope::Hook("on_captcha_detected"), page),
                        signal,
                    ),
                )
                .await?;
            if !matches!(outcome, CaptchaOutcome::Skipped) {
                return Ok(outcome);
            }
        }
        Ok(CaptchaOutcome::Skipped)
    }

    /// Tells every plugin the browser is about to close, while it still
    /// answers commands, so plugins can save state. Call it before
    /// [`on_close`](Self::on_close). Every plugin runs even when one fails; the
    /// failures are returned for the caller to log.
    pub async fn before_close(&self, browser: &dyn BrowserHandle) -> Vec<PluginError> {
        let mut failures = Vec::new();
        for entry in self.ordered() {
            if let Err(error) = self
                .run_hook(
                    entry,
                    "before_close",
                    entry
                        .plugin
                        .before_close(&self.guard_browser(entry, Scope::Free, browser)),
                )
                .await
            {
                failures.push(error);
            }
        }
        failures
    }
}
