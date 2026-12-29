//! Guarded handles, context hooks, navigation hooks, test hooks, and job runner lookup on [`PluginSet`].

use crate::capability::Capability;
use crate::error::{PluginError, Result};
use crate::guard::handles::{GuardPolicy, Guarded, Scope};
use crate::handles::{BrowserHandle, ContextHandle, ContextId, ContextSettings, PageHandle};
use crate::metadata::Seals;

use super::core::PluginSet;
use super::nav::{self, MAX_REDIRECTS, NavDecision, NavOutcome, Navigation};
use super::task_io::JobRunner;
use super::testhook::{TestInfo, TestOutcome, TestVerdict};
use super::verify;

impl PluginSet {
    fn guard_policy(&self, index: usize) -> GuardPolicy<'_> {
        let entry = &self.entries[index];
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

    pub(super) fn guard_page<'a>(
        &'a self,
        index: usize,
        scope: Scope,
        page: &'a dyn PageHandle,
    ) -> Guarded<'a, dyn PageHandle + 'a> {
        Guarded::wrap(page, self.guard_policy(index), scope)
    }

    pub(super) fn guard_browser<'a>(
        &'a self,
        index: usize,
        scope: Scope,
        browser: &'a dyn BrowserHandle,
    ) -> Guarded<'a, dyn BrowserHandle + 'a> {
        Guarded::wrap(browser, self.guard_policy(index), scope)
    }

    pub(super) fn guard_context<'a>(
        &'a self,
        index: usize,
        scope: Scope,
        context: &'a dyn ContextHandle,
    ) -> Guarded<'a, dyn ContextHandle + 'a> {
        Guarded::wrap(context, self.guard_policy(index), scope)
    }

    /// `browser` as the plugin called `plugin` sees it, for work outside the hooks,
    /// such as the browser in a [`TaskContext`](crate::TaskContext).
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] if no plugin has that name.
    pub fn guarded_browser<'a>(
        &'a self,
        plugin: &str,
        browser: &'a dyn BrowserHandle,
    ) -> Result<Guarded<'a, dyn BrowserHandle + 'a>> {
        Ok(self.guard_browser(self.named_index(plugin)?, Scope::Free, browser))
    }

    /// `page` as the plugin called `plugin` sees it, for work outside the hooks,
    /// such as the tab a [`JobRunner`](crate::JobRunner) gets.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] if no plugin has that name.
    pub fn guarded_page<'a>(
        &'a self,
        plugin: &str,
        page: &'a dyn PageHandle,
    ) -> Result<Guarded<'a, dyn PageHandle + 'a>> {
        Ok(self.guard_page(self.named_index(plugin)?, Scope::Free, page))
    }

    /// `context` as the plugin called `plugin` sees it, for work outside the hooks.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] if no plugin has that name.
    pub fn guarded_context<'a>(
        &'a self,
        plugin: &str,
        context: &'a dyn ContextHandle,
    ) -> Result<Guarded<'a, dyn ContextHandle + 'a>> {
        Ok(self.guard_context(self.named_index(plugin)?, Scope::Free, context))
    }
}

impl PluginSet {
    /// Lets every plugin that holds [`Capability::Contexts`] change the settings
    /// of a context about to be made, in order.
    ///
    /// # Errors
    ///
    /// The first hook error, as [`PluginError::Hook`], or the first rule
    /// broken, as [`PluginError::Capability`] or [`PluginError::Sealed`].
    pub async fn before_context(&self, settings: &mut ContextSettings) -> Result<()> {
        let mut sealed: Option<(String, Option<String>)> = None;
        for idx in self.holding_indices(&Capability::Contexts) {
            let entry = &self.entries[idx];
            let before = settings.clone();
            self.run_hook(idx, "before_context", entry.plugin.before_context(settings))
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

    /// Tells every plugin that holds [`Capability::Contexts`] that a context exists.
    ///
    /// # Errors
    ///
    /// The first hook error, as [`PluginError::Hook`].
    pub async fn on_context_created(&self, context: &dyn ContextHandle) -> Result<()> {
        for idx in self.holding_indices(&Capability::Contexts) {
            self.run_hook(
                idx,
                "on_context_created",
                self.entries[idx]
                    .plugin
                    .on_context_created(&self.guard_context(
                        idx,
                        Scope::Hook("on_context_created"),
                        context,
                    )),
            )
            .await?;
        }
        Ok(())
    }

    /// Tells every plugin that holds [`Capability::Contexts`] that a context is gone.
    pub async fn on_context_closed(&self, id: &ContextId) -> Vec<PluginError> {
        let mut failures = Vec::new();
        for idx in self.holding_indices(&Capability::Contexts) {
            if let Err(error) = self
                .run_hook(
                    idx,
                    "on_context_closed",
                    self.entries[idx].plugin.on_context_closed(id),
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
    /// # Errors
    ///
    /// [`PluginError::NavigationCancelled`], or a [`PluginError::Hook`] from a
    /// failing hook or a refused redirect.
    pub async fn before_navigate(
        &self,
        page: &dyn PageHandle,
        navigation: &Navigation,
    ) -> Result<Navigation> {
        let mut current = navigation.clone();
        let mut redirects = 0;
        for &idx in self.ordered_indices() {
            let entry = &self.entries[idx];
            let decision = self
                .run_hook(
                    idx,
                    "before_navigate",
                    entry.plugin.before_navigate(
                        &self.guard_page(idx, Scope::BeforeNavigate, page),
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

    /// Tells every plugin how a navigation ended.
    pub async fn after_navigate(
        &self,
        page: &dyn PageHandle,
        outcome: &NavOutcome,
    ) -> Vec<PluginError> {
        let mut failures = Vec::new();
        for &idx in self.ordered_indices() {
            if let Err(error) = self
                .run_hook(
                    idx,
                    "after_navigate",
                    self.entries[idx].plugin.after_navigate(
                        &self.guard_page(idx, Scope::Hook("after_navigate"), page),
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

impl PluginSet {
    /// Tells every plugin that holds [`Capability::TestHooks`] a test starts.
    pub async fn on_test_start(&self, test: &TestInfo) -> Vec<PluginError> {
        let mut failures = Vec::new();
        for idx in self.holding_indices(&Capability::TestHooks) {
            if let Err(error) = self
                .run_hook(
                    idx,
                    "on_test_start",
                    self.entries[idx].plugin.on_test_start(test),
                )
                .await
            {
                failures.push(error);
            }
        }
        failures
    }

    /// Asks every plugin that holds [`Capability::TestHooks`] what it makes of a finished test.
    pub async fn on_test_end(
        &self,
        test: &TestInfo,
        outcome: &TestOutcome,
        page: Option<&dyn PageHandle>,
    ) -> (TestVerdict, Vec<PluginError>) {
        let mut messages = Vec::new();
        let mut failures = Vec::new();
        for idx in self.holding_indices(&Capability::TestHooks) {
            match self
                .run_hook(
                    idx,
                    "on_test_end",
                    self.entries[idx].plugin.on_test_end(
                        test,
                        outcome,
                        page.map(|page| self.guard_page(idx, Scope::Free, page))
                            .as_ref()
                            .map(|guarded| {
                                let handle: &dyn PageHandle = guarded;
                                handle
                            }),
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
    /// The job runner of the plugin called `name`.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] if no plugin has that name or it offers no job runner.
    pub fn job_runner(&self, name: &str) -> Result<&dyn JobRunner> {
        self.entries[self.named_index(name)?]
            .plugin
            .job_runner()
            .ok_or_else(|| PluginError::Config(format!("plugin `{name}` offers no job runner")))
    }

    /// The names of the plugins that offer a task, in run order.
    #[must_use]
    pub fn task_names(&self) -> Vec<&str> {
        self.ordered_indices()
            .iter()
            .filter(|&&idx| self.entries[idx].plugin.task().is_some())
            .map(|&idx| self.entries[idx].plugin.name())
            .collect()
    }
}
