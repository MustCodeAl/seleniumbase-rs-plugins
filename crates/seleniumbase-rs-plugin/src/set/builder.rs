//! [`PluginSet`] factory helpers, run-order resolution, and hook execution runner.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use serde_json::Value;

use crate::capability::Capability;
use crate::error::{PluginError, Result};
use crate::handles::BrowserHandle;
use crate::launch::Requirements;
use crate::metadata::{Category, Phase};
use crate::policy::{order, panic};
use crate::timer::Clock;

use super::core::{PluginSet, TaskContext};
use super::entry::Entry;
use super::task_io::{ArtifactWriter, Prompt, Sink};

impl<'a> TaskContext<'a> {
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

    /// Whether the set has no plugins.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The set for one browser: each plugin that offers
    /// [`Plugin::per_launch`](crate::Plugin::per_launch) is replaced by its fresh instance,
    /// so pooled browsers do not share state. Grants are kept.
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
                        Some(fresh) => {
                            let interest = fresh.network();
                            let budgets = fresh.metadata().budgets;
                            Entry {
                                plugin: fresh,
                                grants: entry.grants.clone(),
                                interest,
                                budgets,
                                legacy_warned: Arc::new(AtomicBool::new(false)),
                            }
                        }
                        None => entry.clone(),
                    }
                })
                .collect(),
        }
    }

    /// The plugins' names, in the order their hooks run.
    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        self.ordered_indices()
            .iter()
            .map(|&idx| self.entries[idx].plugin.name())
            .collect()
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

    /// The entry indices in run order. A set that fails [`check`](Self::check) runs
    /// in insertion order with `RUN_LAST` plugins at the end.
    pub(super) fn ordered_indices(&self) -> &[usize] {
        self.order.get_or_init(|| {
            if let Ok(order) = order::resolve(&self.nodes()) {
                order
            } else {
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
        })
    }

    /// A clock over the timer given to [`PluginSetBuilder::timer`](super::PluginSetBuilder::timer), if any.
    #[must_use]
    pub fn clock(&self) -> Option<Clock> {
        self.timer.clone().map(Clock::new)
    }

    /// Indices of the plugins that hold `needed`, in run order.
    pub(super) fn holding_indices(&self, needed: &Capability) -> Vec<usize> {
        self.ordered_indices()
            .iter()
            .copied()
            .filter(|&idx| self.entries[idx].grants.covers(needed))
            .collect()
    }

    /// Runs one hook of the plugin at `index` and names the plugin in its error.
    pub(super) async fn run_hook<T>(
        &self,
        index: usize,
        hook: &'static str,
        call: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        let entry = &self.entries[index];
        if !self.strict
            && !entry.plugin.metadata().is_declared()
            && !entry.legacy_warned.swap(true, Ordering::Relaxed)
        {
            let plugin = entry.plugin.name();
            tracing::warn!(
                plugin,
                "plugin `{plugin}` uses deprecated Metadata::legacy(); declare Metadata::new(Category::...) and capabilities instead"
            );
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
