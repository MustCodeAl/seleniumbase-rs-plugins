//! Set validation, capability auditing, browser/page lifecycle, input, and challenge hooks on [`PluginSet`].

use std::sync::atomic::Ordering;

use crate::capability::RuntimeKind;
use crate::error::{PluginError, Result};
use crate::guard::handles::Scope;
use crate::handles::{BrowserFamily, BrowserHandle, PageHandle};
use crate::host::HostInfo;
use crate::launch::{
    CaptchaOutcome, CaptchaSignal, HumanInputRequest, LaunchContext, LaunchSettings, Package,
    Requirements,
};
use crate::policy::order;

use super::audit::{self, AuditRow};
use super::builder::in_hook;
use super::core::PluginSet;
use super::verify;

impl PluginSet {
    /// Checks every plugin against the browser about to start on a host that
    /// supports everything ([`HostInfo::cdp`]).
    ///
    /// # Errors
    ///
    /// See [`check_with`](Self::check_with).
    pub fn check(&self, context: &LaunchContext) -> Result<()> {
        self.check_with(context, &HostInfo::cdp())
    }

    /// Checks run order, plugin requirements, packages, strict declarations, host support,
    /// and required capability grants.
    ///
    /// # Errors
    ///
    /// The first [`PluginError`] found; nothing has started.
    pub fn check_with(&self, context: &LaunchContext, host: &HostInfo) -> Result<()> {
        order::resolve(&self.nodes())?;
        for &idx in self.ordered_indices() {
            let entry = &self.entries[idx];
            let plugin = &entry.plugin;
            let name = plugin.name();
            let meta = plugin.metadata();
            if !meta.is_declared() {
                if self.strict {
                    return Err(PluginError::Undeclared(name.to_owned()));
                }
                if !entry.legacy_warned.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        plugin = name,
                        "plugin `{name}` uses deprecated Metadata::legacy(); declare Metadata::new(Category::...) and capabilities instead"
                    );
                }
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
                if plugin.task().is_some() {
                    audit::TaskPresence::Present
                } else {
                    audit::TaskPresence::None
                },
                &entry.grants,
                *host,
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

    /// One row for every capability each plugin requires or optionally uses.
    #[must_use]
    pub fn audit(&self) -> Vec<AuditRow> {
        let mut rows = Vec::new();
        for &idx in self.ordered_indices() {
            let entry = &self.entries[idx];
            let meta = entry.plugin.metadata();
            for capability in meta.capabilities.union(&meta.optional).iter() {
                rows.push(AuditRow {
                    plugin: entry.plugin.name().to_owned(),
                    category: meta.category,
                    capability: capability.clone(),
                    risk: capability.risk(),
                    granted: entry.grants.covers(capability),
                    enforcement: capability.enforcement(RuntimeKind::Native),
                });
            }
        }
        rows
    }

    /// Lets every plugin change start-up settings in order, enforcing capabilities and seals.
    ///
    /// # Errors
    ///
    /// The first hook error, as [`PluginError::Hook`], or [`PluginError::Capability`] / [`PluginError::Sealed`].
    pub async fn before_launch(&self, launch: &mut LaunchSettings) -> Result<()> {
        let mut sealed: Vec<(&'static str, String, String)> = Vec::new();
        for &idx in self.ordered_indices() {
            let entry = &self.entries[idx];
            let before = launch.clone();
            self.run_hook(idx, "before_launch", entry.plugin.before_launch(launch))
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
        for &idx in self.ordered_indices() {
            self.run_hook(
                idx,
                "on_browser",
                self.entries[idx]
                    .plugin
                    .on_browser(&self.guard_browser(idx, Scope::Free, browser)),
            )
            .await?;
        }
        Ok(())
    }

    /// Adds every plugin's packages to a new tab and calls
    /// [`Plugin::on_page_created`](crate::Plugin::on_page_created).
    ///
    /// # Errors
    ///
    /// The first error, as [`PluginError::Hook`].
    pub async fn on_page_created(&self, page: &dyn PageHandle) -> Result<()> {
        for &idx in self.ordered_indices() {
            let plugin = &self.entries[idx].plugin;
            for script in plugin.packages().iter().filter_map(Package::init_script) {
                page.add_init_script(&script)
                    .await
                    .map_err(|error| in_hook(plugin.name(), "packages", error))?;
            }
            self.run_hook(
                idx,
                "on_page_created",
                plugin.on_page_created(&self.guard_page(idx, Scope::Hook("on_page_created"), page)),
            )
            .await?;
        }
        Ok(())
    }

    /// Tells every plugin the browser is about to close.
    pub async fn on_close(&self) -> Vec<PluginError> {
        let mut failures = Vec::new();
        for &idx in self.ordered_indices() {
            if let Err(error) = self
                .run_hook(idx, "on_close", self.entries[idx].plugin.on_close())
                .await
            {
                failures.push(error);
            }
        }
        failures
    }

    /// Runs [`Plugin::before_human_input`](crate::Plugin::before_human_input) on every plugin.
    ///
    /// # Errors
    ///
    /// The first hook error, as [`PluginError::Hook`].
    pub async fn before_human_input(
        &self,
        page: &dyn PageHandle,
        input: &HumanInputRequest,
    ) -> Result<()> {
        for &idx in self.ordered_indices() {
            self.run_hook(
                idx,
                "before_human_input",
                self.entries[idx].plugin.before_human_input(
                    &self.guard_page(idx, Scope::Hook("before_human_input"), page),
                    input,
                ),
            )
            .await?;
        }
        Ok(())
    }

    /// Runs [`Plugin::on_captcha_detected`](crate::Plugin::on_captcha_detected) until one handles it.
    ///
    /// # Errors
    ///
    /// The first hook error, as [`PluginError::Hook`].
    pub async fn on_captcha_detected(
        &self,
        page: &dyn PageHandle,
        signal: &CaptchaSignal,
    ) -> Result<CaptchaOutcome> {
        for &idx in self.ordered_indices() {
            let outcome = self
                .run_hook(
                    idx,
                    "on_captcha_detected",
                    self.entries[idx].plugin.on_captcha_detected(
                        &self.guard_page(idx, Scope::Hook("on_captcha_detected"), page),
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

    /// Tells every plugin the browser is about to close while it still answers commands.
    pub async fn before_close(&self, browser: &dyn BrowserHandle) -> Vec<PluginError> {
        let mut failures = Vec::new();
        for &idx in self.ordered_indices() {
            if let Err(error) = self
                .run_hook(
                    idx,
                    "before_close",
                    self.entries[idx].plugin.before_close(&self.guard_browser(
                        idx,
                        Scope::Free,
                        browser,
                    )),
                )
                .await
            {
                failures.push(error);
            }
        }
        failures
    }
}
