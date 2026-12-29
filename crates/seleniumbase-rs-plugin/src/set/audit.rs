//! Capability audit rows and non-metadata declaration checks.

use crate::capability::{Capability, CapabilitySet, Enforcement, Risk};
use crate::error::{PluginError, Result};
use crate::host::HostInfo;
use crate::metadata::Category;
use crate::network::NetworkInterest;

/// Capability grant and enforcement audit entry returned by [`PluginSet::audit`](super::PluginSet::audit).
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct AuditRow {
    /// The plugin's name.
    pub plugin: String,
    /// Its category, `None` for a legacy plugin.
    pub category: Option<Category>,
    /// Declared capability audited in this row.
    pub capability: Capability,
    /// How dangerous it is.
    pub risk: Risk,
    /// Whether it was granted.
    pub granted: bool,
    /// Whether the host enforces it for a native plugin.
    pub enforcement: Enforcement,
}

impl AuditRow {
    /// Human-readable consent and risk justification for [`Self::capability`].
    #[must_use]
    pub fn consent_summary(&self) -> &'static str {
        self.capability.consent_summary()
    }
}

/// Whether a plugin exposes a runnable task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TaskPresence {
    /// Plugin offers no task.
    None,
    /// Plugin offers a task via [`Plugin::task`](crate::Plugin::task).
    Present,
}

/// Checks what a plugin declares outside its metadata: network interest and
/// a task need the matching capability, granted and offered by the host.
pub(super) fn verify_declarations(
    name: &str,
    interest: &NetworkInterest,
    task: TaskPresence,
    grants: &CapabilitySet,
    host: HostInfo,
) -> Result<()> {
    let mut needs = Vec::new();
    if !interest.observe.is_empty() {
        needs.push((Capability::NetObserve, "its `network()` observes responses"));
    }
    if !interest.rules.is_empty() || !interest.intercept.is_empty() {
        needs.push((
            Capability::NetIntercept,
            "its `network()` declares rules or intercept filters",
        ));
    }
    if task == TaskPresence::Present {
        needs.push((Capability::Task, "it offers a task"));
    }
    for (capability, why) in needs {
        if !host.supports(&capability) {
            return Err(PluginError::Unsupported {
                plugin: name.to_owned(),
                capability: capability.to_string(),
                host: host.name(),
            });
        }
        if !grants.covers(&capability) {
            return Err(crate::error::denied(
                name,
                capability,
                &format!("{why} but it is not granted"),
            ));
        }
    }
    Ok(())
}
