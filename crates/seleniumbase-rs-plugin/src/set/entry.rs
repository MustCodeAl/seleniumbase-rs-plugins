//! Generic plugin slot record and default capability grant resolution.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use crate::capability::CapabilitySet;
use crate::metadata::{Budgets, Metadata};
use crate::network::NetworkInterest;

/// Plain data record storing one plugin slot inside [`super::PluginSet`].
pub(super) struct Entry<P: ?Sized> {
    pub(super) plugin: Arc<P>,
    pub(super) grants: CapabilitySet,
    pub(super) interest: NetworkInterest,
    pub(super) budgets: Budgets,
    pub(super) legacy_warned: Arc<AtomicBool>,
}

impl<P: ?Sized> Entry<P> {
    pub(super) fn new(
        plugin: Arc<P>,
        grants: CapabilitySet,
        interest: NetworkInterest,
        budgets: Budgets,
    ) -> Self {
        Self {
            plugin,
            grants,
            interest,
            budgets,
            legacy_warned: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl<P: ?Sized> Clone for Entry<P> {
    fn clone(&self) -> Self {
        Self {
            plugin: Arc::clone(&self.plugin),
            grants: self.grants.clone(),
            interest: self.interest.clone(),
            budgets: self.budgets,
            legacy_warned: Arc::clone(&self.legacy_warned),
        }
    }
}

/// The grants a plugin gets from `with`: what it declares, except Critical capabilities.
/// A plugin that declares nothing gets the legacy set.
pub(super) fn default_grants(meta: &Metadata) -> CapabilitySet {
    if meta.is_declared() {
        meta.capabilities.union(&meta.optional).without_critical()
    } else {
        CapabilitySet::legacy()
    }
}
