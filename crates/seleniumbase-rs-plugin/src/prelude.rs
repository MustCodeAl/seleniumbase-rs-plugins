//! Everyday authoring prelude for `seleniumbase-rs-plugin`.
//!
//! Import `seleniumbase_rs_plugin::prelude::*` when writing or assembling plugins.
//! Low-level certificate pinning, origin parsing, and atomic file helpers remain
//! available from the crate root and dedicated submodules.

pub use crate::{
    BrowserFamily, BrowserHandle, Capability, CapabilitySet, Category, ConnectionMode, DisplayMode,
    Engine, LaunchContext, LaunchSettings, Metadata, NavDecision, Navigation, NetRule,
    NetworkInterest, PageHandle, Plugin, PluginError, PluginSet, PluginSetBuilder, QuickPlugin,
    RequestDecision, RequestFilter, RequestView, Requirements, ResourceKind, Result, async_trait,
};
