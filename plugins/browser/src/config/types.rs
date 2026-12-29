//! Semantic browser targets, proxy rotation modes, and boolean toggles for [`SessionConfig`](super::SessionConfig).

use serde::{Deserialize, Serialize};

/// Browser family targeted by a [`BrowserSession`](crate::BrowserSession) plugin.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum TargetBrowser {
    /// Chromium-family browsers (Chrome, Chromium, Edge, Brave, Opera, Vivaldi, Comet).
    #[default]
    #[serde(
        alias = "chrome",
        alias = "edge",
        alias = "brave",
        alias = "opera",
        alias = "vivaldi"
    )]
    Chromium,
    /// Mozilla Firefox (WebDriver / WebDriver BiDi).
    Firefox,
    /// Apple Safari (`safaridriver`).
    Safari,
}

impl TargetBrowser {
    /// Whether this target uses Chromium-specific switches and CDP task hooks.
    #[must_use]
    pub const fn is_chromium(self) -> bool {
        matches!(self, Self::Chromium)
    }
}

/// How exit proxies rotate across browser launches and isolated contexts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum RotationMode {
    /// Keep one sticky proxy per named container until rotated explicitly.
    #[default]
    Sticky,
    /// Advance to the next proxy on every launch and every new browser context.
    RoundRobin,
    /// Keep the launch proxy for the default context and rotate on each new isolated context.
    PerContext,
}

/// Whether [`BrowserSession`](crate::BrowserSession) saves container state on `before_close`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SaveOnClose {
    /// Do not save container state automatically on close.
    #[default]
    Disabled,
    /// Save cookies, storage, tabs, and identity before the browser closes.
    Enabled,
}

impl SaveOnClose {
    /// Returns `true` when [`Self::Enabled`].
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

/// Whether [`BrowserSession`](crate::BrowserSession) reopens saved HTTP(S) tabs on launch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RestoreTabs {
    /// Skip reopening saved tabs.
    Disabled,
    /// Reopen saved non-blank HTTP(S) tabs when restoring a container.
    #[default]
    Enabled,
}

impl RestoreTabs {
    /// Returns `true` when [`Self::Enabled`].
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

/// Whether `sbrs plugin run browser` opens a headed browser for manual sign-in capture.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum InteractiveMode {
    /// Run declarative flow steps rather than interactive capture.
    #[default]
    Disabled,
    /// Pause in a headed browser so a human can sign in before saving state.
    Enabled,
}

impl InteractiveMode {
    /// Returns `true` when [`Self::Enabled`].
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for bool {}
    impl Sealed for super::SaveOnClose {}
    impl Sealed for super::RestoreTabs {}
    impl Sealed for super::InteractiveMode {}
}

/// Accepts either [`SaveOnClose`] or a `bool` (`true` maps to [`SaveOnClose::Enabled`]).
pub trait IntoSaveOnClose: sealed::Sealed {
    /// Converts this value into [`SaveOnClose`].
    fn into_save_on_close(self) -> SaveOnClose;
}

impl IntoSaveOnClose for SaveOnClose {
    fn into_save_on_close(self) -> SaveOnClose {
        self
    }
}

impl IntoSaveOnClose for bool {
    fn into_save_on_close(self) -> SaveOnClose {
        if self {
            SaveOnClose::Enabled
        } else {
            SaveOnClose::Disabled
        }
    }
}

/// Accepts either [`RestoreTabs`] or a `bool` (`true` maps to [`RestoreTabs::Enabled`]).
pub trait IntoRestoreTabs: sealed::Sealed {
    /// Converts this value into [`RestoreTabs`].
    fn into_restore_tabs(self) -> RestoreTabs;
}

impl IntoRestoreTabs for RestoreTabs {
    fn into_restore_tabs(self) -> RestoreTabs {
        self
    }
}

impl IntoRestoreTabs for bool {
    fn into_restore_tabs(self) -> RestoreTabs {
        if self {
            RestoreTabs::Enabled
        } else {
            RestoreTabs::Disabled
        }
    }
}

/// Accepts either [`InteractiveMode`] or a `bool` (`true` maps to [`InteractiveMode::Enabled`]).
pub trait IntoInteractiveMode: sealed::Sealed {
    /// Converts this value into [`InteractiveMode`].
    fn into_interactive_mode(self) -> InteractiveMode;
}

impl IntoInteractiveMode for InteractiveMode {
    fn into_interactive_mode(self) -> InteractiveMode {
        self
    }
}

impl IntoInteractiveMode for bool {
    fn into_interactive_mode(self) -> InteractiveMode {
        if self {
            InteractiveMode::Enabled
        } else {
            InteractiveMode::Disabled
        }
    }
}
