//! Semantic binary toggle shared across shield and Tor configuration types.

use serde::{Deserialize, Serialize};

/// Enables or disables a binary shield protection or runtime check.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(from = "bool", into = "bool")]
#[non_exhaustive]
pub enum Toggle {
    /// Turn the protection or check on.
    #[default]
    Enabled,
    /// Turn the protection or check off.
    Disabled,
}

impl Toggle {
    /// Returns `true` when this toggle is [`Self::Enabled`].
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

impl From<bool> for Toggle {
    fn from(enabled: bool) -> Self {
        if enabled {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }
}

impl From<Toggle> for bool {
    fn from(toggle: Toggle) -> Self {
        toggle.is_enabled()
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for bool {}
    impl Sealed for super::Toggle {}
}

/// Accepts either [`Toggle`] or a `bool` (`true` maps to [`Toggle::Enabled`]).
pub trait IntoToggle: sealed::Sealed {
    /// Converts this value into a [`Toggle`].
    fn into_toggle(self) -> Toggle;
}

impl IntoToggle for Toggle {
    fn into_toggle(self) -> Toggle {
        self
    }
}

impl IntoToggle for bool {
    fn into_toggle(self) -> Toggle {
        Toggle::from(self)
    }
}
