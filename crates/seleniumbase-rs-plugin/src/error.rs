//! Core plugin error types and capability-denial helper.

use std::fmt;
use std::time::Duration;

/// The result of a hook.
pub type Result<T> = std::result::Result<T, PluginError>;

/// Why a plugin, or the set, refused to go on.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PluginError {
    /// Two plugins in a set have the same name.
    #[error("a plugin named `{0}` is already in the set")]
    DuplicateName(String),
    /// A plugin needs another one that is not in the set.
    #[error(
        "plugin `{plugin}` needs plugin `{missing}`: add the crate that provides it to the set"
    )]
    MissingDependency {
        /// The plugin that has the dependency.
        plugin: String,
        /// The name of the plugin it needs.
        missing: String,
    },
    /// A plugin cannot run with this browser or launch.
    #[error("plugin `{plugin}` cannot run here: {reason}")]
    Requirement {
        /// The plugin that refused.
        plugin: String,
        /// What it needs that is missing.
        reason: String,
    },
    /// A hook failed.
    #[error("plugin `{plugin}` failed in `{hook}`: {message}")]
    Hook {
        /// The plugin whose hook failed.
        plugin: String,
        /// The hook, such as `on_page_created`.
        hook: &'static str,
        /// What went wrong.
        message: String,
    },
    /// The plugins' ordering edges contain a cycle.
    #[error("these plugins wait for each other: {}", .0.join(", "))]
    Cycle(Vec<String>),
    /// Two plugins that cannot be combined are in the set.
    #[error("plugin `{a}` cannot be combined with plugin `{b}`")]
    Conflict {
        /// The plugin that declares the conflict.
        a: String,
        /// The plugin it conflicts with.
        b: String,
    },
    /// A sealed launch field was changed to a different value.
    #[error("plugin `{b}` cannot change `{field}`, which plugin `{a}` sealed")]
    Sealed {
        /// The sealed field.
        field: &'static str,
        /// The plugin that sealed it.
        a: String,
        /// The plugin that tried to change it.
        b: String,
    },
    /// The host cannot provide a capability the plugin needs.
    #[error("plugin `{plugin}` needs `{capability}`, which {host} does not support")]
    Unsupported {
        /// Name of the plugin that requested the missing capability.
        plugin: String,
        /// Missing capability identifier required by the plugin.
        capability: String,
        /// Host implementation name (`cdp` or `webdriver`) lacking support.
        host: &'static str,
    },
    /// A capability was used without being granted, or a rule about launch
    /// settings was broken.
    #[error("plugin `{plugin}` is not allowed to use `{capability}`: {reason}")]
    Capability {
        /// Name of the plugin whose call or setting change was denied.
        plugin: String,
        /// Required capability or protected setting name.
        capability: String,
        /// Why the guard refused it.
        reason: String,
    },
    /// A strict set refuses a plugin that declares no metadata.
    #[error("plugin `{0}` declares no metadata, which a strict set requires")]
    Undeclared(String),
    /// Wrong plugin name or options.
    #[error("plugin configuration: {0}")]
    Config(String),
    /// Any other failure, with a message for the user.
    #[error("{0}")]
    Other(String),
    /// Wrong plugin name or options, preserving the underlying error source.
    #[error("plugin configuration: {message}")]
    ConfigSource {
        /// What failed in the plugin configuration.
        message: String,
        /// The underlying parser or validation error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// Any other failure with context and a preserved underlying error.
    #[error("{message}")]
    Cause {
        /// What failed.
        message: String,
        /// The underlying error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// A plugin cancelled a navigation the program asked for.
    #[error("navigation to {url} cancelled by plugin {plugin}: {reason}")]
    NavigationCancelled {
        /// The plugin that cancelled it.
        plugin: String,
        /// The address the program asked for (after earlier plugins' redirects).
        url: String,
        /// The reason the plugin gave.
        reason: String,
    },
    /// The browser handle or the host does not offer what the plugin asked for.
    #[error("`{0}` is not supported here")]
    NotSupported(String),
    /// A time limit ran out.
    #[error("timed out after {0:?}")]
    Timeout(Duration),
    /// A hook panicked. The set caught the panic, so the host goes on; the
    /// panic message went to the process's panic hook.
    #[error("plugin `{plugin}` panicked in `{hook}`")]
    Panicked {
        /// The plugin whose hook panicked.
        plugin: String,
        /// The hook, such as `on_request`.
        hook: &'static str,
    },
    /// A plugin used a handle in a way that would run the hooks it is in
    /// again, such as navigating inside `before_navigate`.
    #[error(
        "plugin `{plugin}` called `{operation}` inside `{hook}`, which would run its hooks again"
    )]
    Reentrant {
        /// Name of the plugin attempting a re-entrant handle operation.
        plugin: String,
        /// Handle operation invoked re-entrantly, such as `navigate`.
        operation: &'static str,
        /// Hook currently executing when the re-entrant call happened.
        hook: &'static str,
    },
}

impl PluginError {
    /// The error for an operation `what` that a handle or the host does not
    /// offer. The new handle methods return it by default.
    pub fn unsupported(what: impl Into<String>) -> Self {
        Self::NotSupported(what.into())
    }

    /// A failure described by `message`, for a plugin to return from a hook.
    pub fn other(message: impl Into<String>) -> Self {
        Self::Other(message.into())
    }

    /// Configuration failure preserving an underlying `source` error while displaying `context: source`.
    pub fn config_source(
        context: impl std::fmt::Display,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::ConfigSource {
            message: format!("{context}: {source}"),
            source: Box::new(source),
        }
    }

    /// Configuration failure preserving `source` with a caller-supplied display message.
    pub(crate) fn config_exact_source(
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::ConfigSource {
            message: message.into(),
            source: Box::new(source),
        }
    }

    /// Failure with `context` and a preserved underlying `source` error.
    pub fn with_source(
        context: impl std::fmt::Display,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::Cause {
            message: format!("{context}: {source}"),
            source: Box::new(source),
        }
    }

    /// Failure wrapping an underlying `source` error directly.
    pub fn from_source(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Cause {
            message: source.to_string(),
            source: Box::new(source),
        }
    }

    /// Returns whether this error is a configuration failure ([`Self::Config`] or [`Self::ConfigSource`]).
    #[must_use]
    pub fn is_config(&self) -> bool {
        matches!(self, Self::Config(_) | Self::ConfigSource { .. })
    }

    /// Returns the configuration error detail when this is [`Self::Config`] or [`Self::ConfigSource`].
    #[must_use]
    pub fn config_message(&self) -> Option<&str> {
        match self {
            Self::Config(message) | Self::ConfigSource { message, .. } => Some(message),
            _ => None,
        }
    }

    /// Returns whether this error is an unclassified failure ([`Self::Other`] or [`Self::Cause`]).
    #[must_use]
    pub fn is_other(&self) -> bool {
        matches!(self, Self::Other(_) | Self::Cause { .. })
    }

    /// Returns the failure detail when this is [`Self::Other`] or [`Self::Cause`].
    #[must_use]
    pub fn other_message(&self) -> Option<&str> {
        match self {
            Self::Other(message) | Self::Cause { message, .. } => Some(message),
            _ => None,
        }
    }
}

pub(crate) fn denied(plugin: &str, what: impl fmt::Display, reason: &str) -> PluginError {
    PluginError::Capability {
        plugin: plugin.to_owned(),
        capability: what.to_string(),
        reason: reason.to_owned(),
    }
}
