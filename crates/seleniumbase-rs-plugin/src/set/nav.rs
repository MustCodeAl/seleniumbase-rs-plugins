//! Navigation hooks: a plugin may cancel or redirect a navigation the program
//! starts, and learns how it ended.
//!
//! [`Plugin::before_navigate`](crate::Plugin::before_navigate) covers only
//! navigation the program asks for (`Page::goto`, the MCP `navigate` tool).
//! Navigation the page starts itself, such as a link click or a script, shows
//! up in [`Plugin::on_request`](crate::Plugin::on_request) with
//! [`RequestView::navigation`](crate::RequestView::navigation) set.

/// The most redirects plugins may apply to one navigation.
pub const MAX_REDIRECTS: usize = 5;

const HTTP_CLIENT_ERROR_MIN: u16 = 400;

/// Who started a navigation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NavOrigin {
    /// The program, through the library or the command line.
    Program,
    /// An MCP client.
    Mcp,
}

/// A navigation about to start.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Navigation {
    /// The address to open.
    pub url: String,
    /// Who asked for it.
    pub origin: NavOrigin,
}

impl Navigation {
    /// A navigation to `url` asked for by `origin`.
    #[must_use]
    pub fn new(url: impl Into<String>, origin: NavOrigin) -> Self {
        Self {
            url: url.into(),
            origin,
        }
    }

    /// A navigation to `url` asked for by the program.
    #[must_use]
    pub fn program(url: impl Into<String>) -> Self {
        Self::new(url, NavOrigin::Program)
    }
}

/// What a plugin decides about a navigation.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NavDecision {
    /// Go on.
    Continue,
    /// Open this address instead. Only `http`, `https`, `about:blank` and
    /// `data:` addresses are accepted, and the plugin needs
    /// [`Capability::PageNavigate`](crate::Capability::PageNavigate).
    Redirect(String),
    /// Do not navigate; the message says why and reaches the caller.
    Cancel(String),
}

/// How a navigation ended.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NavOutcome {
    /// The address that was opened.
    pub url: String,
    /// The HTTP status of the document, when the host knows it.
    pub status: Option<u16>,
    /// Why the navigation failed, such as `net::ERR_NAME_NOT_RESOLVED`.
    pub error: Option<String>,
}

impl NavOutcome {
    /// A navigation to `url` that ended without an error and with no status.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            status: None,
            error: None,
        }
    }

    /// Sets the HTTP status.
    #[must_use]
    pub fn status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }

    /// Marks the navigation as failed.
    #[must_use]
    pub fn failed(mut self, error: impl Into<String>) -> Self {
        self.error = Some(error.into());
        self
    }

    /// Whether the page loaded: no error, and a status below 400 when known.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.error.is_none()
            && self
                .status
                .is_none_or(|status| status < HTTP_CLIENT_ERROR_MIN)
    }
}

/// Whether a plugin may send a navigation to `url`.
pub(crate) fn redirect_allowed(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower == "about:blank"
        || lower.starts_with("data:")
}
