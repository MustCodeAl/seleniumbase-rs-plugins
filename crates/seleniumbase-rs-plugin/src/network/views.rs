//! Request/response views, synthetic fulfillment payloads, and CDP protocol events.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::handles::{ContextId, PageId};

/// What a request is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ResourceKind {
    /// A page or frame.
    Document,
    /// External or inline CSS stylesheet resource.
    Stylesheet,
    /// Raster or vector image resource.
    Image,
    /// Audio or video.
    Media,
    /// A web font.
    Font,
    /// JavaScript module or classic script resource.
    Script,
    /// An `XMLHttpRequest`.
    Xhr,
    /// A `fetch()` call.
    Fetch,
    /// A WebSocket handshake.
    WebSocket,
    /// Anything else.
    Other,
}

/// Whether a network request is a document navigation or a subresource load.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NavigationKind {
    /// A subresource or non-navigation request (the default).
    #[default]
    Subresource,
    /// A document navigation request.
    Navigation,
}

impl NavigationKind {
    /// Returns `true` when this request is [`Self::Navigation`].
    #[must_use]
    pub const fn is_navigation(self) -> bool {
        matches!(self, Self::Navigation)
    }
}

impl From<bool> for NavigationKind {
    fn from(navigation: bool) -> Self {
        if navigation {
            Self::Navigation
        } else {
            Self::Subresource
        }
    }
}

/// A request, as a plugin sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RequestView {
    /// The address.
    pub url: String,
    /// The HTTP method, such as `GET`.
    pub method: String,
    /// What the request is for.
    pub kind: ResourceKind,
    /// The request headers. Sensitive ones are redacted unless the plugin holds
    /// [`Capability::NetSensitive`](crate::Capability::NetSensitive).
    pub headers: BTreeMap<String, String>,
    /// Whether the request loads a document the page navigates to.
    pub navigation: bool,
    /// The tab that sent it, when the host knows.
    pub page: Option<PageId>,
    /// The context of that tab, when it has one.
    pub context: Option<ContextId>,
}

/// The value that stands in for a header the plugin may not read.
pub const REDACTED: &str = "[redacted]";

const SENSITIVE_HEADERS: [&str; 4] = [
    "cookie",
    "authorization",
    "proxy-authorization",
    "set-cookie",
];

impl RequestView {
    /// A `GET`-style request for `url` of `kind`, with no headers.
    #[must_use]
    pub fn new(url: impl Into<String>, method: impl Into<String>, kind: ResourceKind) -> Self {
        Self {
            url: url.into(),
            method: method.into(),
            kind,
            headers: BTreeMap::new(),
            navigation: false,
            page: None,
            context: None,
        }
    }

    /// Adds a header.
    #[must_use]
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(name.into(), value.into());
        self
    }

    /// Sets whether the request is a document navigation.
    #[must_use]
    pub fn navigation(mut self, navigation: impl Into<NavigationKind>) -> Self {
        self.navigation = navigation.into().is_navigation();
        self
    }

    /// Sets the tab that sent it.
    #[must_use]
    pub fn page(mut self, page: PageId) -> Self {
        self.page = Some(page);
        self
    }

    /// Sets the context of the tab.
    #[must_use]
    pub fn context(mut self, context: ContextId) -> Self {
        self.context = Some(context);
        self
    }

    /// A copy whose sensitive header values read [`REDACTED`].
    #[must_use]
    pub fn redacted(&self) -> Self {
        let mut copy = self.clone();
        for (name, value) in &mut copy.headers {
            if is_sensitive(name) {
                REDACTED.clone_into(value);
            }
        }
        copy
    }

    pub(crate) fn has_sensitive_headers(&self) -> bool {
        self.headers.keys().any(|name| is_sensitive(name))
    }
}

fn is_sensitive(name: &str) -> bool {
    SENSITIVE_HEADERS
        .iter()
        .any(|sensitive| sensitive.eq_ignore_ascii_case(name))
}

/// A synthetic HTTP response returned by a plugin holding
/// [`Capability::NetFulfill`](crate::Capability::NetFulfill).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FulfilledResponse {
    /// HTTP status code (e.g. `200`).
    pub status: u16,
    /// Response headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Response body bytes.
    pub body: Vec<u8>,
}

impl FulfilledResponse {
    /// Creates a synthetic response with `status`, `headers`, and `body`.
    #[must_use]
    pub fn new(status: u16, headers: Vec<(String, String)>, body: Vec<u8>) -> Self {
        Self {
            status,
            headers,
            body,
        }
    }
}

/// What a plugin decides about a request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestDecision {
    /// Let it go.
    Continue,
    /// Fail the request; the message says why.
    Block(String),
    /// Answer the request synthetically without hitting the network.
    Fulfill(FulfilledResponse),
}

/// How a request ended.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// It got a response.
    Ok,
    /// The network failed it.
    Failed,
    /// A plugin or the host blocked it.
    Blocked {
        /// Who blocked it.
        by: String,
    },
}

/// Whether the host already cut a response body to a size limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BodyTruncation {
    /// The complete response body was captured (the default).
    #[default]
    Complete,
    /// The host truncated the response body before delivery.
    Truncated,
}

impl BodyTruncation {
    /// Returns `true` when the body is [`Self::Truncated`].
    #[must_use]
    pub const fn is_truncated(self) -> bool {
        matches!(self, Self::Truncated)
    }
}

impl From<bool> for BodyTruncation {
    fn from(truncated: bool) -> Self {
        if truncated {
            Self::Truncated
        } else {
            Self::Complete
        }
    }
}

/// A response, as a plugin sees it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ResponseView<'a> {
    /// The request it answers.
    pub request: &'a RequestView,
    /// The HTTP status; `0` when there was no response.
    pub status: u16,
    /// The MIME type, such as `text/html`.
    pub mime: &'a str,
    /// The body, only for a plugin that holds [`Capability::NetBodies`](crate::Capability::NetBodies) and an
    /// observe filter with a `max_body`, and cut to that size.
    pub body: Option<&'a [u8]>,
    /// Whether the body was cut.
    pub truncated: bool,
    /// How the request ended.
    pub outcome: Outcome,
}

impl<'a> ResponseView<'a> {
    /// A response with `status` and `mime` type to `request`, with no body.
    #[must_use]
    pub fn new(request: &'a RequestView, status: u16, mime: &'a str) -> Self {
        Self {
            request,
            status,
            mime,
            body: None,
            truncated: false,
            outcome: Outcome::Ok,
        }
    }

    /// Sets the body the host read.
    #[must_use]
    pub fn body(mut self, body: &'a [u8]) -> Self {
        self.body = Some(body);
        self
    }

    /// Marks whether the body was already cut by the host.
    #[must_use]
    pub fn truncated(mut self, truncated: impl Into<BodyTruncation>) -> Self {
        self.truncated = truncated.into().is_truncated();
        self
    }

    /// Sets how the request ended.
    #[must_use]
    pub fn outcome(mut self, outcome: Outcome) -> Self {
        self.outcome = outcome;
        self
    }
}

/// A Chrome DevTools Protocol event, for the plugins that asked for its name in
/// [`Plugin::protocol_events`](crate::Plugin::protocol_events).
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct ProtocolEvent {
    /// The event name, such as `Log.entryAdded`.
    pub method: String,
    /// Its parameters.
    pub params: Value,
}

impl ProtocolEvent {
    /// The event `method` with `params`.
    #[must_use]
    pub fn new(method: impl Into<String>, params: Value) -> Self {
        Self {
            method: method.into(),
            params,
        }
    }
}
