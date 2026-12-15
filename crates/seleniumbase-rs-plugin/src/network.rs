//! Network hooks: what a plugin declares about requests, and the views it gets.
//!
//! The host owns interception. A plugin states what it cares about in
//! [`Plugin::network`](crate::Plugin::network) as a [`NetworkInterest`]:
//!
//! - `rules` are run by the host and the plugin is never called: block a URL,
//!   or add request headers. They are the cheap way and the only way a plugin
//!   written without code can use.
//! - `observe` filters name the responses [`Plugin::on_response`](crate::Plugin::on_response)
//!   sees. It never changes anything.
//! - `intercept` filters name the requests [`Plugin::on_request`](crate::Plugin::on_request)
//!   may block.
//!
//! The host asks [`PluginSet::interest`] which requests to pause at all, so
//! Chrome stops only the matching ones. What a plugin may declare follows its
//! capabilities: rules and intercept filters need [`Capability::NetIntercept`](crate::Capability::NetIntercept),
//! observe filters [`Capability::NetObserve`](crate::Capability::NetObserve), response bodies
//! [`Capability::NetBodies`](crate::Capability::NetBodies), and `Cookie`, `Authorization`,
//! `Proxy-Authorization` and `Set-Cookie` headers [`Capability::NetSensitive`](crate::Capability::NetSensitive);
//! without it their values read `[redacted]`.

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

/// Which requests a rule or a hook is for. A filter that says nothing matches
/// every request; each field that is set narrows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RequestFilter {
    /// A glob over the whole URL: `*` matches any run of characters and `?`
    /// one character. `None` matches every URL.
    pub url: Option<String>,
    /// The kinds of resource; empty matches every kind.
    pub kinds: Vec<ResourceKind>,
    /// The HTTP methods, compared without regard to case; empty matches all.
    pub methods: Vec<String>,
    /// For `observe` filters: the most response-body bytes the plugin wants.
    /// `None` means no body. It only matters to plugins that hold
    /// [`Capability::NetBodies`](crate::Capability::NetBodies).
    pub max_body: Option<usize>,
}

impl RequestFilter {
    /// A filter that matches every request.
    #[must_use]
    pub fn any() -> Self {
        Self::default()
    }

    /// Narrows the filter to URLs that match `glob`.
    #[must_use]
    pub fn url(mut self, glob: impl Into<String>) -> Self {
        self.url = Some(glob.into());
        self
    }

    /// Narrows the filter to these kinds of resource.
    #[must_use]
    pub fn kinds(mut self, kinds: impl IntoIterator<Item = ResourceKind>) -> Self {
        self.kinds = kinds.into_iter().collect();
        self
    }

    /// Narrows the filter to these HTTP methods.
    #[must_use]
    pub fn methods<I, S>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.methods = methods.into_iter().map(Into::into).collect();
        self
    }

    /// Asks for up to `bytes` of each response body.
    #[must_use]
    pub fn max_body(mut self, bytes: usize) -> Self {
        self.max_body = Some(bytes);
        self
    }

    /// Whether `request` is one the filter selects.
    #[must_use]
    pub fn matches(&self, request: &RequestView) -> bool {
        (self.kinds.is_empty() || self.kinds.contains(&request.kind))
            && (self.methods.is_empty()
                || self
                    .methods
                    .iter()
                    .any(|method| method.eq_ignore_ascii_case(&request.method)))
            && self
                .url
                .as_deref()
                .is_none_or(|glob| glob_match(glob, &request.url))
    }
}

/// What the host does with a request a rule matches.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuleAction {
    /// Fail the request.
    Block,
    /// Add these headers to the request.
    SetHeaders(BTreeMap<String, String>),
}

/// A rule the host runs without calling the plugin.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetRule {
    /// The requests it applies to.
    pub filter: RequestFilter,
    /// What to do with them.
    pub action: RuleAction,
}

impl NetRule {
    /// A rule that blocks the requests `filter` selects.
    #[must_use]
    pub fn block(filter: RequestFilter) -> Self {
        Self {
            filter,
            action: RuleAction::Block,
        }
    }

    /// A rule that adds `headers` to the requests `filter` selects.
    #[must_use]
    pub fn set_headers<I, K, V>(filter: RequestFilter, headers: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self {
            filter,
            action: RuleAction::SetHeaders(
                headers
                    .into_iter()
                    .map(|(k, v)| (k.into(), v.into()))
                    .collect(),
            ),
        }
    }
}

/// What a plugin wants to know about the network.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetworkInterest {
    /// Rules the host runs; the plugin is never called for them.
    pub rules: Vec<NetRule>,
    /// Requests whose responses go to [`Plugin::on_response`](crate::Plugin::on_response).
    pub observe: Vec<RequestFilter>,
    /// Requests that go to [`Plugin::on_request`](crate::Plugin::on_request).
    pub intercept: Vec<RequestFilter>,
}

impl NetworkInterest {
    /// No interest in the network. This is the default.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Whether nothing is declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.observe.is_empty() && self.intercept.is_empty()
    }

    /// Adds a rule.
    #[must_use]
    pub fn rule(mut self, rule: NetRule) -> Self {
        self.rules.push(rule);
        self
    }

    /// Adds a filter for the responses to observe.
    #[must_use]
    pub fn observe(mut self, filter: RequestFilter) -> Self {
        self.observe.push(filter);
        self
    }

    /// Adds a filter for the requests to intercept.
    #[must_use]
    pub fn intercept(mut self, filter: RequestFilter) -> Self {
        self.intercept.push(filter);
        self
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

    /// Marks the request as a navigation.
    #[must_use]
    pub fn navigation(mut self, navigation: bool) -> Self {
        self.navigation = navigation;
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

/// What a plugin decides about a request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestDecision {
    /// Let it go.
    Continue,
    /// Fail the request; the message says why.
    Block(String),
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

    /// Marks the body as already cut by the host.
    #[must_use]
    pub fn truncated(mut self, truncated: bool) -> Self {
        self.truncated = truncated;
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

/// Whether `text` matches `pattern`, where `*` stands for any run of
/// characters (also none) and `?` for exactly one.
pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        glob_match_ascii(pattern.as_bytes(), text.as_bytes())
    } else {
        glob_match_utf8(pattern, text)
    }
}

fn glob_match_ascii(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pat_idx, mut text_idx) = (0, 0);
    let mut star: Option<usize> = None;
    let mut mark = 0;
    while text_idx < text.len() {
        if pat_idx < pattern.len()
            && (pattern[pat_idx] == b'?' || pattern[pat_idx] == text[text_idx])
        {
            pat_idx += 1;
            text_idx += 1;
        } else if pat_idx < pattern.len() && pattern[pat_idx] == b'*' {
            star = Some(pat_idx);
            mark = text_idx;
            pat_idx += 1;
        } else if let Some(star_idx) = star {
            pat_idx = star_idx + 1;
            mark += 1;
            text_idx = mark;
        } else {
            return false;
        }
    }
    pattern[pat_idx..].iter().all(|byte| *byte == b'*')
}

fn glob_match_utf8(pattern: &str, text: &str) -> bool {
    let (mut pat_idx, mut text_idx) = (0, 0);
    let mut star: Option<usize> = None;
    let mut mark = 0;
    while text_idx < text.len() {
        let Some(text_char) = text[text_idx..].chars().next() else {
            break;
        };
        let pat_char = pattern[pat_idx..].chars().next();
        if let Some(expected_char) = pat_char
            && (expected_char == '?' || expected_char == text_char)
        {
            pat_idx += expected_char.len_utf8();
            text_idx += text_char.len_utf8();
        } else if pat_char == Some('*') {
            star = Some(pat_idx);
            mark = text_idx;
            pat_idx += 1;
        } else if let Some(star_idx) = star {
            pat_idx = star_idx + 1;
            let Some(mark_char) = text[mark..].chars().next() else {
                return false;
            };
            mark += mark_char.len_utf8();
            text_idx = mark;
        } else {
            return false;
        }
    }
    pattern[pat_idx..].bytes().all(|byte| byte == b'*')
}

#[cfg(test)]
mod tests {
    use super::glob_match;

    #[test]
    fn globs_match_stars_and_question_marks() {
        for (pattern, text, expected) in [
            ("*", "", true),
            ("*", "https://a.test/x", true),
            ("https://a.test/*", "https://a.test/x/y", true),
            ("https://a.test/*", "https://b.test/x", false),
            ("*.png", "https://a.test/i.png", true),
            ("*.png", "https://a.test/i.png?x=1", false),
            ("*.png*", "https://a.test/i.png?x=1", true),
            ("a?c", "abc", true),
            ("a?c", "ac", false),
            ("a*b*c", "aXbYbZc", true),
            ("a*b*c", "aXbYbZ", false),
            ("", "", true),
            ("", "a", false),
            ("**", "a", true),
            ("a?c", "aéc", true),
            ("a?c", "aé c", false),
            ("é*ü", "é😀xü", true),
            ("*é", "éé", true),
            ("é?ü", "éü", false),
        ] {
            assert_eq!(glob_match(pattern, text), expected, "{pattern} vs {text}");
        }
    }
}
