//! Request filters, declarative network rules, and allocation-free URL glob matching.

use std::collections::BTreeMap;

use super::views::{RequestView, ResourceKind};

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

    /// A filter that matches document (page and frame) requests.
    #[must_use]
    pub fn documents() -> Self {
        Self::any().kinds([ResourceKind::Document])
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

/// Whether `text` matches `pattern`, where `*` stands for any run of
/// characters (also none) and `?` for exactly one.
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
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
    use super::{RequestFilter, ResourceKind, glob_match};
    use crate::network::RequestView;

    #[test]
    fn documents_filter_matches_only_document_requests() {
        let filter = RequestFilter::documents();
        assert!(filter.matches(&RequestView::new(
            "https://example.com/",
            "GET",
            ResourceKind::Document,
        )));
        assert!(!filter.matches(&RequestView::new(
            "https://example.com/app.js",
            "GET",
            ResourceKind::Script,
        )));
    }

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
