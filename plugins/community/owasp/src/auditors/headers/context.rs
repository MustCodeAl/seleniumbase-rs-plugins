//! HTTP header audit context and semantic classification enums.

/// Classifies an HTTP response as a document navigation or a subresource fetch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ResourceRole {
    /// Top-level or frame document navigation.
    Document,
    /// Subresource request (script, stylesheet, API/XHR, media).
    #[default]
    Subresource,
}

impl ResourceRole {
    /// Returns `true` when this role is [`Self::Document`].
    #[must_use]
    pub const fn is_document(self) -> bool {
        matches!(self, Self::Document)
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for bool {}
    impl Sealed for super::ResourceRole {}
}

/// Accepts either [`ResourceRole`] or a `bool` (`true` maps to [`ResourceRole::Document`]).
pub trait IntoResourceRole: sealed::Sealed {
    /// Converts this value into a [`ResourceRole`].
    fn into_resource_role(self) -> ResourceRole;
}

impl IntoResourceRole for ResourceRole {
    fn into_resource_role(self) -> ResourceRole {
        self
    }
}

impl IntoResourceRole for bool {
    fn into_resource_role(self) -> ResourceRole {
        if self {
            ResourceRole::Document
        } else {
            ResourceRole::Subresource
        }
    }
}

/// Transport protocol scheme classified from a normalized lowercase URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TransportScheme {
    Https,
    CleartextHttp,
    Other,
}

impl TransportScheme {
    pub(super) fn from_url_lower(url_lower: &str) -> Self {
        if url_lower.starts_with("https://") {
            Self::Https
        } else if url_lower.starts_with("http://") {
            Self::CleartextHttp
        } else {
            Self::Other
        }
    }
}

/// Distinguishes HTML document responses from non-HTML payloads for document-scoped headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ContentKind {
    HtmlDocument,
    NonHtml,
}

impl ContentKind {
    pub(super) fn classify(ctx: &HeaderAuditContext<'_>) -> Self {
        if ctx.is_document || ctx.mime.to_ascii_lowercase().contains("html") {
            Self::HtmlDocument
        } else {
            Self::NonHtml
        }
    }
}

/// Records whether an enforcing CSP header declared a `frame-ancestors` directive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FrameAncestorsPolicy {
    Present,
    Absent,
}

/// Context passed into the HTTP header auditor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct HeaderAuditContext<'a> {
    /// Target URL of the HTTP response.
    pub url: &'a str,
    /// HTTP response status code (`0` if blocked/failed before receiving a response).
    pub status: u16,
    /// Response MIME type (for example `text/html`, `application/json`).
    pub mime: &'a str,
    /// Whether this resource is a top-level/frame document navigation.
    pub is_document: bool,
    /// Header pairs `(name, value)` preserving multi-value headers such as `Set-Cookie` and `CSP`.
    pub headers: &'a [(String, String)],
    /// Optional request `Origin` header for reflected-CORS correlation.
    pub request_origin: Option<&'a str>,
}

impl<'a> HeaderAuditContext<'a> {
    /// Creates a new header audit context for an HTTP response.
    #[must_use]
    pub const fn new(
        url: &'a str,
        status: u16,
        mime: &'a str,
        headers: &'a [(String, String)],
    ) -> Self {
        Self {
            url,
            status,
            mime,
            is_document: false,
            headers,
            request_origin: None,
        }
    }

    /// Marks whether the response is a top-level/frame document navigation.
    ///
    /// Accepts either [`ResourceRole`] or a `bool` (`true` maps to [`ResourceRole::Document`]).
    #[must_use]
    pub fn document(mut self, role: impl IntoResourceRole) -> Self {
        self.is_document = role.into_resource_role().is_document();
        self
    }

    /// Supplies the request `Origin` header for reflected-CORS correlation.
    #[must_use]
    pub const fn request_origin(mut self, origin: Option<&'a str>) -> Self {
        self.request_origin = origin;
        self
    }
}
