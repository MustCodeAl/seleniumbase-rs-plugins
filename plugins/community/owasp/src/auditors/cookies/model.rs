//! Cookie models, `Set-Cookie` RFC 6265 parser, and session-name heuristics.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{OwaspError, Result};
use crate::types::url_host;

const SESSION_COOKIE_HINTS: &[&str] = &[
    "session",
    "sess",
    "sid",
    "jsessionid",
    "phpsessid",
    "asp.net_sessionid",
    "aspsessionid",
    "connect.sid",
    "auth",
    "token",
    "jwt",
    "access_token",
    "refresh_token",
    "id_token",
    "remember",
];

const CSRF_COOKIE_HINTS: &[&str] = &["csrf", "xsrf", "xsrf-token", "csrf-token"];

/// Parsed `SameSite` attribute of an HTTP cookie.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum SameSite {
    /// `SameSite=Strict`.
    Strict,
    /// `SameSite=Lax`.
    Lax,
    /// `SameSite=None`.
    None,
}

impl SameSite {
    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Lax => "Lax",
            Self::None => "None",
        }
    }
}

impl fmt::Display for SameSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SameSite {
    type Err = OwaspError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "lax" => Ok(Self::Lax),
            "none" => Ok(Self::None),
            other => Err(OwaspError::InvalidHeader(format!(
                "unknown SameSite value `{other}`"
            ))),
        }
    }
}

/// Parsed HTTP `Set-Cookie` header value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetCookie {
    /// Cookie name.
    pub name: String,
    /// Cookie value (kept private in reports via redaction).
    pub value: String,
    /// Whether `HttpOnly` is set.
    pub http_only: bool,
    /// Whether `Secure` is set.
    pub secure: bool,
    /// Parsed `SameSite` policy, if present.
    pub same_site: Option<SameSite>,
    /// `Domain` attribute, if present.
    pub domain: Option<String>,
    /// `Path` attribute, if present.
    pub path: Option<String>,
    /// `Max-Age` attribute in seconds, if present and valid integer.
    pub max_age: Option<i64>,
    /// Raw `Expires` attribute, if present.
    pub expires: Option<String>,
    /// Whether `Partitioned` (CHIPS) is set.
    pub partitioned: bool,
    /// Unrecognized `SameSite` value if malformed.
    pub invalid_same_site: Option<String>,
}

impl SetCookie {
    /// Parses a raw `Set-Cookie` header value.
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError::InvalidHeader`] when `name=value` is missing or cookie name is empty.
    pub fn parse(raw: &str) -> Result<Self> {
        let mut parts = raw.split(';');
        let first = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| OwaspError::InvalidHeader("empty Set-Cookie header".to_owned()))?;

        let (name, value) = first.split_once('=').ok_or_else(|| {
            OwaspError::InvalidHeader("Set-Cookie missing `name=value` pair".to_owned())
        })?;
        let name = name.trim();
        if name.is_empty() {
            return Err(OwaspError::InvalidHeader(
                "Set-Cookie has an empty cookie name".to_owned(),
            ));
        }

        let mut cookie = Self {
            name: name.to_owned(),
            value: value.trim().to_owned(),
            http_only: false,
            secure: false,
            same_site: None,
            domain: None,
            path: None,
            max_age: None,
            expires: None,
            partitioned: false,
            invalid_same_site: None,
        };

        for attr in parts {
            let trimmed = attr.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((raw_key, raw_val)) = trimmed.split_once('=') {
                let key = raw_key.trim().to_ascii_lowercase();
                let val = raw_val.trim();
                match key.as_str() {
                    "samesite" => match SameSite::from_str(val) {
                        Ok(ss) => cookie.same_site = Some(ss),
                        Err(_) => cookie.invalid_same_site = Some(val.to_owned()),
                    },
                    "domain" if !val.is_empty() => cookie.domain = Some(val.to_owned()),
                    "path" if !val.is_empty() => cookie.path = Some(val.to_owned()),
                    "max-age" => cookie.max_age = val.parse::<i64>().ok(),
                    "expires" if !val.is_empty() => cookie.expires = Some(val.to_owned()),
                    _ => {}
                }
            } else {
                match trimmed.to_ascii_lowercase().as_str() {
                    "httponly" => cookie.http_only = true,
                    "secure" => cookie.secure = true,
                    "partitioned" => cookie.partitioned = true,
                    _ => {}
                }
            }
        }

        Ok(cookie)
    }

    /// Formats cookie attributes without exposing the raw cookie value.
    #[must_use]
    pub fn redacted_attributes(&self) -> String {
        let mut attrs = Vec::new();
        if self.http_only {
            attrs.push("HttpOnly".to_owned());
        }
        if self.secure {
            attrs.push("Secure".to_owned());
        }
        if let Some(ss) = self.same_site {
            attrs.push(format!("SameSite={ss}"));
        }
        if let Some(domain) = &self.domain {
            attrs.push(format!("Domain={domain}"));
        }
        if let Some(path) = &self.path {
            attrs.push(format!("Path={path}"));
        }
        if attrs.is_empty() {
            format!("{}=[redacted] (no attributes)", self.name)
        } else {
            format!("{}=[redacted]; {}", self.name, attrs.join("; "))
        }
    }
}

/// Cookie metadata supplied by runtime/DOM inspection (e.g. `document.cookie` or CDP cookies).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CookieInput {
    /// Cookie name.
    pub name: String,
    /// Cookie value (kept redacted in findings).
    pub value: String,
    /// `HttpOnly` flag when known (`false` for `document.cookie`).
    pub http_only: bool,
    /// `Secure` flag when known.
    pub secure: bool,
    /// `SameSite` policy when known.
    pub same_site: Option<SameSite>,
    /// `Domain` when known.
    pub domain: Option<String>,
    /// `Path` when known.
    pub path: Option<String>,
    /// True when the cookie was read from `document.cookie` rather than `Set-Cookie`.
    pub from_document_cookie: bool,
}

impl CookieInput {
    /// Creates a runtime cookie observed from `document.cookie` (inherently non-`HttpOnly`).
    #[must_use]
    pub fn from_document_cookie(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            http_only: false,
            secure: false,
            same_site: None,
            domain: None,
            path: None,
            from_document_cookie: true,
        }
    }
}

/// Context for auditing cookies against the origin URL scheme and host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CookieAuditContext {
    /// Target URL where the cookie was observed.
    pub url: Option<String>,
    /// Whether the target URL is `https://`.
    pub is_https: bool,
    /// Hostname of the target URL, if known.
    pub host: Option<String>,
}

impl CookieAuditContext {
    /// Builds context from an optional URL.
    #[must_use]
    pub fn from_url(url: Option<&str>) -> Self {
        match url {
            Some(raw) => {
                let is_https = raw.trim().to_ascii_lowercase().starts_with("https://");
                let host = url_host(raw);
                Self {
                    url: Some(raw.to_owned()),
                    is_https,
                    host,
                }
            }
            None => Self::default(),
        }
    }
}

/// Returns `true` when the cookie name follows common session/authentication naming heuristics.
#[must_use]
pub fn is_session_cookie_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if is_csrf_cookie_name(&lower) {
        return false;
    }
    SESSION_COOKIE_HINTS.iter().any(|hint| lower.contains(hint))
}

pub(super) fn is_csrf_cookie_name(lower_name: &str) -> bool {
    CSRF_COOKIE_HINTS
        .iter()
        .any(|hint| lower_name.contains(hint))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CookieSensitivity {
    Session,
    Standard,
}

impl CookieSensitivity {
    pub(super) const fn is_session(self) -> bool {
        matches!(self, Self::Session)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CookiePurpose {
    CsrfToken,
    General,
}
