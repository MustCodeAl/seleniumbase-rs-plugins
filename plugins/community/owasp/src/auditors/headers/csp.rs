//! `Content-Security-Policy` AST types and token parser.

use serde::{Deserialize, Serialize};

/// Parsed CSP source expression inside a directive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CspSource {
    /// Denies all sources for the directive (`'none'`).
    None,
    /// Permits only resources from the document's own origin (`'self'`).
    SelfOrigin,
    /// Permits inline script and style execution (`'unsafe-inline'`).
    UnsafeInline,
    /// Permits string-to-code evaluation such as `eval` (`'unsafe-eval'`).
    UnsafeEval,
    /// Permits WebAssembly compilation without full `'unsafe-eval'` (`'wasm-unsafe-eval'`).
    WasmUnsafeEval,
    /// Permits inline event handlers matching listed cryptographic hashes (`'unsafe-hashes'`).
    UnsafeHashes,
    /// Propagates execution trust to scripts loaded by nonced/hashed scripts (`'strict-dynamic'`).
    StrictDynamic,
    /// Includes a violating code sample in violation reports (`'report-sample'`).
    ReportSample,
    /// Permits any network host for the directive's allowed schemes (`*`).
    Wildcard,
    /// Scheme source (for example `data:`, `http:`, `https:`, `blob:`).
    Scheme(String),
    /// Nonce source (`'nonce-...'`).
    Nonce(String),
    /// Hash source (`'sha256-...'`, `'sha384-...'`, `'sha512-...'`).
    Hash(String),
    /// Host or path source expression.
    Host(String),
}

impl CspSource {
    /// Parses a single CSP source token.
    #[must_use]
    pub fn parse(token: &str) -> Self {
        let trimmed = token.trim();
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "'none'" => Self::None,
            "'self'" => Self::SelfOrigin,
            "'unsafe-inline'" => Self::UnsafeInline,
            "'unsafe-eval'" => Self::UnsafeEval,
            "'wasm-unsafe-eval'" => Self::WasmUnsafeEval,
            "'unsafe-hashes'" => Self::UnsafeHashes,
            "'strict-dynamic'" => Self::StrictDynamic,
            "'report-sample'" => Self::ReportSample,
            "*" => Self::Wildcard,
            _ if lower.starts_with("'nonce-") && lower.ends_with('\'') => {
                Self::Nonce(trimmed.to_owned())
            }
            _ if (lower.starts_with("'sha256-")
                || lower.starts_with("'sha384-")
                || lower.starts_with("'sha512-"))
                && lower.ends_with('\'') =>
            {
                Self::Hash(trimmed.to_owned())
            }
            _ if lower.ends_with(':') && !lower.contains('/') => Self::Scheme(lower),
            _ => Self::Host(trimmed.to_owned()),
        }
    }

    /// Returns `true` if this source matches a given scheme prefix such as `data:` or `http:`.
    #[must_use]
    pub fn is_scheme(&self, scheme: &str) -> bool {
        match self {
            Self::Scheme(scheme_val) => scheme_val.eq_ignore_ascii_case(scheme),
            Self::Host(host) => host
                .to_ascii_lowercase()
                .starts_with(&scheme.to_ascii_lowercase()),
            _ => false,
        }
    }
}

/// Single directive inside a parsed [`CspPolicy`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CspDirective {
    /// Lowercase CSP directive name (for example `script-src`, `default-src`).
    pub name: String,
    /// Parsed source expressions for this directive.
    pub sources: Vec<CspSource>,
    /// Original raw source tokens.
    pub raw_tokens: Vec<String>,
}

/// AST representation of a `Content-Security-Policy` header value.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CspPolicy {
    /// Effective directives in policy order (per CSP3, duplicate directive names are ignored after the first).
    pub directives: Vec<CspDirective>,
    /// Duplicate directive names encountered in the header.
    pub duplicate_directives: Vec<String>,
}

impl CspPolicy {
    /// Parses a raw `Content-Security-Policy` header string into a [`CspPolicy`] AST.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let mut policy = Self::default();
        for segment in raw.split(';') {
            let trimmed = segment.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut tokens = trimmed.split_ascii_whitespace();
            let Some(name_raw) = tokens.next() else {
                continue;
            };
            let name = name_raw.to_ascii_lowercase();
            if policy.directives.iter().any(|d| d.name == name) {
                policy.duplicate_directives.push(name);
                continue;
            }
            let raw_tokens: Vec<String> = tokens.map(str::to_owned).collect();
            let sources = raw_tokens.iter().map(|t| CspSource::parse(t)).collect();
            policy.directives.push(CspDirective {
                name,
                sources,
                raw_tokens,
            });
        }
        policy
    }

    /// Returns the directive with `name` (case-insensitive), if present.
    #[must_use]
    pub fn directive(&self, name: &str) -> Option<&CspDirective> {
        self.directives
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(name))
    }

    /// Returns `true` when `name` is present in the policy.
    #[must_use]
    pub fn has_directive(&self, name: &str) -> bool {
        self.directive(name).is_some()
    }
}
