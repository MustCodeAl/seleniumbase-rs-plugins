//! Pure-`std` HTTP/HTTPS URL origin extraction and formatting helpers.
//!
//! Compiles cleanly on `wasm32` targets without extra dependencies.

/// HTTP/HTTPS origin parse errors returned by [`http_origin`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OriginError {
    /// The URL contained whitespace or an ASCII/Unicode control character.
    #[error("has a space or control character")]
    ControlOrWhitespace,
    /// The URL did not begin with `http://` or `https://`.
    #[error("is not an http or https address")]
    UnsupportedScheme,
    /// The URL had an empty authority/host section.
    #[error("has no host")]
    MissingHost,
    /// The authority section carried embedded `user[:pass]@` credentials.
    #[error("carries credentials, which are not accepted")]
    EmbeddedCredentials,
}

/// HTTP/HTTPS scheme selector for [`format_http_origin`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HttpScheme {
    /// Plaintext `http`.
    Http,
    /// Encrypted `https`.
    Https,
}

impl HttpScheme {
    /// Lowercase scheme name (`"http"` or `"https"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    /// Standard TCP port for this scheme (`80` or `443`).
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// Extracts `scheme://host[:port]` (lowercased) from a strict `http://` or
/// `https://` URL without credentials, whitespace, or control characters.
///
/// Preserves explicit ports as given (e.g. `http://localhost:8080`).
///
/// # Errors
///
/// Returns [`OriginError`] describing why `url` is not a plain `http`/`https`
/// web address.
pub fn http_origin(url: &str) -> Result<String, OriginError> {
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(OriginError::ControlOrWhitespace);
    }
    let lower = url.to_ascii_lowercase();
    let scheme_len = if lower.starts_with("https://") {
        "https://".len()
    } else if lower.starts_with("http://") {
        "http://".len()
    } else {
        return Err(OriginError::UnsupportedScheme);
    };
    let authority = lower[scheme_len..]
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() {
        return Err(OriginError::MissingHost);
    }
    if authority.contains('@') {
        return Err(OriginError::EmbeddedCredentials);
    }
    Ok(format!("{}{authority}", &lower[..scheme_len]))
}

/// Formats `scheme://host[:port]` for an already-parsed HTTP/HTTPS host and
/// port, eliding the scheme's default port (`80` for `http`, `443` for
/// `https`).
#[must_use]
pub fn format_http_origin(scheme: HttpScheme, host: &str, port: u16) -> String {
    if port == scheme.default_port() {
        format!("{}://{host}", scheme.as_str())
    } else {
        format!("{}://{host}:{port}", scheme.as_str())
    }
}

/// Extracts canonical `scheme://host[:port]` from an `http` or `https` URL,
/// lowercased, stripping any embedded credentials and eliding default ports
/// (`:80`, `:443`, or empty trailing `:`). Returns `None` for non-HTTP(S) URLs
/// or malformed authorities.
#[must_use]
pub fn url_origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let valid = !host.is_empty()
        && !host.starts_with(':')
        && host.bytes().all(|b| b.is_ascii_graphic())
        && !host.contains(['\\', '<', '>', '"', '`', '{', '}', '|', '^']);
    if !valid {
        return None;
    }
    let mut host = host.to_ascii_lowercase();
    if let Some(colon) = host.rfind(':').filter(|i| !host[*i..].contains(']')) {
        let default = if scheme == "https" { "443" } else { "80" };
        let port = &host[colon + 1..];
        if port.is_empty() || port == default {
            host.truncate(colon);
        } else if !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    Some(format!("{scheme}://{host}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_origin_and_url_origin_normalize_expected_inputs() {
        assert_eq!(
            http_origin("https://Example.com/a?b#c").expect("valid https"),
            "https://example.com"
        );
        assert_eq!(
            http_origin("http://localhost:8080/x").expect("valid http with port"),
            "http://localhost:8080"
        );
        assert_eq!(
            http_origin("https://user:pw@example.com/"),
            Err(OriginError::EmbeddedCredentials)
        );
        assert_eq!(
            http_origin("file:///etc/passwd"),
            Err(OriginError::UnsupportedScheme)
        );
        assert_eq!(
            url_origin("HTTPS://user:pw@Example.COM:443/path"),
            Some("https://example.com".to_owned())
        );
        assert_eq!(
            url_origin("http://[::1]:3000/x"),
            Some("http://[::1]:3000".to_owned())
        );
        assert_eq!(url_origin("about:blank"), None);
        assert_eq!(
            format_http_origin(HttpScheme::Https, "example.com", 443),
            "https://example.com"
        );
        assert_eq!(
            format_http_origin(HttpScheme::Http, "example.com", 8080),
            "http://example.com:8080"
        );
    }
}
