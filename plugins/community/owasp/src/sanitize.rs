//! Secret redaction and HTTP(S) URL origin/host normalization helpers.

/// Masks sensitive tokens or secret values so reports never persist raw credentials.
#[must_use]
pub fn redact_secret(raw: &str) -> String {
    const FULL_REDACT_MAX_LEN: usize = 8;
    const REDACT_PREFIX_LEN: usize = 4;

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= FULL_REDACT_MAX_LEN {
        return "[redacted]".to_owned();
    }
    let prefix: String = chars.iter().take(REDACT_PREFIX_LEN).collect();
    let suffix: String = chars.iter().skip(chars.len().saturating_sub(2)).collect();
    format!("{prefix}...{suffix} [len={}]", chars.len())
}

/// Extracts lowercase `scheme://host[:port]` origin from an HTTP(S) URL.
#[must_use]
pub fn url_origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && scheme_lower != "https" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, h)| h)
        .to_ascii_lowercase();
    if host_port.is_empty() {
        return None;
    }
    let mut normalized = host_port;
    if let Some(colon) = normalized
        .rfind(':')
        .filter(|idx| !normalized[*idx..].contains(']'))
    {
        let default_port = if scheme_lower == "https" { "443" } else { "80" };
        let port = &normalized[colon + 1..];
        if port.is_empty() || port == default_port {
            normalized.truncate(colon);
        }
    }
    Some(format!("{scheme_lower}://{normalized}"))
}

/// Extracts the lowercase hostname (without port) from an HTTP(S) URL.
#[must_use]
pub fn url_host(url: &str) -> Option<String> {
    let origin = url_origin(url)?;
    let (_, authority) = origin.split_once("://")?;
    if authority.starts_with('[') {
        let end = authority.find(']')?;
        return Some(authority[..=end].to_owned());
    }
    Some(
        authority
            .split_once(':')
            .map_or(authority, |(h, _)| h)
            .to_owned(),
    )
}
