//! One-time code and `http(s)` link extraction from plain text and HTML emails.

const SPLIT_CODE_HALF_LEN: usize = 3;
const SPLIT_CODE_TOTAL_LEN: usize = 6;
const SPLIT_CODE_TAIL_LEN: usize = 4;
const MIN_OTP_DIGITS: usize = 4;
const MAX_OTP_DIGITS: usize = 8;
const KEYWORD_LOOKBACK_CHARS: usize = 60;
const KEYWORD_LOOKAHEAD_CHARS: usize = 40;

/// Words that, close to a number, mark it as the code.
const KEYWORDS: [&str; 9] = [
    "code",
    "otp",
    "pin",
    "passcode",
    "password",
    "verification",
    "verify",
    "token",
    "security",
];

/// The first one-time code of 4 to 8 digits in `texts`, searched in order.
///
/// A number close to a word such as "code" or "verification" comes before
/// any other. Digits that are part of a longer number, a date, a time, a
/// price, an address or a word are not codes, and neither are the digits of
/// a link. A code written as two groups of three (`123 456`) is joined.
///
/// ```
/// use seleniumbase_rs_plugin_imap::find_code;
///
/// assert_eq!(find_code(&["Your code is 482910, valid until 10:30"]).as_deref(), Some("482910"));
/// assert_eq!(find_code(&["Use 739 204 to sign in"]).as_deref(), Some("739204"));
/// assert_eq!(find_code(&["Order 2026-10-24 shipped"]), None);
/// ```
#[must_use]
pub fn find_code(texts: &[&str]) -> Option<String> {
    let all: Vec<(String, Option<usize>)> = texts
        .iter()
        .flat_map(|text| code_candidates(text))
        .collect();
    all.iter()
        .filter(|(_, distance)| distance.is_some())
        .min_by_key(|(_, distance)| *distance)
        .or_else(|| all.first())
        .map(|(code, _)| code.clone())
}

fn code_candidates(text: &str) -> Vec<(String, Option<usize>)> {
    let chars: Vec<char> = without_urls(text).chars().collect();
    let digit_at = |idx: usize| chars.get(idx).is_some_and(char::is_ascii_digit);
    let mut found = Vec::new();
    let mut idx = 0;
    while idx < chars.len() {
        if !chars[idx].is_ascii_digit() {
            idx += 1;
            continue;
        }
        let start = idx;
        while digit_at(idx) {
            idx += 1;
        }
        let mut end = idx;
        let mut len = end - start;
        if len == SPLIT_CODE_HALF_LEN
            && chars.get(end) == Some(&' ')
            && (end + 1..end + SPLIT_CODE_TAIL_LEN).all(digit_at)
            && !digit_at(end + SPLIT_CODE_TAIL_LEN)
        {
            end += SPLIT_CODE_TAIL_LEN;
            len = SPLIT_CODE_TOTAL_LEN;
            idx = end;
        }
        if !(MIN_OTP_DIGITS..=MAX_OTP_DIGITS).contains(&len)
            || glued_before(&chars, start)
            || glued_after(&chars, end)
        {
            continue;
        }
        let code: String = chars[start..end]
            .iter()
            .filter(|ch| ch.is_ascii_digit())
            .collect();
        found.push((code, keyword_distance(&chars, start, end)));
    }
    found
}

/// Whether what comes before the digits makes them part of something else.
fn glued_before(chars: &[char], start: usize) -> bool {
    match start.checked_sub(1).map(|prev| chars[prev]) {
        Some(ch) if ch.is_alphabetic() || matches!(ch, '$' | '#') => true,
        Some('.' | ',' | '-' | '/' | ':' | '+') => start >= 2 && chars[start - 2].is_ascii_digit(),
        _ => false,
    }
}

/// Whether what comes after the digits makes them part of something else.
fn glued_after(chars: &[char], end: usize) -> bool {
    match chars.get(end) {
        Some(ch) if ch.is_alphabetic() || *ch == '%' => true,
        Some('.' | ',' | '-' | '/' | ':') => chars.get(end + 1).is_some_and(char::is_ascii_digit),
        _ => false,
    }
}

fn keyword_distance(chars: &[char], start: usize, end: usize) -> Option<usize> {
    let before: String = chars[start.saturating_sub(KEYWORD_LOOKBACK_CHARS)..start]
        .iter()
        .collect::<String>()
        .to_lowercase();
    let after: String = chars[end..chars.len().min(end + KEYWORD_LOOKAHEAD_CHARS)]
        .iter()
        .collect::<String>()
        .to_lowercase();
    KEYWORDS
        .iter()
        .flat_map(|word| {
            let back = before
                .rfind(word)
                .map(|pos| before.len() - (pos + word.len()));
            back.into_iter().chain(after.find(word))
        })
        .min()
}

/// `text` with every `http(s)` link replaced by a space.
fn without_urls(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(pos) = next_url(&lower, at) {
        out.push_str(&text[at..pos]);
        out.push(' ');
        at = text[pos..]
            .find(char::is_whitespace)
            .map_or(text.len(), |offset| pos + offset);
    }
    out.push_str(&text[at..]);
    out
}

/// Where the next `http://` or `https://` starts in `lower`, from `from`.
fn next_url(lower: &str, from: usize) -> Option<usize> {
    let rest = &lower[from..];
    rest.find("http://")
        .into_iter()
        .chain(rest.find("https://"))
        .min()
        .map(|offset| from + offset)
}

/// The first `http(s)` link in `text`, without the punctuation that ends a
/// sentence.
///
/// ```
/// use seleniumbase_rs_plugin_imap::find_link;
///
/// assert_eq!(
///     find_link("Confirm: https://example.com/c?t=1&u=2.").as_deref(),
///     Some("https://example.com/c?t=1&u=2"),
/// );
/// assert_eq!(find_link("no link here"), None);
/// ```
#[must_use]
pub fn find_link(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let mut from = 0;
    while let Some(pos) = next_url(&lower, from) {
        let end = text[pos..]
            .find(|ch: char| ch.is_whitespace() || matches!(ch, '<' | '>' | '"' | '\''))
            .map_or(text.len(), |offset| pos + offset);
        let url = text[pos..end].trim_end_matches(|ch: char| {
            matches!(ch, '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}')
        });
        if url
            .split_once("://")
            .is_some_and(|(_, rest)| !rest.is_empty())
        {
            return Some(url.to_owned());
        }
        from = end.max(pos + 1);
    }
    None
}

/// The first `href` attribute inside an HTML element tag that is an `http(s)` address.
pub(super) fn find_href(html: &str) -> Option<String> {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut idx = 0;
    while idx < len {
        let Some(lt_rel) = bytes[idx..].iter().position(|&b| b == b'<') else {
            break;
        };
        idx += lt_rel;
        if html[idx..].starts_with("<!--") {
            let Some(end_rel) = html[idx + 4..].find("-->") else {
                break;
            };
            idx = idx + 4 + end_rel + 3;
            continue;
        }
        idx += 1;
        if idx >= len || !bytes[idx].is_ascii_alphabetic() {
            continue;
        }
        // Skip the tag name.
        while idx < len
            && (bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'-' || bytes[idx] == b':')
        {
            idx += 1;
        }
        // Scan attributes inside this opening tag.
        while idx < len {
            let ws_start = idx;
            while idx < len && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            let preceded_by_ws = idx > ws_start;
            if idx >= len || bytes[idx] == b'>' {
                idx = (idx + 1).min(len);
                break;
            }
            if bytes[idx] == b'/' {
                idx += 1;
                continue;
            }
            let name_start = idx;
            while idx < len
                && !bytes[idx].is_ascii_whitespace()
                && !matches!(bytes[idx], b'=' | b'>' | b'/' | b'"' | b'\'')
            {
                idx += 1;
            }
            let attr_name = &html[name_start..idx];
            // Peek ahead past optional whitespace so a boolean attribute leaves
            // its separating whitespace intact for the following attribute.
            let mut after_name = idx;
            while after_name < len && bytes[after_name].is_ascii_whitespace() {
                after_name += 1;
            }
            if after_name < len && bytes[after_name] == b'=' {
                idx = after_name + 1;
                while idx < len && bytes[idx].is_ascii_whitespace() {
                    idx += 1;
                }
                let value = if idx < len && (bytes[idx] == b'"' || bytes[idx] == b'\'') {
                    let quote = bytes[idx];
                    idx += 1;
                    let val_start = idx;
                    while idx < len && bytes[idx] != quote {
                        idx += 1;
                    }
                    let slice = &html[val_start..idx];
                    if idx < len {
                        idx += 1;
                    }
                    slice
                } else {
                    let val_start = idx;
                    while idx < len && !bytes[idx].is_ascii_whitespace() && bytes[idx] != b'>' {
                        idx += 1;
                    }
                    &html[val_start..idx]
                };
                if preceded_by_ws && attr_name.eq_ignore_ascii_case("href") {
                    let cleaned = value.trim().replace("&amp;", "&");
                    let lower = cleaned.to_ascii_lowercase();
                    if lower.starts_with("http://") || lower.starts_with("https://") {
                        return Some(cleaned);
                    }
                }
            } else if name_start == idx {
                // Unrecognized punctuation inside tag; advance one byte to guarantee progress.
                idx += 1;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::find_href;

    #[test]
    fn find_href_rejects_data_href_and_accepts_spaced_equals() {
        let html = r#"<a data-href="https://decoy.example/a" href = "https://verify.example/ok?a=1&amp;b=2">Verify</a>"#;
        assert_eq!(
            find_href(html).as_deref(),
            Some("https://verify.example/ok?a=1&b=2")
        );
        assert_eq!(
            find_href(r#"<div data-href="https://decoy.example/only">Click</div>"#),
            None
        );
    }

    #[test]
    fn find_href_handles_quotes_whitespace_comments_boolean_attrs_and_non_tag_text() {
        assert_eq!(
            find_href("<!-- <a href=\"https://comment.example/x\"> --><a\n\tHREF\t=\n'https://real.example/go'>go</a>").as_deref(),
            Some("https://real.example/go")
        );
        assert_eq!(
            find_href("<p>href = \"https://text.example/nope\"</p><a href = https://unquoted.example/yes>yes</a>").as_deref(),
            Some("https://unquoted.example/yes")
        );
        assert_eq!(
            find_href(r#"<a download href="https://verify.example/after-bool">dl</a>"#).as_deref(),
            Some("https://verify.example/after-bool")
        );
        assert_eq!(
            find_href(r#"<span title="href='https://attr.example/no'">hi</span>"#),
            None
        );
    }
}
