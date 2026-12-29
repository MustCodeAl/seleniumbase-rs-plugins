//! Messages: what a task asks for, how a message is read, and how a one-time
//! code or a link is found in it.

mod date;
mod extract;

use mail_parser::MessageParser;
use seleniumbase_rs_plugin::{PluginError, Result};
use serde::Deserialize;
use serde_json::{Value, json};

pub use date::imap_date;
pub use extract::{find_code, find_link};

use extract::find_href;

/// The default for `since_secs`: ten minutes.
pub const DEFAULT_SINCE_SECS: u64 = 600;

/// The largest `since_secs` accepted: thirty days.
pub const MAX_SINCE_SECS: u64 = 30 * 86_400;

/// The most bytes of the body that go into the `text` of an answer.
pub const MAX_TEXT_BYTES: usize = 16 * 1024;

/// The longest `from` or `subject_contains`.
const MAX_FILTER_CHARS: usize = 256;

/// What to pull out of the message that matched.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Extract {
    /// A one-time code; a message without one does not match.
    Code,
    /// A link; a message without one does not match.
    Link,
    /// Both, when present; a message with neither does not match.
    #[default]
    Both,
}

/// The task's input: which email to wait for.
///
/// ```
/// use seleniumbase_rs_plugin_imap::{Extract, Query};
///
/// let query = Query::parse(&serde_json::json!({
///     "from": "no-reply@example.com",
///     "extract": "code",
/// }))?;
/// assert_eq!(query.since_secs, 600);
/// assert_eq!(query.extract, Extract::Code);
/// # Ok::<(), seleniumbase_rs_plugin::PluginError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Query {
    /// Part of the sender (name or address), without regard to case.
    pub from: Option<String>,
    /// Part of the subject, without regard to case.
    pub subject_contains: Option<String>,
    /// Only messages sent in the last this many seconds.
    pub since_secs: u64,
    /// What to extract.
    pub extract: Extract,
}

impl Default for Query {
    fn default() -> Self {
        Self {
            from: None,
            subject_contains: None,
            since_secs: DEFAULT_SINCE_SECS,
            extract: Extract::Both,
        }
    }
}

impl Query {
    /// Reads the task input (`null` means no filters).
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] for an unknown field, an empty or overlong
    /// filter, or a `since_secs` out of range.
    pub fn parse(input: &Value) -> Result<Self> {
        if input.is_null() {
            return Ok(Self::default());
        }
        let query: Self = serde_json::from_value(input.clone())
            .map_err(|error| PluginError::config_source("imap: bad task input", error))?;
        for (name, value) in [
            ("from", &query.from),
            ("subject_contains", &query.subject_contains),
        ] {
            if let Some(text) = value
                && (text.trim().is_empty() || text.chars().count() > MAX_FILTER_CHARS)
            {
                return Err(PluginError::Config(format!(
                    "imap: `{name}` must be 1 to {MAX_FILTER_CHARS} characters"
                )));
            }
        }
        if !(1..=MAX_SINCE_SECS).contains(&query.since_secs) {
            return Err(PluginError::Config(format!(
                "imap: `since_secs` must be between 1 and {MAX_SINCE_SECS}"
            )));
        }
        Ok(query)
    }

    /// The filters in words, for an error.
    #[must_use]
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(from) = &self.from {
            parts.push(format!("from `{from}`"));
        }
        if let Some(subject) = &self.subject_contains {
            parts.push(format!("with a subject containing `{subject}`"));
        }
        parts.push(format!("sent in the last {}s", self.since_secs));
        parts.join(", ")
    }

    /// The answer for `mail` if it is what was asked for, judged at
    /// `now_secs` (seconds since the Unix epoch).
    #[must_use]
    pub fn matches(&self, mail: &Mail, now_secs: u64) -> Option<Found> {
        if let Some(wanted) = &self.from {
            let sender = format!(
                "{} <{}>",
                mail.from_name.as_deref().unwrap_or_default(),
                mail.from_address.as_deref().unwrap_or_default()
            );
            if !contains_ignore_case(&sender, wanted) {
                return None;
            }
        }
        if let Some(wanted) = &self.subject_contains
            && !contains_ignore_case(&mail.subject, wanted)
        {
            return None;
        }
        if let Some(sent) = mail.timestamp {
            let now = i64::try_from(now_secs).unwrap_or(i64::MAX);
            let window = i64::try_from(self.since_secs).unwrap_or(i64::MAX);
            if sent < now.saturating_sub(window) {
                return None;
            }
        }
        let code = match self.extract {
            Extract::Code | Extract::Both => mail.code(),
            Extract::Link => None,
        };
        let link = match self.extract {
            Extract::Link | Extract::Both => mail.link(),
            Extract::Code => None,
        };
        let found = match self.extract {
            Extract::Code => code.is_some(),
            Extract::Link => link.is_some(),
            Extract::Both => code.is_some() || link.is_some(),
        };
        found.then(|| Found {
            from: mail.sender(),
            subject: mail.subject.clone(),
            date: mail.date.clone(),
            code,
            link,
            text: cut(&mail.text, MAX_TEXT_BYTES),
        })
    }
}

fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

/// At most `max` bytes of `text`, ending on a character boundary.
fn cut(text: &str, max: usize) -> String {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// A message, as far as the plugin reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mail {
    /// The display name of the sender.
    pub from_name: Option<String>,
    /// The address of the sender.
    pub from_address: Option<String>,
    /// The subject, decoded.
    pub subject: String,
    /// The `Date` header as RFC 3339.
    pub date: Option<String>,
    /// The `Date` header as seconds since the Unix epoch.
    pub timestamp: Option<i64>,
    /// The text of the message: the plain part, else the HTML part as text.
    pub text: String,
    /// The HTML part, if there is one.
    pub html: Option<String>,
}

impl Mail {
    /// Reads a raw message; `None` if it cannot be read as one.
    #[must_use]
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let message = MessageParser::default().parse(raw)?;
        let sender = message.from().and_then(|from| from.first());
        let date = message.date();
        Some(Self {
            from_name: sender.and_then(|addr| addr.name()).map(str::to_owned),
            from_address: sender.and_then(|addr| addr.address()).map(str::to_owned),
            subject: message.subject().unwrap_or_default().to_owned(),
            date: date.map(|dt| dt.to_rfc3339()),
            timestamp: date.map(|dt| dt.to_timestamp()),
            text: message
                .body_text(0)
                .map_or_default(std::borrow::Cow::into_owned),
            html: message.body_html(0).map(std::borrow::Cow::into_owned),
        })
    }

    /// The sender as one string: the address, else the name.
    #[must_use]
    pub fn sender(&self) -> Option<String> {
        self.from_address.clone().or_else(|| self.from_name.clone())
    }

    /// The first one-time code: in the subject, else in the text.
    #[must_use]
    pub fn code(&self) -> Option<String> {
        find_code(&[&self.subject, &self.text])
    }

    /// The first `http(s)` link: in the text part, else in the HTML part.
    #[must_use]
    pub fn link(&self) -> Option<String> {
        find_link(&self.text).or_else(|| {
            self.html
                .as_deref()
                .and_then(|html| find_href(html).or_else(|| find_link(html)))
        })
    }
}

/// What the wait found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The sender's address (or name).
    pub from: Option<String>,
    /// Decoded RFC 2047 subject header of the matched email.
    pub subject: String,
    /// The `Date` header as RFC 3339.
    pub date: Option<String>,
    /// The one-time code, if asked for and found.
    pub code: Option<String>,
    /// The link, if asked for and found.
    pub link: Option<String>,
    /// The start of the text (at most [`MAX_TEXT_BYTES`]).
    pub text: String,
}

impl Found {
    /// The line the task records: `{"from", "subject", "date", "code"?,
    /// "link"?, "text"}`.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut line = json!({
            "from": self.from,
            "subject": self.subject,
            "date": self.date,
            "text": self.text,
        });
        if let Some(object) = line.as_object_mut() {
            if let Some(code) = &self.code {
                object.insert("code".into(), json!(code));
            }
            if let Some(link) = &self.link {
                object.insert("link".into(), json!(link));
            }
        }
        line
    }
}
