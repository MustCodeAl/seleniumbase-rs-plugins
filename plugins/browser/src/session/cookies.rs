//! Cookie validation, parsing, restoration (`Storage.setCookies`), and capture.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use seleniumbase_rs_plugin::{BrowserFamily, BrowserHandle, PluginError, Result};
use serde_json::{Map, Value, json};

fn unix_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

const SAME_SITE: &[&str] = &["Strict", "Lax", "None"];
const PRIORITY: &[&str] = &["Low", "Medium", "High"];
const SOURCE_SCHEME: &[&str] = &["Unset", "NonSecure", "Secure"];

type Fields = Map<String, Value>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ParseMode {
    Strict,
    Lenient,
}

impl ParseMode {
    const fn is_lenient(self) -> bool {
        matches!(self, Self::Lenient)
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum CookieError {
    #[error("`{0}` is missing or is not text")]
    MissingText(&'static str),
    #[error("`{0}` is not true or false")]
    NotBool(&'static str),
    #[error("`{0}` is not a value this plugin knows")]
    UnknownChoice(&'static str),
    #[error("`{0}` is not text")]
    NotText(&'static str),
    #[error("{0}")]
    Invalid(&'static str),
}

/// One browser cookie keeping `Network.CookieParam` fields only.
#[derive(Clone, PartialEq)]
pub(crate) struct Cookie {
    name: String,
    value: String,
    domain: String,
    path: String,
    expires: Option<f64>,
    http_only: bool,
    secure: bool,
    same_site: Option<&'static str>,
    priority: Option<&'static str>,
    source_scheme: Option<&'static str>,
    source_port: Option<i64>,
    partition_key: Option<Value>,
}

impl fmt::Debug for Cookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cookie").finish_non_exhaustive()
    }
}

fn required_text(fields: &Fields, field: &'static str) -> std::result::Result<String, CookieError> {
    match fields.get(field) {
        Some(Value::String(text)) => Ok(text.clone()),
        _ => Err(CookieError::MissingText(field)),
    }
}

fn flag(fields: &Fields, field: &'static str) -> std::result::Result<bool, CookieError> {
    match fields.get(field) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(on)) => Ok(*on),
        _ => Err(CookieError::NotBool(field)),
    }
}

fn choice(
    fields: &Fields,
    field: &'static str,
    allowed: &[&'static str],
    mode: ParseMode,
) -> std::result::Result<Option<&'static str>, CookieError> {
    match fields.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => match allowed.iter().copied().find(|k| *k == text.as_str()) {
            Some(known) => Ok(Some(known)),
            None if mode.is_lenient() => Ok(None),
            None => Err(CookieError::UnknownChoice(field)),
        },
        Some(_) if mode.is_lenient() => Ok(None),
        Some(_) => Err(CookieError::NotText(field)),
    }
}

fn expiry(fields: &Fields) -> std::result::Result<Option<f64>, CookieError> {
    match fields.get("expires") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(time)) => Ok(time
            .as_f64()
            .filter(|seconds| seconds.is_finite() && *seconds > 0.0)),
        Some(_) => Err(CookieError::Invalid("`expires` is not a number")),
    }
}

fn source_port(fields: &Fields, mode: ParseMode) -> std::result::Result<Option<i64>, CookieError> {
    const MAX_TCP_PORT: i64 = 65_535;
    match fields.get("sourcePort") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(port)) => match port.as_i64() {
            Some(port) if port == -1 || (1..=MAX_TCP_PORT).contains(&port) => Ok(Some(port)),
            _ if mode.is_lenient() => Ok(None),
            _ => Err(CookieError::Invalid("`sourcePort` is not a port number")),
        },
        Some(_) if mode.is_lenient() => Ok(None),
        Some(_) => Err(CookieError::Invalid("`sourcePort` is not a number")),
    }
}

fn partition_key(
    fields: &Fields,
    mode: ParseMode,
) -> std::result::Result<Option<Value>, CookieError> {
    match fields.get("partitionKey") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(site)) => Ok(Some(Value::String(site.clone()))),
        Some(Value::Object(object)) => match object.get("topLevelSite") {
            Some(Value::String(site)) => {
                let mut key = Map::new();
                key.insert("topLevelSite".to_owned(), Value::String(site.clone()));
                if let Some(Value::Bool(cross)) = object.get("hasCrossSiteAncestor") {
                    key.insert("hasCrossSiteAncestor".to_owned(), Value::Bool(*cross));
                }
                Ok(Some(Value::Object(key)))
            }
            _ if mode.is_lenient() => Ok(None),
            _ => Err(CookieError::Invalid("`partitionKey` has no `topLevelSite`")),
        },
        Some(_) if mode.is_lenient() => Ok(None),
        Some(_) => Err(CookieError::Invalid(
            "`partitionKey` is not text or an object",
        )),
    }
}

impl Cookie {
    pub(crate) fn parse(cookie: &Value, mode: ParseMode) -> std::result::Result<Self, CookieError> {
        let Some(fields) = cookie.as_object() else {
            return Err(CookieError::Invalid("it is not an object"));
        };
        let domain = required_text(fields, "domain")?;
        if domain.is_empty() {
            return Err(CookieError::Invalid("`domain` is empty"));
        }
        let path = required_text(fields, "path")?;
        if !path.starts_with('/') {
            return Err(CookieError::Invalid("`path` does not start with `/`"));
        }
        Ok(Self {
            name: required_text(fields, "name")?,
            value: required_text(fields, "value")?,
            domain,
            path,
            expires: expiry(fields)?,
            http_only: flag(fields, "httpOnly")?,
            secure: flag(fields, "secure")?,
            same_site: choice(fields, "sameSite", SAME_SITE, mode)?,
            priority: choice(fields, "priority", PRIORITY, mode)?,
            source_scheme: choice(fields, "sourceScheme", SOURCE_SCHEME, mode)?,
            source_port: source_port(fields, mode)?,
            partition_key: partition_key(fields, mode)?,
        })
    }

    pub(crate) fn to_value(&self) -> Value {
        let mut fields = Map::new();
        fields.insert("name".to_owned(), json!(self.name));
        fields.insert("value".to_owned(), json!(self.value));
        fields.insert("domain".to_owned(), json!(self.domain));
        fields.insert("path".to_owned(), json!(self.path));
        if let Some(expires) = self.expires {
            fields.insert("expires".to_owned(), json!(expires));
        }
        fields.insert("httpOnly".to_owned(), json!(self.http_only));
        fields.insert("secure".to_owned(), json!(self.secure));
        for (field, value) in [
            ("sameSite", self.same_site),
            ("priority", self.priority),
            ("sourceScheme", self.source_scheme),
        ] {
            if let Some(value) = value {
                fields.insert(field.to_owned(), json!(value));
            }
        }
        if let Some(port) = self.source_port {
            fields.insert("sourcePort".to_owned(), json!(port));
        }
        if let Some(key) = &self.partition_key {
            fields.insert("partitionKey".to_owned(), key.clone());
        }
        Value::Object(fields)
    }

    fn expired(&self, now: f64) -> bool {
        self.expires.is_some_and(|expires| expires <= now)
    }
}

/// Restores non-expired cookies into the browser via `Storage.setCookies`.
///
/// On non-Chromium browsers (Firefox, Safari) where CDP `Storage.setCookies` is
/// unavailable, returns `Ok(0)` so Web Storage, open tabs, and identity still
/// restore cleanly.
pub(crate) async fn restore_cookies(
    browser: &dyn BrowserHandle,
    cookies: &[Cookie],
) -> Result<usize> {
    if browser.family() != BrowserFamily::Chromium {
        return Ok(0);
    }
    let now = unix_seconds();
    let live: Vec<Value> = cookies
        .iter()
        .filter(|c| !c.expired(now))
        .map(Cookie::to_value)
        .collect();
    if live.is_empty() {
        return Ok(0);
    }
    let count = live.len();
    match browser
        .send("Storage.setCookies", json!({ "cookies": live }))
        .await
    {
        Ok(_) => Ok(count),
        Err(PluginError::NotSupported(_)) => Ok(0),
        Err(err) => Err(err),
    }
}

/// Reads all live cookies from the browser via `Storage.getCookies`.
///
/// On non-Chromium browsers (Firefox, Safari) where CDP `Storage.getCookies` is
/// unavailable, returns an empty list so Web Storage, open tabs, and identity
/// still persist cleanly.
pub(crate) async fn capture_cookies(browser: &dyn BrowserHandle) -> Result<Vec<Cookie>> {
    if browser.family() != BrowserFamily::Chromium {
        return Ok(Vec::new());
    }
    let response = match browser.send("Storage.getCookies", json!({})).await {
        Ok(reply) => reply,
        Err(PluginError::NotSupported(_)) => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let Some(list) = response.get("cookies").and_then(Value::as_array) else {
        return Err(PluginError::other(
            "browser: `Storage.getCookies` did not return a `cookies` array",
        ));
    };
    let mut out = Vec::with_capacity(list.len());
    for (idx, item) in list.iter().enumerate() {
        let cookie = Cookie::parse(item, ParseMode::Lenient).map_err(|why| {
            PluginError::with_source(format!("browser: `Storage.getCookies` cookies[{idx}]"), why)
        })?;
        out.push(cookie);
    }
    Ok(out)
}
