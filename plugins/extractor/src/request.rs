//! What a caller asks for: one [`Request`] per page, and the input of the task.

use std::collections::BTreeMap;
use std::time::Duration;

use seleniumbase_rs_plugin::{PluginError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::schema::{FieldSpec, Schema, Source};

/// The most pages one task run accepts.
pub const MAX_JOBS: usize = 10_000;

/// The longest pause between two pages, in milliseconds.
pub const MAX_DELAY_MS: u64 = 60_000;

/// Whether an optional page part or pre-extraction step is enabled on a [`Request`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(from = "bool", into = "bool")]
#[non_exhaustive]
pub enum PageToggle {
    /// Omit this page part or step (default).
    #[default]
    Disabled,
    /// Include this page part or run this step.
    Enabled,
}

impl PageToggle {
    /// Returns `true` when this toggle is [`Self::Enabled`].
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

impl From<bool> for PageToggle {
    fn from(enabled: bool) -> Self {
        if enabled {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }
}

impl From<PageToggle> for bool {
    fn from(toggle: PageToggle) -> Self {
        toggle.is_enabled()
    }
}

fn bad(why: impl std::fmt::Display) -> PluginError {
    PluginError::Config(format!("extractor: {why}"))
}

/// One page to read and what to take from it.
///
/// With no `select`, no `schema` and none of `text`, `links`, `tables` and
/// `meta`, the extractor discovers the structure of the page by itself.
///
/// ```
/// use seleniumbase_rs_plugin_extractor::Request;
///
/// let request: Request = serde_json::from_value(serde_json::json!({
///     "url": "https://example.com/shop",
///     "item": ".card",
///     "select": {
///         "title": "h3",
///         "price": { "selector": ".price", "type": "money", "required": true },
///         "link": { "selector": "a", "attr": "href", "type": "url" },
///     },
///     "links": true,
/// }))?;
/// assert_eq!(request.select.len(), 3);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Request {
    /// The address to open first; without it the page is read where it is.
    pub url: Option<String>,
    /// Fields by name: a selector, or `{selector, attr, type, required, all}`.
    pub select: BTreeMap<String, FieldSpec>,
    /// A selector for the repeated element the `select` selectors are
    /// relative to; without it the record is the whole document.
    pub item: Option<String>,
    /// A schema found earlier (by discovery), to apply as it is.
    pub schema: Option<Schema>,
    /// Whether to discover the structure. The default is yes when nothing
    /// else says what to read.
    pub discover: Option<bool>,
    /// With `discover`, which kind of structure to prefer.
    pub source: Option<Source>,
    /// Also return the visible text of the page.
    pub text: PageToggle,
    /// Also return its `http(s)` links.
    pub links: PageToggle,
    /// Also return its tables, as headers and rows.
    pub tables: PageToggle,
    /// Also return its title, description, Open Graph and canonical data.
    pub meta: PageToggle,
    /// Wait for a CSS selector or XPath to appear before extracting.
    pub wait_for: Option<String>,
    /// Wait delay in milliseconds before extracting.
    pub wait_ms: Option<u64>,
    /// Auto-scroll down the page to trigger lazy loading.
    pub scroll_y: PageToggle,
    /// Also return the main content of the page as clean Markdown.
    pub markdown: PageToggle,
    /// Filter returned records to only these field names.
    pub fields: Option<Vec<String>>,
    /// Automatic structure discovery without selectors (alias for discover).
    pub auto: Option<bool>,
}

/// What to do about the records of a page.
pub(crate) enum Plan {
    /// Read with this schema.
    Given(Schema),
    /// Find a schema first, preferring this kind.
    Discover(Option<Source>),
    /// No records, only the page parts.
    Nothing,
}

impl Request {
    pub(crate) fn plan(&self, max_fields: usize) -> Result<Plan> {
        if let Some(schema) = &self.schema {
            schema.validate(max_fields)?;
            return Ok(Plan::Given(schema.clone()));
        }
        if !self.select.is_empty() {
            return Ok(Plan::Given(Schema::selectors(
                self.item.clone(),
                &self.select,
                max_fields,
            )?));
        }
        if self.item.is_some() {
            return Err(bad("`item` needs a `select` map"));
        }
        let wants_page = self.text.is_enabled()
            || self.links.is_enabled()
            || self.tables.is_enabled()
            || self.meta.is_enabled()
            || self.markdown.is_enabled();
        let discover = self.auto.or(self.discover);
        Ok(match discover {
            Some(false) => Plan::Nothing,
            None if wants_page => Plan::Nothing,
            Some(true) | None => Plan::Discover(self.source),
        })
    }

    /// Sets whether to include visible page text.
    #[must_use]
    pub fn text(mut self, enabled: impl Into<PageToggle>) -> Self {
        self.text = enabled.into();
        self
    }

    /// Sets whether to include page links.
    #[must_use]
    pub fn links(mut self, enabled: impl Into<PageToggle>) -> Self {
        self.links = enabled.into();
        self
    }

    /// Sets whether to include page tables.
    #[must_use]
    pub fn tables(mut self, enabled: impl Into<PageToggle>) -> Self {
        self.tables = enabled.into();
        self
    }

    /// Sets whether to include page metadata.
    #[must_use]
    pub fn meta(mut self, enabled: impl Into<PageToggle>) -> Self {
        self.meta = enabled.into();
        self
    }

    /// Sets whether to auto-scroll the page before extraction.
    #[must_use]
    pub fn scroll_y(mut self, enabled: impl Into<PageToggle>) -> Self {
        self.scroll_y = enabled.into();
        self
    }

    /// Sets whether to include clean Markdown output.
    #[must_use]
    pub fn markdown(mut self, enabled: impl Into<PageToggle>) -> Self {
        self.markdown = enabled.into();
        self
    }

    /// The page parts to read, for the page script.
    pub(crate) fn parts(&self) -> Value {
        json!({
            "text": self.text,
            "links": self.links,
            "tables": self.tables,
            "meta": self.meta,
            "markdown": self.markdown,
        })
    }

    /// Checks the address, if there is one.
    pub(crate) fn check_url(&self) -> Result<()> {
        let Some(url) = &self.url else {
            return Ok(());
        };
        let lower = url.to_ascii_lowercase();
        let web = lower.starts_with("http://") || lower.starts_with("https://");
        let authority = url
            .split("://")
            .nth(1)
            .and_then(|rest| rest.split(['/', '?', '#']).next())
            .unwrap_or_default();
        if !web || authority.is_empty() || url.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(bad(format!("`{url}` is not an http or https address")));
        }
        if authority.contains('@') {
            return Err(bad(format!(
                "`{url}` carries credentials, which are not accepted"
            )));
        }
        Ok(())
    }
}

/// The input of the task: `urls` read the same way (`extract`), or `jobs`,
/// each a [`Request`] of its own.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct TaskInput {
    urls: Vec<String>,
    jobs: Vec<Request>,
    extract: Request,
    delay_ms: u64,
    auto_save: Option<bool>,
}

impl TaskInput {
    pub(crate) fn parse(input: &Value) -> Result<Self> {
        let parsed: Self = serde_json::from_value(input.clone())
            .map_err(|error| PluginError::config_source("extractor: bad task input", error))?;
        let given = !parsed.urls.is_empty() || !parsed.jobs.is_empty();
        if !given {
            return Err(bad(
                "the task input needs `urls` (with an optional `extract`) or `jobs`",
            ));
        }
        if !parsed.urls.is_empty() && !parsed.jobs.is_empty() {
            return Err(bad("give `urls` or `jobs`, not both"));
        }
        if parsed.urls.len().max(parsed.jobs.len()) > MAX_JOBS {
            return Err(bad(format!("too many pages (at most {MAX_JOBS})")));
        }
        if parsed.delay_ms > MAX_DELAY_MS {
            return Err(bad(format!("`delay_ms` is at most {MAX_DELAY_MS}")));
        }
        Ok(parsed)
    }

    pub(crate) fn delay(&self) -> Duration {
        Duration::from_millis(self.delay_ms)
    }

    pub(crate) fn auto_save(&self) -> Option<bool> {
        self.auto_save
    }

    /// One request per page.
    pub(crate) fn requests(&self) -> Vec<Request> {
        if self.jobs.is_empty() {
            self.urls
                .iter()
                .map(|url| Request {
                    url: Some(url.clone()),
                    ..self.extract.clone()
                })
                .collect()
        } else {
            self.jobs.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{PageToggle, Request};

    #[test]
    fn request_deserializes_booleans_and_rejects_unknown_fields() {
        let req: Request = serde_json::from_value(json!({
            "links": true,
            "tables": false,
            "markdown": true,
            "scroll_y": true,
        }))
        .expect("deserialize Request boolean toggles");
        assert_eq!(req.links, PageToggle::Enabled);
        assert_eq!(req.tables, PageToggle::Disabled);
        assert_eq!(req.markdown, PageToggle::Enabled);
        assert_eq!(req.scroll_y, PageToggle::Enabled);
        assert_eq!(
            req.parts(),
            json!({
                "text": false,
                "links": true,
                "tables": false,
                "meta": false,
                "markdown": true,
            })
        );

        let built = Request::default().text(true).meta(PageToggle::Enabled);
        assert_eq!(built.text, PageToggle::Enabled);
        assert_eq!(built.meta, PageToggle::Enabled);

        let unknown = serde_json::from_value::<Request>(json!({ "extra_flag": true }));
        assert!(unknown.is_err(), "unknown Request fields must be rejected");
    }
}
