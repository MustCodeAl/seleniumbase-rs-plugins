//! Recording fake tab and call recorder.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use seleniumbase_rs_plugin::{
    BrowserFamily, ContextId, ContextSettings, Engine, PageHandle, PageId, PluginError, Result,
    async_trait,
};
use serde_json::Value;

/// One thing a plugin asked a fake handle to do.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Call {
    /// A DevTools Protocol command with its parameters.
    Send(String, Value),
    /// A script for every new document.
    InitScript(String),
    /// An expression to evaluate.
    Evaluate(String),
    /// A navigation to this address.
    Navigate(String),
    /// A question about the tab's current address.
    Url,
    /// A request to close the tab.
    Close,
    /// URL patterns to block.
    BlockUrls(Vec<String>),
    /// A new browser context with these settings.
    NewContext(ContextSettings),
    /// A new tab, at this address if given.
    NewPage(Option<String>),
    /// A request to dispose a context.
    Dispose,
    /// A question about the extension service workers that run now.
    ExtensionWorkers,
}

#[derive(Debug, Default)]
pub(crate) struct Recorder {
    calls: Mutex<Vec<Call>>,
    replies: Mutex<HashMap<String, Value>>,
    failing: Mutex<Option<String>>,
    /// Canned answers to `evaluate`: the first whose text the expression contains.
    evaluations: Mutex<Vec<(String, Value)>>,
    /// The address `url()` answers with; `navigate` changes it.
    location: Mutex<Option<String>>,
}

impl Recorder {
    pub(crate) fn record(&self, call: Call) {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.calls).push(call);
    }

    pub(crate) fn calls(&self) -> Vec<Call> {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.calls).clone()
    }

    pub(crate) fn set_failing(&self, method: &str) {
        *seleniumbase_rs_plugin::lock_unpoisoned(&self.failing) = Some(method.to_owned());
    }

    pub(crate) fn set_reply(&self, method: &str, reply: Value) {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.replies).insert(method.to_owned(), reply);
    }

    pub(crate) fn add_evaluation(&self, substring: &str, reply: Value) {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.evaluations)
            .push((substring.to_owned(), reply));
    }

    pub(crate) fn evaluate(&self, expression: &str) -> Result<Value> {
        self.record(Call::Evaluate(expression.to_owned()));
        let canned = seleniumbase_rs_plugin::lock_unpoisoned(&self.evaluations)
            .iter()
            .find(|(substring, _)| expression.contains(substring.as_str()))
            .map(|(_, reply)| reply.clone());
        match canned {
            Some(reply) => Ok(reply),
            None => self.answer("evaluate"),
        }
    }

    pub(crate) fn set_location(&self, url: &str) {
        *seleniumbase_rs_plugin::lock_unpoisoned(&self.location) = Some(url.to_owned());
    }

    pub(crate) fn current_url(&self) -> Result<String> {
        self.record(Call::Url);
        self.answer("url")?;
        Ok(seleniumbase_rs_plugin::lock_unpoisoned(&self.location)
            .clone()
            .unwrap_or_else(|| "about:blank".to_owned()))
    }

    pub(crate) fn navigate(&self, url: &str) -> Result<()> {
        self.record(Call::Navigate(url.to_owned()));
        self.answer("navigate")?;
        self.set_location(url);
        Ok(())
    }

    pub(crate) fn answer(&self, method: &str) -> Result<Value> {
        let failing = seleniumbase_rs_plugin::lock_unpoisoned(&self.failing);
        if failing.as_deref() == Some(method) {
            return Err(PluginError::other(format!("{method} failed (fake)")));
        }
        let replies = seleniumbase_rs_plugin::lock_unpoisoned(&self.replies);
        Ok(replies.get(method).cloned().unwrap_or(Value::Null))
    }
}

/// A fake tab that records what a plugin asks of it.
#[derive(Debug)]
pub struct RecordingPage {
    engine: Engine,
    family: BrowserFamily,
    recorder: Arc<Recorder>,
    id: PageId,
    context: Option<ContextId>,
}

/// A clone is another handle to the same tab: both write to one record.
impl Clone for RecordingPage {
    fn clone(&self) -> Self {
        Self {
            engine: self.engine,
            family: self.family,
            recorder: Arc::clone(&self.recorder),
            id: self.id.clone(),
            context: self.context.clone(),
        }
    }
}

impl Default for RecordingPage {
    fn default() -> Self {
        Self::new()
    }
}

/// Builds a [`RecordingPage`]. [`RecordingPage::builder`] starts from
/// [`RecordingPage::new`]; [`RecordingPage::into_builder`] starts from a page
/// that already exists. `evaluating`, `at`, `in_context`, `failing` and
/// `replying` stay on the page.
#[must_use = "a builder does nothing until `build` is called"]
#[derive(Debug, Default)]
pub struct RecordingPageBuilder {
    page: RecordingPage,
}

impl RecordingPageBuilder {
    /// Sets the id [`PageHandle::id`] answers with.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn id(mut self, id: PageId) -> Self {
        self.page.id = id;
        self
    }

    /// Sets the browser family [`PageHandle::family`] answers with.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn family(mut self, family: BrowserFamily) -> Self {
        self.page.family = family;
        self
    }

    /// Finalizes and returns the configured [`RecordingPage`] fake.
    #[must_use]
    pub fn build(self) -> RecordingPage {
        self.page
    }
}

impl RecordingPage {
    /// A fake tab of the pure CDP engine.
    #[must_use]
    pub fn new() -> Self {
        Self::on(Engine::Cdp)
    }

    /// A fake tab of `engine`.
    #[must_use]
    pub fn on(engine: Engine) -> Self {
        Self {
            engine,
            family: BrowserFamily::Chromium,
            recorder: Arc::default(),
            id: PageId::unknown(),
            context: None,
        }
    }

    /// Sets the browser family [`PageHandle::family`] answers with.
    #[must_use]
    pub fn with_family(mut self, family: BrowserFamily) -> Self {
        self.family = family;
        self
    }

    /// Makes `evaluate` answer with `reply` for an expression that contains
    /// `substring`; the first match wins, and other expressions answer `null`.
    #[must_use]
    pub fn evaluating(self, substring: &str, reply: Value) -> Self {
        self.recorder.add_evaluation(substring, reply);
        self
    }

    /// Sets the address [`PageHandle::url`] answers with.
    #[must_use]
    pub fn at(self, url: &str) -> Self {
        self.recorder.set_location(url);
        self
    }

    /// A builder that starts from [`new`](Self::new).
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn builder() -> RecordingPageBuilder {
        RecordingPageBuilder::default()
    }

    /// A builder that starts from this page.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn into_builder(self) -> RecordingPageBuilder {
        RecordingPageBuilder { page: self }
    }

    /// Puts the tab in a context, which [`PageHandle::context`] reports.
    #[must_use]
    pub fn in_context(mut self, context: ContextId) -> Self {
        self.context = Some(context);
        self
    }

    /// Makes `method` (or `"add_init_script"`, `"evaluate"`) answer with an error.
    #[must_use]
    pub fn failing(self, method: &str) -> Self {
        self.recorder.set_failing(method);
        self
    }

    /// Makes `method` answer with `reply` (otherwise `null`).
    #[must_use]
    pub fn replying(self, method: &str, reply: Value) -> Self {
        self.recorder.set_reply(method, reply);
        self
    }

    /// Everything the plugins asked for, in order.
    #[must_use]
    pub fn calls(&self) -> Vec<Call> {
        self.recorder.calls()
    }
}

#[async_trait]
impl PageHandle for RecordingPage {
    fn engine(&self) -> Engine {
        self.engine
    }

    fn family(&self) -> BrowserFamily {
        self.family
    }

    async fn send(&self, method: &str, params: Value) -> Result<Value> {
        self.recorder.record(Call::Send(method.to_owned(), params));
        self.recorder.answer(method)
    }

    async fn add_init_script(&self, source: &str) -> Result<()> {
        self.recorder.record(Call::InitScript(source.to_owned()));
        self.recorder.answer("add_init_script").map(drop)
    }

    async fn evaluate(&self, expression: &str) -> Result<Value> {
        self.recorder.evaluate(expression)
    }

    fn id(&self) -> PageId {
        self.id.clone()
    }

    fn context(&self) -> Option<ContextId> {
        self.context.clone()
    }

    async fn url(&self) -> Result<String> {
        self.recorder.current_url()
    }

    async fn navigate(&self, url: &str) -> Result<()> {
        self.recorder.navigate(url)
    }

    async fn block_urls(&self, patterns: &[String]) -> Result<()> {
        self.recorder.record(Call::BlockUrls(patterns.to_vec()));
        self.recorder.answer("block_urls").map(drop)
    }

    async fn close(&self) -> Result<()> {
        self.recorder.record(Call::Close);
        self.recorder.answer("close").map(drop)
    }
}
