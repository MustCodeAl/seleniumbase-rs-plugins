//! [`Plugin`], [`Task`], and [`Configurable`] implementations for [`Crawler`].

use seleniumbase_rs_plugin::{
    BrowserHandle, Capability, Category, Configurable, Metadata, NavDecision, Navigation,
    NetworkInterest, PageHandle, PathScope, Plugin, ProtocolEvent, RequestFilter, Requirements,
    ResourceKind, ResponseView, Result, Task, TaskContext, TestInfo, TestOutcome, TestVerdict,
    async_trait, config::options,
};
use serde_json::Value;

use crate::config::NAME;
use crate::report::{JsError, MAX_JS_ERRORS};
use crate::state;
use crate::url::normalise;

use super::runner::Crawler;

/// The DevTools events the plugin reads console errors from.
static EVENTS: [&str; 2] = ["Runtime.exceptionThrown", "Log.entryAdded"];

/// The most document statuses kept while a crawl runs.
const MAX_STATUSES: usize = 10_000;

/// The longest console message kept.
const MAX_MESSAGE_CHARS: usize = 500;

#[async_trait]
impl Plugin for Crawler {
    fn name(&self) -> &str {
        NAME
    }

    fn requirements(&self) -> Requirements {
        Requirements::CHROMIUM_ONLY
    }

    /// The metadata of [`Configurable::describe`], plus read and write access
    /// to the `state_file` (and the temporary file beside it) when there is one,
    /// and [`Capability::ArtifactsWrite`] when any artifact output path is configured.
    fn metadata(&self) -> Metadata {
        let mut metadata = Self::describe();
        if let Some(path) = &self.config().state_file {
            let paths = vec![path.clone(), state::temp_path(path)];
            metadata = metadata
                .capability(Capability::HostFsRead(PathScope::Declared(vec![
                    path.clone(),
                ])))
                .capability(Capability::HostFsWrite(PathScope::Declared(paths)));
        }
        if self.config().report_output.is_some()
            || self.config().warc_output.is_some()
            || self.config().graph_output.is_some()
        {
            metadata = metadata.capability(Capability::ArtifactsWrite);
        }
        metadata
    }

    fn network(&self) -> NetworkInterest {
        NetworkInterest::none().observe(RequestFilter::documents())
    }

    fn protocol_events(&self) -> &[&str] {
        &EVENTS
    }

    fn task(&self) -> Option<&dyn Task> {
        Some(self)
    }

    /// While a crawl runs, cancels a navigation to an address outside the
    /// scope. Outside a crawl it lets everything through.
    async fn before_navigate(
        &self,
        _page: &dyn PageHandle,
        navigation: &Navigation,
    ) -> Result<NavDecision> {
        // Ignore `about:blank` because fresh tabs start on it before any real crawl navigation.
        if navigation.url == "about:blank" {
            return Ok(NavDecision::Continue);
        }

        let matcher = {
            let live = self.live();
            if !live.active {
                return Ok(NavDecision::Continue);
            }
            live.matcher.clone()
        };
        let allowed = matcher.is_some_and(|matcher| {
            normalise(&navigation.url).is_some_and(|url| matcher.host_allows(&url))
        });
        Ok(if allowed {
            NavDecision::Continue
        } else {
            NavDecision::Cancel(format!("{} is outside the crawl scope", navigation.url))
        })
    }

    /// Keeps the status of the documents loaded during a crawl, for pages whose
    /// navigation timing does not say.
    async fn on_response(&self, response: &ResponseView<'_>) -> Result<()> {
        if response.request.kind != ResourceKind::Document || response.status == 0 {
            return Ok(());
        }
        let Some(url) = normalise(&response.request.url) else {
            return Ok(());
        };
        let mut live = self.live();
        if live.active && (live.statuses.len() < MAX_STATUSES || live.statuses.contains_key(&url)) {
            live.statuses.insert(url, response.status);
        }
        Ok(())
    }

    /// Records the console errors of a crawl.
    async fn on_protocol_event(
        &self,
        _browser: &dyn BrowserHandle,
        event: &ProtocolEvent,
    ) -> Result<()> {
        let message = match event.method.as_str() {
            "Runtime.exceptionThrown" => {
                let details = &event.params["exceptionDetails"];
                details["exception"]["description"]
                    .as_str()
                    .or_else(|| details["text"].as_str())
                    .map(str::to_owned)
            }
            "Log.entryAdded" => {
                let entry = &event.params["entry"];
                if entry["level"] == "error" {
                    entry["text"]
                        .as_str()
                        .map(|text| match entry["url"].as_str() {
                            Some(url) if !url.is_empty() => format!("{text} ({url})"),
                            _ => text.to_owned(),
                        })
                } else {
                    None
                }
            }
            _ => None,
        };
        let Some(message) = message else {
            return Ok(());
        };
        let mut live = self.live();
        if !live.active {
            return Ok(());
        }
        live.js_total += 1;
        if live.js_errors.len() < MAX_JS_ERRORS {
            let page = live.current.clone();
            live.js_errors.push(JsError {
                page,
                message: message.chars().take(MAX_MESSAGE_CHARS).collect(),
            });
        }
        Ok(())
    }

    /// Fails the test with [`Report::summary`](crate::Report::summary) if the last crawl, which no test
    /// has been judged by yet, did not pass.
    async fn on_test_end(
        &self,
        _test: &TestInfo,
        _outcome: &TestOutcome,
        _page: Option<&dyn PageHandle>,
    ) -> Result<TestVerdict> {
        let mut finished = self.finished();
        Ok(match finished.as_mut() {
            Some(done) if !done.judged => {
                done.judged = true;
                if done.report.passed() {
                    TestVerdict::Keep
                } else {
                    TestVerdict::Fail(done.report.summary())
                }
            }
            _ => TestVerdict::Keep,
        })
    }
}

#[async_trait]
impl Task for Crawler {
    /// Crawls from `{"start": [...]}` (else the `start` option) and returns the
    /// report as JSON, with `resumed`. See the [crate documentation](crate) for
    /// the lines written to the sink.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`](seleniumbase_rs_plugin::PluginError::Config) for a bad input, no start address or a start
    /// address outside the scope; an error if a crawl is already running, the
    /// state file cannot be read or written, or a capability is missing. A page
    /// that fails does not stop the crawl.
    async fn run(&self, cx: &TaskContext<'_>) -> Result<Value> {
        self.crawl(cx).await
    }
}

impl Configurable for Crawler {
    const NAME: &'static str = NAME;

    fn describe() -> Metadata {
        Metadata::new(Category::Testing)
            .version(env!("CARGO_PKG_VERSION"))
            .summary("Crawls a site you may test from its links and reports broken pages and console errors")
            .capabilities([
                Capability::Task,
                Capability::PageNavigate,
                Capability::PageEvaluate,
                Capability::NetObserve,
                Capability::TestHooks,
            ])
            .optional(Capability::ArtifactsWrite)
    }

    /// Options: see [`CrawlerConfig`](crate::CrawlerConfig).
    fn configure(value: &Value) -> Result<Self> {
        Self::new(options(NAME, value)?)
    }
}
