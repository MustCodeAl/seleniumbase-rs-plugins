//! [`Crawler`] plugin implementation, breadth-first walk loop, and async state I/O.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use seleniumbase_rs_plugin::{
    BrowserHandle, Capability, Category, Configurable, Metadata, NavDecision, Navigation,
    NetworkInterest, PageHandle, PathScope, Plugin, PluginError, ProtocolEvent, RequestFilter,
    Requirements, ResourceKind, ResponseView, Result, Task, TaskContext, TestInfo, TestOutcome,
    TestVerdict, async_trait, config::options,
};
use serde_json::{Value, json};

use crate::config::{CrawlerConfig, NAME, bad};
use crate::nav::robots::Robots;
use crate::nav::scope::Matcher;
use crate::report::{JsError, MAX_JS_ERRORS, Report};
use crate::state::{self, Loaded};
use crate::url::{WebUrl, normalise};

use super::page::{fetch_robots_page, record_landed, visit_page};
use super::types::{Crawl, MAX_STARTS, SAVE_EVERY, TaskInput, Visit, VisitOptions};

/// The DevTools events the plugin reads console errors from.
static EVENTS: [&str; 2] = ["Runtime.exceptionThrown", "Log.entryAdded"];

/// The most document statuses kept while a crawl runs.
const MAX_STATUSES: usize = 10_000;

/// The longest console message kept.
const MAX_MESSAGE_CHARS: usize = 500;

/// What the hooks know about the crawl that is running.
#[derive(Debug, Default)]
struct Live {
    active: bool,
    /// The address the crawl is on, for console errors.
    current: Option<String>,
    matcher: Option<Arc<Matcher>>,
    /// The statuses of the documents the host reported.
    statuses: HashMap<String, u16>,
    js_errors: Vec<JsError>,
    js_total: usize,
}

/// The report of the last crawl, and whether a test has been judged by it.
#[derive(Debug)]
struct Finished {
    report: Report,
    judged: bool,
}

/// Marks the crawl as over when dropped, however the run ended.
struct RunGuard<'a>(&'a Crawler);

impl Drop for RunGuard<'_> {
    fn drop(&mut self) {
        let mut live = self.0.live();
        live.active = false;
        live.current = None;
        live.matcher = None;
    }
}

/// The crawler plugin. See the [crate documentation](crate).
#[derive(Debug)]
pub struct Crawler {
    config: CrawlerConfig,
    live: Mutex<Live>,
    finished: Mutex<Option<Finished>>,
}

impl Crawler {
    /// Builds the plugin from `config`.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] for a start address that is not `http(s)`, a
    /// bad host or glob, or a limit out of range.
    pub fn new(config: CrawlerConfig) -> Result<Self> {
        config.check()?;
        Ok(Self {
            config,
            live: Mutex::default(),
            finished: Mutex::default(),
        })
    }

    /// The options the plugin was built with.
    #[must_use]
    pub fn config(&self) -> &CrawlerConfig {
        &self.config
    }

    /// The report of the last finished crawl, if there was one.
    #[must_use]
    pub fn report(&self) -> Option<Report> {
        self.finished().as_ref().map(|done| done.report.clone())
    }

    /// Whether a crawl is running.
    #[must_use]
    pub fn running(&self) -> bool {
        self.live().active
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn finished(&self) -> MutexGuard<'_, Option<Finished>> {
        self.finished.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts a crawl with `matcher`; one crawl runs at a time.
    fn begin(&self, matcher: &Arc<Matcher>) -> Result<RunGuard<'_>> {
        let mut live = self.live();
        if live.active {
            return Err(PluginError::other("crawler: a crawl is already running"));
        }
        *live = Live {
            active: true,
            matcher: Some(Arc::clone(matcher)),
            ..Live::default()
        };
        Ok(RunGuard(self))
    }

    fn set_current(&self, url: Option<&str>) {
        self.live().current = url.map(str::to_owned);
    }

    /// The status the host reported for the document at `url`.
    fn recorded_status(&self, url: &str) -> Option<u16> {
        self.live().statuses.get(url).copied()
    }
}

#[async_trait]
impl Plugin for Crawler {
    fn name(&self) -> &str {
        NAME
    }

    fn requirements(&self) -> Requirements {
        Requirements::CHROMIUM_ONLY
    }

    /// The metadata of [`Configurable::describe`], plus read and write access
    /// to the `state_file` (and the temporary file beside it) when there is one.
    fn metadata(&self) -> Metadata {
        let mut metadata = Self::describe();
        if let Some(path) = &self.config.state_file {
            let paths = vec![path.clone(), state::temp_path(path)];
            metadata = metadata
                .capability(Capability::HostFsRead(PathScope::Declared(vec![
                    path.clone(),
                ])))
                .capability(Capability::HostFsWrite(PathScope::Declared(paths)));
        }
        metadata
    }

    fn network(&self) -> NetworkInterest {
        NetworkInterest::none().observe(RequestFilter::any().kinds([ResourceKind::Document]))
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

    /// Fails the test with [`Report::summary`] if the last crawl, which no test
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
    /// [`PluginError::Config`] for a bad input, no start address or a start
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
    }

    /// Options: see [`CrawlerConfig`].
    fn configure(value: &Value) -> Result<Self> {
        Self::new(options(NAME, value)?)
    }
}

impl Crawler {
    /// The start addresses of this run, normalised and without duplicates.
    fn starts(&self, input: &TaskInput) -> Result<Vec<String>> {
        let given = if input.start.is_empty() {
            &self.config.start
        } else {
            &input.start
        };
        if given.is_empty() {
            return Err(bad(
                "give `start` addresses in the options or in the task input",
            ));
        }
        if given.len() > MAX_STARTS {
            return Err(bad(format!(
                "too many start addresses (at most {MAX_STARTS})"
            )));
        }
        let mut starts: Vec<String> = Vec::new();
        for url in given {
            let normal = normalise(url)
                .ok_or_else(|| bad(format!("`{url}` is not an http or https address")))?;
            if !starts.contains(&normal) {
                starts.push(normal);
            }
        }
        Ok(starts)
    }

    /// The task: crawls from the start addresses and returns the report.
    pub(crate) async fn crawl(&self, cx: &TaskContext<'_>) -> Result<Value> {
        let input = TaskInput::parse(cx.input)?;
        let starts = self.starts(&input)?;
        let matcher = Arc::new(Matcher::new(&self.config, &starts));
        for start in &starts {
            if !matcher.host_allows(start) {
                return Err(bad(format!(
                    "the start address `{start}` is outside the crawl scope"
                )));
            }
        }
        let hash = state::config_hash(&json!({
            "start": starts,
            "scope": self.config.scope,
            "include": self.config.include,
            "exclude": self.config.exclude,
            "max_depth": self.config.max_depth,
            "respect_robots": self.config.respect_robots,
        }));
        let _run = self.begin(&matcher)?;

        let mut ignored = None;
        let mut resumed = None;
        if let Some(path) = self.config.state_file.clone()
            && input.resume
        {
            let hash_owned = hash.clone();
            let loaded = tokio::task::spawn_blocking(move || state::load(&path, &hash_owned))
                .await
                .map_err(|error| PluginError::with_source("crawler: state load failed", error))??;
            match loaded {
                Loaded::Resume(state) => resumed = Some(Crawl::resume(state)),
                Loaded::Other(why) => ignored = Some(why),
                Loaded::Missing => {}
            }
        }
        let did_resume = resumed.is_some();
        let mut crawl = resumed.unwrap_or_else(|| Crawl::fresh(&starts));
        // Save before opening a browser so an unwritable state path fails immediately instead of after crawling.
        self.save_async(&crawl, &hash).await?;

        let browser = cx.plugins.guarded_browser(NAME, cx.browser)?;
        let page = browser.new_page(None).await?;
        let walked = self
            .walk(&*page, cx, &matcher, &mut crawl, &hash, &input)
            .await;
        // Close the tab unconditionally because this crawl owns it even if walking fails.
        if page.close().await.is_err() {
            // Best-effort tab cleanup; preserve walk/save outcomes.
        }
        let saved = self.save_async(&crawl, &hash).await;
        walked?;
        saved?;

        let (js_errors, js_total) = {
            let live = self.live();
            (live.js_errors.clone(), live.js_total)
        };
        let report = crawl.report(&self.config, js_errors, js_total);
        let mut summary = report.to_json();
        summary["resumed"] = json!(did_resume);
        if let Some(why) = ignored {
            summary["state_ignored"] = json!(format!("the state file was ignored: {why}"));
        }
        *self.finished() = Some(Finished {
            report,
            judged: false,
        });
        Ok(summary)
    }

    async fn save_async(&self, crawl: &Crawl, hash: &str) -> Result<()> {
        let Some(path) = self.config.state_file.clone() else {
            return Ok(());
        };
        let state_file = crawl.to_state(hash);
        tokio::task::spawn_blocking(move || state::save(&path, &state_file))
            .await
            .map_err(|error| PluginError::with_source("crawler: state save failed", error))?
    }

    /// Waits `delay` unless this is the first navigation.
    async fn pause(&self, cx: &TaskContext<'_>, navigations: &mut usize, delay: Duration) {
        if *navigations > 0 && !delay.is_zero() {
            cx.clock.sleep(delay).await;
        }
        *navigations += 1;
    }

    /// Takes the frontier address by address until it is empty or the page
    /// limit is reached.
    async fn walk(
        &self,
        page: &dyn PageHandle,
        cx: &TaskContext<'_>,
        matcher: &Matcher,
        crawl: &mut Crawl,
        hash: &str,
        input: &TaskInput,
    ) -> Result<()> {
        let config = &self.config;
        let base_delay = Duration::from_millis(config.delay_ms);
        let mut robots: HashMap<String, Robots> = HashMap::new();
        let mut navigations = 0_usize;
        let mut unsaved = 0_usize;
        let visit_opts = VisitOptions {
            wait_for: input
                .wait_for
                .as_deref()
                .or(self.config.wait_for.as_deref()),
            wait_ms: input.wait_ms.or(self.config.wait_ms),
            scroll_y: input.scroll_y.or(self.config.scroll_y),
            extract: input.extract.as_ref().or(self.config.extract.as_ref()),
            markdown: input.markdown.unwrap_or(self.config.markdown),
        };

        while let Some(item) = crawl.next_item(config.max_pages) {
            let Some(parsed) = WebUrl::parse(&item.url) else {
                continue;
            };
            let mut delay = base_delay;
            if config.respect_robots {
                let origin = parsed.origin();
                if !robots.contains_key(&origin) {
                    self.pause(cx, &mut navigations, delay).await;
                    let robots_url = format!("{origin}/robots.txt");
                    self.set_current(Some(&robots_url));
                    let rules = fetch_robots_page(page, &origin).await?;
                    robots.insert(origin.clone(), rules);
                }
                let rules = &robots[&origin];
                if let Some(extra) = rules.crawl_delay() {
                    delay = delay.max(extra);
                }
                if !rules.allows(&parsed.path_and_query()) {
                    crawl.record_blocked(&item.url);
                    cx.sink.record(&json!({
                        "url": item.url,
                        "depth": item.depth,
                        "from": item.from,
                        "skipped": "robots.txt",
                    }))?;
                    continue;
                }
            }
            self.pause(cx, &mut navigations, delay).await;

            let index = crawl.begin_visit(&item.url);
            self.set_current(Some(&item.url));
            let line = match visit_page(page, &self.config, &item, &visit_opts).await? {
                Visit::Failed { error, broken } => {
                    if broken {
                        const SYNTHETIC_NOT_FOUND_STATUS: u16 = 404;
                        crawl.record_broken(
                            item.url.clone(),
                            item.from.clone(),
                            SYNTHETIC_NOT_FOUND_STATUS,
                        );
                    }
                    json!({
                        "index": index,
                        "url": item.url,
                        "depth": item.depth,
                        "from": item.from,
                        "error": error,
                    })
                }
                Visit::Page(landed) => {
                    let final_norm = normalise(&landed.url).unwrap_or_else(|| item.url.clone());
                    let status = self.recorded_status(&final_norm);
                    record_landed(crawl, matcher, &self.config, status, &item, index, *landed)
                }
            };
            cx.sink.record(&line)?;

            if config.state_file.is_some() {
                unsaved += 1;
                if crawl.should_save(unsaved, SAVE_EVERY) {
                    self.save_async(crawl, hash).await?;
                    unsaved = 0;
                }
            }
        }
        Ok(())
    }
}
