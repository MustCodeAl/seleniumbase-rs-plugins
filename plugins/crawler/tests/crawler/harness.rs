use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use seleniumbase_rs_plugin::{
    ArtifactWriter, BrowserFamily, BrowserHandle, Clock, Configurable, Engine, NoPrompt,
    PageHandle, PluginError, PluginSet, Result, TaskContext, TestInfo, TestOutcome, TestVerdict,
    async_trait,
};
use seleniumbase_rs_plugin_crawler::Crawler;
use seleniumbase_rs_plugin_testing::{ManualTimer, VecSink, block_on};
use serde_json::{Value, json};

#[derive(Clone, Default)]
pub(crate) struct SitePage {
    pub(crate) status: Option<u16>,
    pub(crate) title: String,
    pub(crate) links: Vec<String>,
    pub(crate) nofollow: bool,
    /// Where the page ends up, when it redirects.
    pub(crate) landing: Option<String>,
}

#[derive(Default)]
pub(crate) struct SiteState {
    pub(crate) pages: HashMap<String, SitePage>,
    robots: HashMap<String, (u16, String)>,
    sitemaps: HashMap<String, String>,
    failing: HashSet<String>,
    pub(crate) navigated: Vec<String>,
    current: Option<String>,
    pub(crate) closed: bool,
    pub(crate) opened: usize,
}

#[derive(Clone, Default)]
pub(crate) struct Site {
    pub(crate) state: Arc<Mutex<SiteState>>,
}

fn origin_of(url: &str) -> String {
    url.splitn(4, '/').take(3).collect::<Vec<_>>().join("/")
}

impl Site {
    pub(crate) fn lock(&self) -> MutexGuard<'_, SiteState> {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.state)
    }

    pub(crate) fn page(self, url: &str, status: u16, title: &str, links: &[&str]) -> Self {
        self.page_with(
            url,
            SitePage {
                status: Some(status),
                title: title.into(),
                links: links.iter().map(|l| (*l).to_owned()).collect(),
                ..SitePage::default()
            },
        )
    }

    pub(crate) fn page_with(self, url: &str, page: SitePage) -> Self {
        self.lock().pages.insert(url.to_owned(), page);
        self
    }

    pub(crate) fn robots(self, origin: &str, status: u16, text: &str) -> Self {
        self.lock()
            .robots
            .insert(origin.to_owned(), (status, text.to_owned()));
        self
    }

    pub(crate) fn sitemap(self, origin: &str, xml: &str) -> Self {
        self.lock()
            .sitemaps
            .insert(origin.to_owned(), xml.to_owned());
        self
    }

    pub(crate) fn failing(self, url: &str) -> Self {
        self.lock().failing.insert(url.to_owned());
        self
    }

    pub(crate) fn navigated(&self) -> Vec<String> {
        self.lock().navigated.clone()
    }
}

#[async_trait]
impl PageHandle for Site {
    fn engine(&self) -> Engine {
        Engine::Cdp
    }

    async fn send(&self, _method: &str, _params: Value) -> Result<Value> {
        Ok(Value::Null)
    }

    async fn add_init_script(&self, _source: &str) -> Result<()> {
        Ok(())
    }

    async fn evaluate(&self, expression: &str) -> Result<Value> {
        let state = self.lock();
        let current = state.current.clone().unwrap_or_default();
        if expression.contains("<loc>") {
            let xml = state
                .sitemaps
                .get(&origin_of(&current))
                .cloned()
                .unwrap_or_default();
            return Ok(json!(xml));
        }
        if expression.contains("querySelectorAll") {
            let page = state.pages.get(&current).cloned().unwrap_or(SitePage {
                status: Some(404),
                title: "Not found".into(),
                ..SitePage::default()
            });
            let url = page.landing.clone().unwrap_or(current);
            let mut out = json!({
                "url": url,
                "title": page.title,
                "status": page.status,
                "links": page.links,
                "truncated": false,
                "nofollow": page.nofollow,
            });
            if expression.contains("\"extract\":{") || expression.contains("\"extract\": {") {
                out["extracted"] = json!({ "title": page.title });
            }
            if expression.contains("\"markdown\":true") || expression.contains("\"markdown\": true")
            {
                out["markdown"] = json!(format!("# {}", page.title));
            }
            return Ok(out);
        }
        if expression.contains("innerText") {
            let (status, text) = state
                .robots
                .get(&origin_of(&current))
                .cloned()
                .unwrap_or((404, String::new()));
            return Ok(json!({ "url": current, "status": status, "text": text }));
        }
        Ok(Value::Null)
    }

    async fn navigate(&self, url: &str) -> Result<()> {
        let mut state = self.lock();
        state.navigated.push(url.to_owned());
        if state.failing.contains(url) {
            return Err(PluginError::other("net::ERR_NAME_NOT_RESOLVED"));
        }
        state.current = Some(url.to_owned());
        Ok(())
    }

    async fn close(&self) -> Result<()> {
        self.lock().closed = true;
        Ok(())
    }
}

/// A browser that hands out the site as its tab.
pub(crate) struct Browser {
    pub(crate) site: Site,
}

#[async_trait]
impl BrowserHandle for Browser {
    fn engine(&self) -> Engine {
        Engine::Cdp
    }

    fn family(&self) -> BrowserFamily {
        BrowserFamily::Chromium
    }

    async fn new_page<'a>(&'a self, _url: Option<&str>) -> Result<Box<dyn PageHandle + 'a>> {
        self.site.lock().opened += 1;
        Ok(Box::new(self.site.clone()))
    }

    async fn send(&self, _method: &str, _params: Value) -> Result<Value> {
        Ok(Value::Null)
    }
}

pub(crate) struct Harness {
    pub(crate) set: PluginSet,
    pub(crate) browser: Browser,
    sink: VecSink,
    pub(crate) timer: Arc<ManualTimer>,
    clock: Clock,
    artifacts: Option<Arc<dyn ArtifactWriter>>,
}

impl Harness {
    #[expect(
        clippy::needless_pass_by_value,
        reason = "test helper accepts owned json!(...) values ergonomics across call sites"
    )]
    pub(crate) fn new(config: Value, site: Site) -> Self {
        let crawler = Crawler::configure(&config).expect("configure test crawler");
        Self::with_set(
            PluginSet::strict()
                .with(crawler)
                .expect("register test crawler"),
            site,
        )
    }

    pub(crate) fn with_set(set: PluginSet, site: Site) -> Self {
        let timer = Arc::new(ManualTimer::new());
        let timer_clone = Arc::clone(&timer);
        Self {
            set,
            browser: Browser { site },
            sink: VecSink::new(),
            clock: Clock::new(timer_clone),
            timer,
            artifacts: None,
        }
    }

    pub(crate) fn with_artifacts(mut self, artifacts: Arc<dyn ArtifactWriter>) -> Self {
        self.artifacts = Some(artifacts);
        self
    }

    pub(crate) fn cx<'a>(&'a self, input: &'a Value) -> TaskContext<'a> {
        let cx = TaskContext::new(
            &self.browser,
            input,
            &self.sink,
            &self.set,
            &self.clock,
            &NoPrompt,
        );
        match &self.artifacts {
            Some(writer) => cx.with_artifacts(Arc::clone(writer)),
            None => cx,
        }
    }

    pub(crate) fn go(&self, input: &Value) -> Result<Value> {
        let cx = self.cx(input);
        block_on(
            self.set
                .task("crawler")
                .expect("crawler task registered")
                .run(&cx),
        )
    }

    pub(crate) fn lines(&self) -> Vec<Value> {
        self.sink.lines()
    }

    pub(crate) fn navigated(&self) -> Vec<String> {
        self.browser.site.navigated()
    }

    pub(crate) fn test_end(&self) -> TestVerdict {
        let (verdict, failures) = block_on(self.set.on_test_end(
            &TestInfo::new("crawl"),
            &TestOutcome::Passed,
            None,
        ));
        assert!(failures.is_empty(), "{failures:?}");
        verdict
    }
}

/// Options for a quick crawl: no pause, no robots.txt, plus `extra`.
#[expect(
    clippy::needless_pass_by_value,
    reason = "test helper accepts owned json!(...) values across call sites"
)]
pub(crate) fn config(start: &[&str], extra: Value) -> Value {
    let mut base = json!({ "start": start, "delay_ms": 0, "respect_robots": false });
    for (key, value) in extra
        .as_object()
        .expect("extra options must be JSON object")
    {
        base[key] = value.clone();
    }
    base
}

pub(crate) fn shop() -> Site {
    Site::default()
        .page(
            "https://a.test/",
            200,
            "Home",
            &[
                "https://a.test/about",
                "https://a.test/products",
                "https://a.test/missing",
                "https://other.test/x",
                "https://a.test/about#team",
            ],
        )
        .page(
            "https://a.test/about",
            200,
            "About",
            &["https://a.test/", "https://a.test/products"],
        )
        .page(
            "https://a.test/products",
            200,
            "Products",
            &[
                "https://a.test/products/1",
                "https://a.test/products/2",
                "https://a.test/private/area",
            ],
        )
        .page(
            "https://a.test/products/1",
            200,
            "One",
            &["https://a.test/products/deep"],
        )
        .page("https://a.test/products/2", 200, "Two", &[])
        .page("https://a.test/products/deep", 200, "Deep", &[])
        .page("https://a.test/private/area", 200, "Private", &[])
}

pub(crate) fn urls(paths: &[&str]) -> Vec<String> {
    paths.iter().map(|p| format!("https://a.test{p}")).collect()
}

/// Polls `future` until it is ready, moving the timer past every pause.
pub(crate) fn finish<F: std::future::Future>(future: F, timer: &ManualTimer) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    for _ in 0..10_000 {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
        timer.advance(Duration::from_secs(120));
    }
    panic!("the crawl never finished");
}

/// An isolated temporary directory, removed when dropped.
pub(crate) struct Scratch(tempfile::TempDir);

impl Scratch {
    pub(crate) fn new(label: &str) -> Self {
        let dir = tempfile::Builder::new()
            .prefix(&format!("sbrs-crawler-test-{label}-"))
            .tempdir()
            .expect("tempdir");
        Self(dir)
    }

    pub(crate) fn file(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }
}
