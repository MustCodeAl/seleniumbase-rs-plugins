//! Rules for the requests a browser sends, a record of the responses it gets,
//! and a task that fetches a list of URLs through it, with its cookies.
//!
//! The fetcher works on what the user's own browser session does. It does not
//! make requests the browser would not make, it does not hide anything, and it
//! sends nothing anywhere else.
//!
//! ```
//! use seleniumbase_rs_plugin::PluginSet;
//! use seleniumbase_rs_plugin_fetcher::{Fetcher, FetcherConfig};
//!
//! let config = FetcherConfig {
//!     strip: vec!["image".into(), "font".into()],
//!     block: vec!["*://ads.example.com/*".into()],
//!     capture: vec!["*/api/*".into()],
//!     ..FetcherConfig::default()
//! };
//! let fetcher = Fetcher::new(config)?;
//! let plugins = PluginSet::strict().with(fetcher)?;
//! assert_eq!(plugins.names(), ["fetcher"]);
//! # Ok::<(), seleniumbase_rs_plugin::PluginError>(())
//! ```
//!
//! # Rules and records
//!
//! Everything is declared in [`Plugin::network`]: the host runs the rules and
//! the plugin is not called for them.
//!
//! - `strip` fails the requests of some kinds of resource, `block` those whose
//!   URL matches a pattern.
//! - `headers` adds request headers, to every request or only to those that
//!   match `header_urls`.
//! - `capture` records the responses whose URL matches, up to
//!   `max_body_bytes` of each body, in a log of at most `max_captures`
//!   entries (the oldest go first). Read it with [`Fetcher::captured`] or
//!   drain it with [`Fetcher::take_captured`]. The request headers in a
//!   record are redacted for `Cookie`, `Authorization`, `Proxy-Authorization`
//!   and `Set-Cookie`: the plugin does not hold `net.sensitive`.
//!
//! `strip` and `block` overlap with the `block-resources` plugin: that one is
//! the preset, this one is for rules of your own and for the records.
//!
//! # Fetching
//!
//! The plugin is a [`JobRunner`] (`{"url": "https://..."}` gives
//! `{"url", "status", "mime", "text", "truncated"}`) and a [`Task`]
//! (`{"urls": [...]}`). Both call `fetch(url, { credentials: "include" })`
//! inside a page, so the request obeys that page's cross-origin rules, carries
//! the cookies the browser holds for the site, and goes through the proxy and
//! privacy plugins like any other. The task therefore opens each site's front
//! page first (`warm_up`, on by default) so the fetch is same-origin.
//!
//! # Not covered
//!
//! The host decides how interception works. Without it, only `strip` and
//! `block` can be applied (through `Network.setBlockedURLs`); `headers` and
//! `capture` then do nothing, and the host says so.

mod capture;
mod config;
mod job;
pub mod referrer;
mod validate;

use std::sync::Arc;

use seleniumbase_rs_plugin::{
    BrowserHandle, Capability, Category, Configurable, JobRunner, Metadata, NetRule,
    NetworkInterest, PageHandle, Plugin, PluginError, RequestFilter, Requirements, ResponseView,
    Result, Task, TaskContext, async_trait, config::options,
};
use serde_json::{Value, json};

pub use capture::Captured;
pub use config::{FetcherConfig, MAX_BODY_LIMIT, MAX_CAPTURES_LIMIT, MAX_HEADERS};
pub use job::{Job, MAX_DELAY_MS, MAX_URLS};
pub use referrer::{ReferrerPolicy, ReferrerRule, ReferrerRuleSet};

use capture::{CaptureLog, now_ms};
use job::{TaskInput, check_url, origin, read_reply};

/// The name the plugin is enabled by.
const NAME: &str = "fetcher";

/// The fetcher plugin. See the [crate documentation](crate).
#[derive(Debug)]
pub struct Fetcher {
    config: FetcherConfig,
    interest: NetworkInterest,
    log: Arc<CaptureLog>,
}

impl Fetcher {
    /// Builds the plugin from `config`.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] for an unknown resource kind in `strip`, a bad
    /// glob, a header that cannot be set, or a limit out of range.
    pub fn new(config: FetcherConfig) -> Result<Self> {
        let checked = config.check()?;
        let mut interest = NetworkInterest::none();
        if !checked.kinds.is_empty() {
            interest = interest.rule(NetRule::block(RequestFilter::any().kinds(checked.kinds)));
        }
        for glob in &config.block {
            interest = interest.rule(NetRule::block(RequestFilter::any().url(glob.as_str())));
        }
        if !config.headers.is_empty() {
            if config.header_urls.is_empty() {
                interest = interest.rule(NetRule::set_headers(
                    RequestFilter::any(),
                    config.headers.clone(),
                ));
            }
            for glob in &config.header_urls {
                interest = interest.rule(NetRule::set_headers(
                    RequestFilter::any().url(glob.as_str()),
                    config.headers.clone(),
                ));
            }
        }
        if let Some(policy) = config.referrer_policy {
            interest = interest.rule(policy.into_net_rule());
        }
        if let Some(ref rule_set) = config.referrer_rules {
            for rule in rule_set.to_net_rules()? {
                interest = interest.rule(rule);
            }
        }
        for glob in &config.capture {
            let mut filter = RequestFilter::any().url(glob.as_str());
            if config.max_body_bytes > 0 {
                filter = filter.max_body(config.max_body_bytes);
            }
            interest = interest.observe(filter);
        }
        let log = Arc::new(CaptureLog::new(config.max_captures));
        Ok(Self {
            config,
            interest,
            log,
        })
    }

    /// The options the plugin was built with.
    #[must_use]
    pub fn config(&self) -> &FetcherConfig {
        &self.config
    }

    /// The responses recorded so far, oldest first.
    #[must_use]
    pub fn captured(&self) -> Vec<Captured> {
        self.log.snapshot()
    }

    /// The responses recorded so far, oldest first, and empties the log.
    #[must_use]
    pub fn take_captured(&self) -> Vec<Captured> {
        self.log.take()
    }

    /// How many responses the log holds.
    #[must_use]
    pub fn captured_len(&self) -> usize {
        self.log.len()
    }

    /// How many records were pushed out of the log because it was full.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.log.dropped()
    }

    /// Fetches the URL of `job` in `page`.
    async fn fetch(&self, page: &dyn PageHandle, job: &Job) -> Result<Value> {
        if job.is_navigate() {
            self.fetch_navigate(page, job).await
        } else {
            let script = job.script(self.config.max_body_bytes)?;
            let reply = page.evaluate(&script).await?;
            read_reply(&reply)
        }
    }

    /// Fetches by navigating the page, waiting for dynamic DOM hydration / selector,
    /// scrolling, and capturing the rendered outer HTML and optional screenshot.
    async fn fetch_navigate(&self, page: &dyn PageHandle, job: &Job) -> Result<Value> {
        check_url(&job.url)?;
        page.navigate(&job.url).await?;

        if let Some(selector) = &job.wait_for {
            let escaped = selector.replace('\\', "\\\\").replace('"', "\\\"");
            let wait_script = format!(
                r#"(async () => {{
                    const sel = "{escaped}";
                    const isXpath = sel.startsWith("//") || sel.startsWith("(//");
                    const start = Date.now();
                    while (Date.now() - start < 10000) {{
                        const el = isXpath
                            ? document.evaluate(sel, document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null).singleNodeValue
                            : document.querySelector(sel);
                        if (el) return true;
                        await new Promise(r => setTimeout(r, 50));
                    }}
                    throw new Error("fetcher: timed out waiting for selector: " + sel);
                }})()"#
            );
            page.evaluate(&wait_script).await?;
        }

        if let Some(wait_ms) = job.wait_ms {
            let delay_script = format!(r#"(new Promise(r => setTimeout(r, {wait_ms})))"#);
            page.evaluate(&delay_script).await?;
        }

        if let Some(actions) = &job.actions {
            for action in actions {
                if let Some(click_sel) = action.get("click").and_then(Value::as_str) {
                    let escaped = click_sel.replace('\\', "\\\\").replace('"', "\\\"");
                    let click_js = format!(
                        r#"(async () => {{
                            const el = document.querySelector("{escaped}");
                            if (!el) throw new Error("fetcher: element not found to click: {escaped}");
                            el.click();
                        }})()"#
                    );
                    page.evaluate(&click_js).await?;
                } else if let Some(fill) = action.get("fill") {
                    if let (Some(sel), Some(val)) = (
                        fill.get("selector").and_then(Value::as_str),
                        fill.get("value").and_then(Value::as_str),
                    ) {
                        let escaped_sel = sel.replace('\\', "\\\\").replace('"', "\\\"");
                        let escaped_val = val.replace('\\', "\\\\").replace('"', "\\\"");
                        let fill_js = format!(
                            r#"(async () => {{
                                const el = document.querySelector("{escaped_sel}");
                                if (!el) throw new Error("fetcher: element not found to fill: {escaped_sel}");
                                el.value = "{escaped_val}";
                                el.dispatchEvent(new Event("input", {{ bubbles: true }}));
                                el.dispatchEvent(new Event("change", {{ bubbles: true }}));
                            }})()"#
                        );
                        page.evaluate(&fill_js).await?;
                    }
                } else if let Some(wait_sel) = action.get("wait_for").and_then(Value::as_str) {
                    let escaped = wait_sel.replace('\\', "\\\\").replace('"', "\\\"");
                    let wait_js = format!(
                        r#"(async () => {{
                            const start = Date.now();
                            while (Date.now() - start < 10000) {{
                                if (document.querySelector("{escaped}")) return true;
                                await new Promise(r => setTimeout(r, 50));
                            }}
                            throw new Error("fetcher: timed out waiting for selector: {escaped}");
                        }})()"#
                    );
                    page.evaluate(&wait_js).await?;
                } else if let Some(scroll_px) = action.get("scroll_y").and_then(Value::as_i64) {
                    let scroll_js = format!("window.scrollBy(0, {scroll_px})");
                    if page.evaluate(&scroll_js).await.is_err() {
                        // Best-effort scroll step while fetching.
                    }
                } else if let Some(wait_ms) = action.get("wait").and_then(Value::as_u64) {
                    let delay_js = format!(r#"(new Promise(r => setTimeout(r, {wait_ms})))"#);
                    if page.evaluate(&delay_js).await.is_err() {
                        // Best-effort delay step while fetching.
                    }
                }
            }
        }

        if job.scroll_y == Some(true) {
            let scroll_script = r#"(async () => {
                window.scrollTo(0, document.body.scrollHeight);
                await new Promise(r => setTimeout(r, 200));
            })()"#;
            if page.evaluate(scroll_script).await.is_err() {
                // Best-effort scroll before capturing HTML.
            }
        }

        let html_val = page.evaluate("document.documentElement.outerHTML").await?;
        let html_str = html_val.as_str().unwrap_or_default();

        let max = job.max_bytes.map_or(self.config.max_body_bytes, |m| {
            m.min(self.config.max_body_bytes)
        });
        let truncated = html_str.len() > max;
        let text = if truncated {
            &html_str[..max]
        } else {
            html_str
        };

        const SYNTHETIC_STATUS_OK: u16 = 200;
        let mut out = serde_json::Map::new();
        out.insert("url".to_owned(), json!(job.url));
        out.insert("status".to_owned(), json!(SYNTHETIC_STATUS_OK));
        out.insert("mime".to_owned(), json!("text/html"));
        out.insert("text".to_owned(), json!(text));
        out.insert("truncated".to_owned(), json!(truncated));

        if let Some(extract_map) = &job.extract {
            let req_json = serde_json::to_string(extract_map).unwrap_or_else(|_| "{}".to_owned());
            let extract_script = format!(
                r#"((selectors) => {{
                    const res = {{}};
                    for (const [key, sel] of Object.entries(selectors)) {{
                        try {{
                            const el = document.querySelector(sel);
                            res[key] = el ? (el.innerText || el.textContent || "").trim() : null;
                        }} catch (_) {{
                            res[key] = null;
                        }}
                    }}
                    return res;
                }})({req_json})"#
            );
            if let Ok(extracted) = page.evaluate(&extract_script).await {
                out.insert("extracted".to_owned(), extracted);
            }
        }

        if job.markdown == Some(true) {
            let md_script = r#"(async () => {
                const container = document.querySelector("article, main, #content, [role='main']") || document.body;
                const clone = container.cloneNode(true);
                const drop = clone.querySelectorAll("script, style, noscript, nav, footer, header, aside, [aria-hidden='true']");
                drop.forEach(n => n.remove());
                function nodeToMd(node) {
                    if (!node) return "";
                    if (node.nodeType === 3) return node.textContent.replace(/\s+/g, " ");
                    if (node.nodeType !== 1) return "";
                    const tag = node.tagName.toLowerCase();
                    let kids = "";
                    for (const c of node.childNodes) kids += nodeToMd(c);
                    kids = kids.trim();
                    if (!kids) return "";
                    if (tag === "h1") return "\n# " + kids + "\n";
                    if (tag === "h2") return "\n## " + kids + "\n";
                    if (tag === "h3") return "\n### " + kids + "\n";
                    if (tag === "h4" || tag === "h5" || tag === "h6") return "\n#### " + kids + "\n";
                    if (tag === "p") return "\n\n" + kids + "\n\n";
                    if (tag === "li") return "\n- " + kids;
                    if (tag === "blockquote") return "\n> " + kids + "\n";
                    if (tag === "code") return "`" + kids + "`";
                    if (tag === "pre") return "\n```\n" + kids + "\n```\n";
                    if (tag === "a" && node.href) return "[" + kids + "](" + node.href + ")";
                    if (tag === "strong" || tag === "b") return "**" + kids + "**";
                    if (tag === "em" || tag === "i") return "*" + kids + "*";
                    return kids;
                }
                return nodeToMd(clone).replace(/\n{3,}/g, "\n\n").trim();
            })()"#;
            if let Ok(md) = page.evaluate(md_script).await {
                out.insert("markdown".to_owned(), md);
            }
        }

        if job.screenshot == Some(true)
            && let Ok(shot) = page
                .send("Page.captureScreenshot", json!({ "format": "png" }))
                .await
            && let Some(data) = shot.get("data").and_then(Value::as_str)
        {
            out.insert("screenshot".to_owned(), json!(data));
        }

        Ok(Value::Object(out))
    }
}

#[async_trait]
impl Plugin for Fetcher {
    fn name(&self) -> &str {
        NAME
    }

    fn requirements(&self) -> Requirements {
        Requirements::CHROMIUM_ONLY
    }

    fn metadata(&self) -> Metadata {
        Self::describe()
    }

    fn network(&self) -> NetworkInterest {
        self.interest.clone()
    }

    async fn on_response(&self, response: &ResponseView<'_>) -> Result<()> {
        self.log.push(Captured::of(response, now_ms()));
        Ok(())
    }

    fn task(&self) -> Option<&dyn Task> {
        Some(self)
    }

    fn job_runner(&self) -> Option<&dyn JobRunner> {
        Some(self)
    }
}

#[async_trait]
impl JobRunner for Fetcher {
    /// Runs `{"url": "https://...", "max_bytes": N}` in `page`: the page
    /// fetches the address with its cookies and the answer is
    /// `{"url", "status", "mime", "text", "truncated"}`. The page must be on
    /// the site of the address (or the site must allow it), as for any
    /// `fetch` call.
    async fn run_job(&self, page: &dyn PageHandle, job: &Value) -> Result<Value> {
        self.fetch(page, &Job::parse(job)?).await
    }
}

#[async_trait]
impl Task for Fetcher {
    /// Fetches `{"urls": [...]}` one after the other in one tab.
    ///
    /// `delay_ms` (default 0) pauses between fetches. With `warm_up` (default
    /// true) the tab goes to the front page of a site before the first fetch
    /// from it, so the fetch is same-origin and carries the site's cookies;
    /// `false` fetches from wherever the tab is.
    ///
    /// Each URL records one line to the sink, `{"index", "url", "status",
    /// "mime", "text", "truncated"}` or `{"index", "url", "error"}`. A URL
    /// that fails does not stop the others; a missing capability does. The
    /// summary is `{"total", "ok", "failed", "captured"}`.
    async fn run(&self, cx: &TaskContext<'_>) -> Result<Value> {
        let input = TaskInput::parse(cx.input())?;
        let browser = cx.plugins().guarded_browser(NAME, cx.browser())?;
        let page = browser.new_page(None).await?;
        let jobs = input.jobs();
        let total = jobs.len();
        let mut here: Option<String> = None;
        let mut ok = 0_u64;
        let mut failed = 0_u64;
        let mut outcome = Ok(());
        for (index, (url, job)) in jobs.into_iter().enumerate() {
            if index > 0 && !input.delay().is_zero() {
                cx.clock().sleep(input.delay()).await;
            }
            let fetched = async {
                let site = origin(&url)?;
                if !job.is_navigate() && input.warm_up && here.as_deref() != Some(site.as_str()) {
                    page.navigate(&format!("{site}/")).await?;
                    here = Some(site);
                }
                self.fetch(&*page, &job).await
            }
            .await;
            let line = match fetched {
                Ok(mut reply) => {
                    ok += 1;
                    reply["index"] = json!(index);
                    reply["url"] = json!(url);
                    reply
                }
                Err(error @ PluginError::Capability { .. }) => {
                    outcome = Err(error);
                    break;
                }
                Err(error) => {
                    failed += 1;
                    json!({ "index": index, "url": url, "error": error.to_string() })
                }
            };
            if let Err(error) = cx.sink().record(&line) {
                outcome = Err(error);
                break;
            }
        }
        // Close the tab unconditionally because this task owns it even if fetching fails.
        if page.close().await.is_err() {
            // Best-effort tab cleanup; preserve fetch outcome.
        }
        outcome?;
        Ok(json!({
            "total": total,
            "ok": ok,
            "failed": failed,
            "captured": self.log.len(),
        }))
    }
}

impl Configurable for Fetcher {
    const NAME: &'static str = NAME;

    fn describe() -> Metadata {
        Metadata::new(Category::Core)
            .version(env!("CARGO_PKG_VERSION"))
            .summary("Sets, blocks and records requests, and fetches URLs through the browser")
            .capabilities([
                Capability::NetIntercept,
                Capability::NetObserve,
                Capability::Task,
                Capability::PageEvaluate,
                Capability::PageNavigate,
            ])
            .optional(Capability::NetBodies)
    }

    /// Options: see [`FetcherConfig`].
    fn configure(value: &Value) -> Result<Self> {
        Self::new(options(NAME, value)?)
    }
}
