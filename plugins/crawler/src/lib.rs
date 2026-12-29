//! Crawls a site you own or may test, from its links, and reports what is
//! broken: pages that do not load or answer an error status, addresses that
//! must be reachable and are not, and errors in the browser console. A test can
//! fail on that report.
//!
//! Use it only on sites you own or have permission to test. It follows plain
//! `<a href>` links with `http` and `https` addresses; it never clicks, submits
//! a form or runs a page's scripts on purpose. It reads `robots.txt` and obeys
//! it unless you turn that off, waits between pages (`delay_ms`, one second by
//! default) and stops at `max_pages`.
//!
//! ```
//! use seleniumbase_rs_plugin::PluginSet;
//! use seleniumbase_rs_plugin_crawler::{Crawler, CrawlerConfig};
//!
//! let config = CrawlerConfig {
//!     start: vec!["https://example.com/".into()],
//!     max_depth: 2,
//!     max_pages: 100,
//!     ..CrawlerConfig::default()
//! };
//! let crawler = Crawler::new(config)?;
//! let plugins = PluginSet::strict().with(crawler)?;
//! assert_eq!(plugins.names(), ["crawler"]);
//! assert_eq!(plugins.task_names(), ["crawler"]);
//! # Ok::<(), seleniumbase_rs_plugin::PluginError>(())
//! ```
//!
//! # The crawl
//!
//! The plugin is a [`Task`](seleniumbase_rs_plugin::Task) (`sbrs plugin run crawler`). The input is
//! `{"start": [...], "resume": true}`; without `start` the `start` option is
//! used. One tab does the work, breadth first, one navigation at a time:
//!
//! 1. Each address is checked against `robots.txt` of its site. The file is
//!    opened in the tab like any page, so the proxy and privacy plugins apply
//!    to it. A 4xx answer means no rules, a 5xx answer or none means the site
//!    is closed to the crawl. Groups for `sbrs` come before `*`, the longest
//!    rule wins, `Allow` wins a tie and a `Crawl-delay` (at most a minute)
//!    makes the pause longer.
//! 2. The page is opened and one script reads its title, its HTTP status
//!    (from the navigation timing entry, else from the response the host
//!    reported) and its `a[href]` links with an `http(s)` address. A page with
//!    `<meta name="robots" content="nofollow">` is read but its links are not
//!    followed.
//! 3. Each link is normalised (lower-case scheme and host, no default port, no
//!    fragment, dot segments resolved) and dropped when it is already known,
//!    outside the `scope`, not matched by `include` or matched by `exclude`.
//!    The rest wait in line at one depth more.
//!
//! A link outside the scope is never navigated: the crawl does not queue it and
//! the plugin's `before_navigate` hook cancels such a navigation
//! (`<url> is outside the crawl scope`) while a crawl runs. A page that
//! redirects out of the scope is recorded and its links are not followed.
//!
//! # Records and the report
//!
//! Each page writes one line to the sink: `{"index", "url", "depth", "from",
//! "status", "title", "links", "queued"}`, with `final_url` after a redirect,
//! `nofollow`, or `error` (and no `status`) when the page could not be read. A
//! page that robots.txt keeps away writes `{"url", "depth", "from", "skipped":
//! "robots.txt"}`. The task returns the [`Report`] as JSON: `pages`, `edges`
//! (a count), `broken` (`{url, from, status}`), `js_errors`, `unreached`,
//! `robots_blocked`, `truncated`, `passed` and `summary`.
//!
//! A page is **broken** when its status is above `expect.max_status` (399, so
//! every 4xx and 5xx; Python SeleniumBase counts only 404) or when it does not
//! load (counted as 404, as in Python). The text of [`Report::summary`] is the
//! text of Python's `assert_no_404_errors`.
//!
//! # As a test plugin
//!
//! The plugin holds [`Capability::TestHooks`](seleniumbase_rs_plugin::Capability::TestHooks). After a crawl, the next
//! `on_test_end` fails the test with [`Report::summary`] unless the report
//! [`passed`](Report::passed): no broken page, every `expect.must_reach`
//! address reached, and no console error when `expect.no_console_errors` is
//! set. Console errors come from the DevTools events `Runtime.exceptionThrown`
//! and `Log.entryAdded` (level `error`), which the host delivers to the plugin.
//!
//! # Resuming
//!
//! With `state_file` the crawl is written down (to a temporary file that is
//! renamed over the old one) every few pages and when the run ends, and a later
//! run goes on from it, but only when the options that decide which pages are
//! crawled (`start`, `scope`, `include`, `exclude`, `max_depth`,
//! `respect_robots`) are the same. Another file is ignored and overwritten;
//! `max_pages`, `delay_ms` and `expect` may change between runs.
//!
//! # Not covered
//!
//! Only pages are checked. Images, scripts and stylesheets are not requested
//! on their own, and links outside the scope are counted nowhere: Python
//! SeleniumBase sends a HEAD request for every link, this crawler never leaves
//! the scope. One crawl runs at a time per plugin. When `report_output`,
//! `warc_output`, or `graph_output` is set, the plugin declares
//! [`Capability::ArtifactsWrite`](seleniumbase_rs_plugin::Capability::ArtifactsWrite)
//! and persists those artifacts via [`TaskContext::artifacts`](seleniumbase_rs_plugin::TaskContext::artifacts).

mod config;
mod crawl;
mod crawlee;
pub mod graph;
mod nav;
mod report;
pub mod sitemap;
mod state;
mod url;
pub mod warc;

pub use crawlee::{autoscaled, proxy, request, router, session_pool, statistics, storages};

pub use autoscaled::{AcquireDecision, AutoscaledPool, ConcurrencySettings, TaskOutcome};
pub use config::{
    CrawlerConfig, Expect, MAX_DELAY_MS, MAX_DEPTH_LIMIT, MAX_LINKS_LIMIT, MAX_LIST,
    MAX_PAGES_LIMIT, Scope,
};
pub use crawl::{Crawler, MAX_EDGES, MAX_QUEUE, page_snapshot_script};
pub use graph::{
    LinkGraphDiff, LinkGraphStore, LinkPageRecord, LinkStatusChange, MAX_GRAPH_BYTES,
    PageRankMetric,
};
pub use proxy::{ProxyConfiguration, ProxyInfo, ProxyTier, redact_proxy_url};
pub use report::{Broken, JsError, MAX_JS_ERRORS, Report};
pub use request::{CrawlRequest, DEFAULT_MAX_RETRIES, EnqueueFilter, EnqueueStrategy};
pub use router::{CrawlContext, CrawlRouter, RouteHandler, RouteOutcome};
pub use session_pool::{
    CrawlSession, DEFAULT_BLOCKED_STATUS_CODES, DEFAULT_ERROR_SCORE_DECREMENT,
    DEFAULT_MAX_ERROR_SCORE, DEFAULT_MAX_POOL_SIZE, DEFAULT_MAX_USAGE_COUNT, SessionPool,
    SessionPoolConfig, SessionState,
};
pub use sitemap::parse_sitemap_urls;
pub use statistics::{CrawlStatistics, CrawlStatisticsSnapshot};
pub use storages::{
    Dataset, EnqueueReport, KeyValueStore, MAX_STORAGE_BYTES, QueueOrder, ReclaimOutcome,
    RequestQueue, StorageError,
};
pub use warc::{WarcRecordType, WarcWriter};
