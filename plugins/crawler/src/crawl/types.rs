//! Crawl queue state, task input parsing, and visit result types.

use std::collections::{BTreeMap, HashSet, VecDeque};

use seleniumbase_rs_plugin::{PluginError, Result};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::CrawlerConfig;
use crate::nav::scope::Matcher;
use crate::report::{Broken, JsError, Report};
use crate::state::{self, StateFile};
use crate::url::{WebUrl, normalise};

/// The most links between pages a crawl keeps; past it `edges` stops growing.
pub const MAX_EDGES: usize = 200_000;

/// The most addresses a crawl queues, loaded or waiting; past it `truncated`
/// is set. It is separate from `max_pages` so a crawl stopped by the page limit
/// keeps its queue and can be resumed with a higher limit.
pub const MAX_QUEUE: usize = 200_000;

/// The most start addresses a run accepts.
pub(crate) const MAX_STARTS: usize = 1000;

/// The state file is written at least every this many pages.
pub(crate) const SAVE_EVERY: usize = 25;

/// The input of the task: `{"start": [...], "resume": true}`.
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct TaskInput {
    /// Start addresses; without them the `start` option is used.
    pub(crate) start: Vec<String>,
    /// Whether to go on from the state file, when there is one that fits.
    pub(crate) resume: bool,
    /// Selector to wait for on each page before reading.
    pub(crate) wait_for: Option<String>,
    /// Delay in ms after navigation before reading.
    pub(crate) wait_ms: Option<u64>,
    /// Pixels to scroll down to trigger lazy loading.
    pub(crate) scroll_y: Option<i64>,
    /// Field extraction map `{ "field_name": "css_selector" }`.
    pub(crate) extract: Option<std::collections::HashMap<String, String>>,
    /// Whether to convert main content to Markdown.
    pub(crate) markdown: Option<bool>,
}

impl Default for TaskInput {
    fn default() -> Self {
        Self {
            start: Vec::new(),
            resume: true,
            wait_for: None,
            wait_ms: None,
            scroll_y: None,
            extract: None,
            markdown: None,
        }
    }
}

impl TaskInput {
    pub(crate) fn parse(input: &Value) -> Result<Self> {
        if input.is_null() {
            return Ok(Self::default());
        }
        Self::deserialize(input)
            .map_err(|error| PluginError::config_source("crawler: bad task input", error))
    }
}

/// One address waiting to be loaded.
#[derive(Clone, Debug)]
pub(crate) struct Item {
    pub(crate) url: String,
    pub(crate) depth: u32,
    pub(crate) from: Option<String>,
}

/// Mutable frontier, visited list, and counters accumulated during one crawl run.
#[derive(Debug, Default)]
pub(crate) struct Crawl {
    frontier: VecDeque<Item>,
    /// Everything ever queued, loaded or blocked: the dedup set.
    queued: HashSet<String>,
    /// What was loaded, in order, with the addresses pages ended up on.
    visited: Vec<String>,
    blocked: Vec<String>,
    /// Addresses a page ended up on after a redirect: not loaded again.
    landed: HashSet<String>,

    edges: Vec<(String, String)>,
    broken: Vec<Broken>,
    pages: usize,
    truncated: bool,
    records: Vec<Value>,
    statuses: BTreeMap<String, u16>,
    warc_pages: Vec<WarcPage>,
}

/// Captured page summary stored for WARC archive generation.
#[derive(Clone, Debug)]
pub(crate) struct WarcPage {
    pub(crate) url: String,
    pub(crate) status: u16,
    pub(crate) body: String,
}

impl Crawl {
    /// A crawl that starts at `starts`.
    pub(crate) fn fresh(starts: &[String]) -> Self {
        let mut crawl = Self::default();
        for url in starts.iter().cloned() {
            crawl.push_frontier(url, 0, None);
        }
        crawl
    }

    /// A crawl that goes on from `state`.
    pub(crate) fn resume(state: StateFile) -> Self {
        let mut crawl = Self {
            pages: state.pages,
            edges: state.edges,
            broken: state.broken,
            blocked: state.blocked,
            ..Self::default()
        };
        crawl.queued.extend(state.visited.iter().cloned());
        crawl.queued.extend(crawl.blocked.iter().cloned());
        crawl.visited = state.visited;
        for (url, depth) in state.frontier {
            crawl.push_frontier(url, depth, None);
        }
        crawl
    }

    /// Inserts `url` into the dedup set and frontier if not already queued.
    fn push_frontier(&mut self, url: String, depth: u32, from: Option<String>) -> bool {
        if self.queued.insert(url.clone()) {
            self.frontier.push_back(Item { url, depth, from });
            true
        } else {
            false
        }
    }

    /// The crawl as a state file for options that hash to `hash`.
    pub(crate) fn to_state(&self, hash: &str) -> StateFile {
        StateFile {
            version: state::VERSION,
            config_hash: hash.to_owned(),
            visited: self.visited.clone(),
            frontier: self
                .frontier
                .iter()
                .map(|item| (item.url.clone(), item.depth))
                .collect(),
            edges: self.edges.clone(),
            broken: self.broken.clone(),
            pages: self.pages,
            blocked: self.blocked.clone(),
        }
    }

    /// Queues the links of the page `page` (at `depth`) that the crawl may
    /// follow, and returns how many were new.
    pub(crate) fn follow(
        &mut self,
        matcher: &Matcher,
        config: &CrawlerConfig,
        page: &str,
        depth: u32,
        links: &[String],
    ) -> usize {
        let mut queued = 0;
        let mut seen_here = HashSet::new();
        for raw in links {
            let Some(parsed) = WebUrl::parse(raw) else {
                continue;
            };
            if !matcher.host_allows_parsed(&parsed) {
                continue;
            }
            let url = parsed.normalised();
            if url == page || !seen_here.insert(url.clone()) {
                continue;
            }
            if !matcher.path_allows_parsed(&parsed, Some(&url)) {
                continue;
            }
            let can_queue = depth < config.max_depth && !self.queued.contains(&url);
            if !can_queue {
                if self.edges.len() < MAX_EDGES {
                    self.edges.push((page.to_owned(), url));
                }
                continue;
            }
            if self.edges.len() < MAX_EDGES {
                self.edges.push((page.to_owned(), url.clone()));
            }
            if self.queued.len() >= MAX_QUEUE {
                self.truncated = true;
                continue;
            }
            if self.push_frontier(url, depth + 1, Some(page.to_owned())) {
                queued += 1;
            }
        }
        queued
    }

    /// Enqueues a single URL discovered externally (such as from `sitemap.xml`)
    /// if it passes scope/include/exclude filters and has not already been queued.
    pub(crate) fn enqueue_discovered(
        &mut self,
        matcher: &Matcher,
        config: &CrawlerConfig,
        raw: &str,
        depth: u32,
        from: &str,
    ) -> bool {
        let Some(parsed) = WebUrl::parse(raw) else {
            return false;
        };
        if !matcher.host_allows_parsed(&parsed) {
            return false;
        }
        let url = parsed.normalised();
        if !matcher.path_allows_parsed(&parsed, Some(&url)) {
            return false;
        }
        if depth > config.max_depth || self.queued.contains(&url) {
            return false;
        }
        if self.queued.len() >= MAX_QUEUE {
            self.truncated = true;
            return false;
        }
        self.push_frontier(url, depth, Some(from.to_owned()))
    }

    /// Remembers that a page ended up on `url`, so a link to it is not loaded
    /// again.
    pub(crate) fn landed_on(&mut self, url: &str) {
        self.queued.insert(url.to_owned());
        self.landed.insert(url.to_owned());

        self.visited.push(url.to_owned());
    }

    /// Takes the next unlanded URL from the frontier if under `max_pages`.
    /// When the page limit is reached, pushes the item back and marks the crawl truncated.
    pub(crate) fn next_item(&mut self, max_pages: usize) -> Option<Item> {
        while let Some(item) = self.frontier.pop_front() {
            if self.landed.contains(&item.url) {
                continue;
            }
            if self.pages >= max_pages {
                self.frontier.push_front(item);
                self.truncated = true;
                return None;
            }
            return Some(item);
        }
        None
    }

    pub(crate) fn record_blocked(&mut self, url: &str) {
        self.blocked.push(url.to_owned());
    }

    pub(crate) fn begin_visit(&mut self, url: &str) -> usize {
        let index = self.pages;
        self.pages += 1;
        self.visited.push(url.to_owned());
        index
    }

    pub(crate) fn record_broken(&mut self, url: String, from: Option<String>, status: u16) {
        self.broken.push(Broken { url, from, status });
    }

    pub(crate) fn record_extracted(&mut self, url: &str, depth: u32, extracted: &Value) {
        self.records.push(json!({
            "url": url,
            "depth": depth,
            "extracted": extracted,
        }));
    }

    pub(crate) fn record_page_status(&mut self, url: &str, status: u16) {
        self.statuses.insert(url.to_owned(), status);
    }

    pub(crate) fn record_warc_page(&mut self, url: String, status: u16, body: String) {
        self.warc_pages.push(WarcPage { url, status, body });
    }

    pub(crate) fn should_save(&self, unsaved: usize, save_every: usize) -> bool {
        const SAVE_STRIDE_DIVISOR: usize = 20;
        unsaved >= save_every.max(self.pages / SAVE_STRIDE_DIVISOR)
    }

    /// Consumes the crawl and produces its final [`Report`] along with the
    /// captured status map and WARC page payloads without cloning them.
    pub(crate) fn into_report(
        self,
        config: &CrawlerConfig,
        js_errors: Vec<JsError>,
        js_errors_total: usize,
    ) -> (Report, BTreeMap<String, u16>, Vec<WarcPage>) {
        let broken_urls: HashSet<&str> = self.broken.iter().map(|b| b.url.as_str()).collect();
        let reached: HashSet<&str> = self
            .visited
            .iter()
            .map(String::as_str)
            .filter(|url| !broken_urls.contains(url))
            .collect();
        let mut unreached: Vec<String> = Vec::new();
        for url in &config.expect.must_reach {
            if let Some(normal) = normalise(url)
                && !reached.contains(normal.as_str())
                && !unreached.contains(&normal)
            {
                unreached.push(normal);
            }
        }
        let report = Report {
            pages: self.pages,
            edges: self.edges,
            broken: self.broken,
            js_errors,
            js_errors_total,
            unreached,
            robots_blocked: self.blocked.len(),
            truncated: self.truncated,
            no_console_errors: config.expect.no_console_errors,
            records: self.records,
        };
        (report, self.statuses, self.warc_pages)
    }
}

/// What the page script found.
pub(crate) struct Landed {
    pub(crate) url: String,
    pub(crate) title: String,
    pub(crate) status: Option<u16>,
    pub(crate) links: Vec<String>,
    pub(crate) nofollow: bool,
    pub(crate) extracted: Option<Value>,
    pub(crate) markdown: Option<String>,
}

/// How one visit went.
pub(crate) enum Visit {
    Page(Box<Landed>),
    /// The page was not read. `broken` says whether that counts as a broken
    /// link (the navigation failed) or not (a plugin cancelled it, or the
    /// page could not be read).
    Failed {
        error: String,
        broken: bool,
    },
}

pub(crate) fn shown(value: &Value) -> String {
    const MAX_SHOWN_CHARS: usize = 200;
    value.to_string().chars().take(MAX_SHOWN_CHARS).collect()
}

pub(crate) struct VisitOptions<'a> {
    pub(crate) wait_for: Option<&'a str>,
    pub(crate) wait_ms: Option<u64>,
    pub(crate) scroll_y: Option<i64>,
    pub(crate) extract: Option<&'a std::collections::HashMap<String, String>>,
    pub(crate) markdown: bool,
}
