//! [`Crawler`] state, breadth-first walk loop, sitemap seeding, and async state I/O.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use seleniumbase_rs_plugin::{BrowserHandle, PageHandle, PluginError, Result, TaskContext};
use serde_json::{Value, json};

use crate::config::{CrawlerConfig, NAME, bad};
use crate::nav::robots::Robots;
use crate::nav::scope::Matcher;
use crate::report::{JsError, Report};
use crate::state::{self, Loaded};
use crate::url::{WebUrl, normalise};

use super::artifacts::{ArtifactTargets, persist_artifacts};
use super::page::{
    build_page_script, fetch_robots_page, fetch_sitemap_page, record_landed, visit_page,
};
use super::types::{Crawl, MAX_STARTS, SAVE_EVERY, TaskInput, Visit, VisitOptions};

/// What the hooks know about the crawl that is running.
#[derive(Debug, Default)]
pub(super) struct Live {
    pub(super) active: bool,
    /// The address the crawl is on, for console errors.
    pub(super) current: Option<String>,
    pub(super) matcher: Option<Arc<Matcher>>,
    /// The statuses of the documents the host reported.
    pub(super) statuses: HashMap<String, u16>,
    pub(super) js_errors: Vec<JsError>,
    pub(super) js_total: usize,
}

/// The report of the last crawl, and whether a test has been judged by it.
#[derive(Debug)]
pub(super) struct Finished {
    pub(super) report: Report,
    pub(super) judged: bool,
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

    pub(super) fn live(&self) -> MutexGuard<'_, Live> {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.live)
    }

    pub(super) fn finished(&self) -> MutexGuard<'_, Option<Finished>> {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.finished)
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
        let input = TaskInput::parse(cx.input())?;
        let starts = self.starts(&input)?;
        let matcher = Arc::new(Matcher::new(&self.config, &starts));
        for start in &starts {
            if !matcher.host_allows(start) {
                return Err(bad(format!(
                    "the start address `{start}` is outside the crawl scope"
                )));
            }
        }
        let needs_artifacts = self.config.report_output.is_some()
            || self.config.warc_output.is_some()
            || self.config.graph_output.is_some();
        let artifacts = if needs_artifacts {
            Some(cx.artifacts_shared(NAME)?)
        } else {
            None
        };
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

        let browser = cx.plugins().guarded_browser(NAME, cx.browser())?;
        let page = browser.new_page(None).await?;
        let walked = self
            .walk(&*page, cx, &matcher, &mut crawl, &hash, &input, &starts)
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
        let (report, statuses, warc_pages) = crawl.into_report(&self.config, js_errors, js_total);
        let report = if let Some(writer) = artifacts {
            const MS_PER_SECOND: u64 = 1_000;
            self.persist_artifacts_async(
                writer,
                report,
                statuses,
                warc_pages,
                cx.clock().now_ms() / MS_PER_SECOND,
            )
            .await?
        } else {
            report
        };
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

    async fn persist_artifacts_async(
        &self,
        writer: Arc<dyn seleniumbase_rs_plugin::ArtifactWriter>,
        report: Report,
        statuses: std::collections::BTreeMap<String, u16>,
        warc_pages: Vec<super::types::WarcPage>,
        now_epoch_s: u64,
    ) -> Result<Report> {
        let targets = ArtifactTargets::from_config(&self.config);
        tokio::task::spawn_blocking(move || {
            persist_artifacts(
                &targets,
                writer.as_ref(),
                &report,
                &statuses,
                &warc_pages,
                now_epoch_s,
            )?;
            Ok(report)
        })
        .await
        .map_err(|error| PluginError::with_source("crawler: artifact write failed", error))?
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
            cx.clock().sleep(delay).await;
        }
        *navigations += 1;
    }

    /// Takes the frontier address by address until it is empty or the page
    /// limit is reached.
    #[expect(
        clippy::too_many_arguments,
        reason = "internal crawl loop splits frontier, matcher, and start URLs cleanly"
    )]
    async fn walk(
        &self,
        page: &dyn PageHandle,
        cx: &TaskContext<'_>,
        matcher: &Matcher,
        crawl: &mut Crawl,
        hash: &str,
        input: &TaskInput,
        starts: &[String],
    ) -> Result<()> {
        let config = &self.config;
        let base_delay = Duration::from_millis(config.delay_ms);
        let mut robots: HashMap<String, Robots> = HashMap::new();
        let mut navigations = 0_usize;
        let mut unsaved = 0_usize;
        if config.use_sitemaps && config.max_depth >= 1 {
            self.seed_sitemaps(
                page,
                cx,
                matcher,
                crawl,
                starts,
                base_delay,
                &mut navigations,
            )
            .await?;
        }
        let visit_opts = VisitOptions {
            wait_for: input
                .wait_for
                .as_deref()
                .or(self.config.wait_for.as_deref()),
            wait_ms: input.wait_ms.or(self.config.wait_ms),
            scroll_y: input.scroll_y.or(self.config.scroll_y),
            page_script: build_page_script(config, input),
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
                    cx.sink().record(&json!({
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
            let line = match visit_page(page, &item, &visit_opts).await? {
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
            cx.sink().record(&line)?;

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

    #[expect(
        clippy::too_many_arguments,
        reason = "internal sitemap seeding helper forwards shared crawl state"
    )]
    async fn seed_sitemaps(
        &self,
        page: &dyn PageHandle,
        cx: &TaskContext<'_>,
        matcher: &Matcher,
        crawl: &mut Crawl,
        starts: &[String],
        base_delay: Duration,
        navigations: &mut usize,
    ) -> Result<()> {
        let mut origins = BTreeSet::new();
        for start in starts {
            if let Some(parsed) = WebUrl::parse(start) {
                origins.insert(parsed.origin());
            }
        }
        for origin in origins {
            self.pause(cx, navigations, base_delay).await;
            let sitemap_url = format!("{origin}/sitemap.xml");
            self.set_current(Some(&sitemap_url));
            for discovered in fetch_sitemap_page(page, &origin).await? {
                crawl.enqueue_discovered(matcher, &self.config, &discovered, 1, &sitemap_url);
            }
        }
        Ok(())
    }
}
