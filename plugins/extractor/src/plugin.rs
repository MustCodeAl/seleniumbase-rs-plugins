//! [`Plugin`], [`JobRunner`], [`Task`], and [`Configurable`] implementations for [`Extractor`].

use seleniumbase_rs_plugin::{
    BrowserHandle, Capability, Category, Configurable, JobRunner, Metadata, PageHandle, Plugin,
    PluginError, Requirements, Result, Task, TaskContext, async_trait, config::options,
};
use serde_json::{Value, json};

use crate::request::{Request, TaskInput};
use crate::{Extractor, NAME};

#[async_trait]
impl Plugin for Extractor {
    fn name(&self) -> &str {
        NAME
    }

    fn requirements(&self) -> Requirements {
        Requirements::empty()
    }

    fn metadata(&self) -> Metadata {
        let mut meta = Self::describe();
        if self.config().auto_save {
            meta = meta.capability(Capability::ArtifactsWrite);
        }
        meta
    }

    fn task(&self) -> Option<&dyn Task> {
        Some(self)
    }

    fn job_runner(&self) -> Option<&dyn JobRunner> {
        Some(self)
    }
}

#[async_trait]
impl JobRunner for Extractor {
    /// Runs a [`Request`] in `page`, which the caller opened: it opens
    /// `url` if there is one, reads the page and answers `{url, title,
    /// schema, records, problems}` and the parts asked for (`text`, `links`,
    /// `tables`, `meta`).
    async fn run_job(&self, page: &dyn PageHandle, job: &Value) -> Result<Value> {
        let request: Request = serde_json::from_value(job.clone())
            .map_err(|error| PluginError::config_source("extractor: bad job", error))?;
        self.run_request(page, &request).await
    }
}

#[async_trait]
impl Task for Extractor {
    /// Reads `{"urls": [...], "extract": {...}}` or `{"jobs": [...]}` one page
    /// after the other in one tab; `delay_ms` (default 0) pauses between pages.
    ///
    /// Each page records one line to the sink: the answer of
    /// [`run_job`](JobRunner::run_job) with its `index`, or `{index, url,
    /// error}`. A page that fails does not stop the others; a missing
    /// capability does. The summary is `{total, ok, failed, records}`.
    async fn run(&self, cx: &TaskContext<'_>) -> Result<Value> {
        let input = TaskInput::parse(cx.input())?;
        let requests = input.requests();
        for request in &requests {
            request.check_url()?;
        }
        let auto_save = input.auto_save().unwrap_or(self.config().auto_save);
        let artifacts = if auto_save {
            Some(cx.artifacts(NAME)?)
        } else {
            None
        };
        let browser = cx.plugins().guarded_browser(NAME, cx.browser())?;
        let page = browser.new_page(None).await?;
        let (mut ok, mut failed, mut records) = (0_u64, 0_u64, 0_u64);
        let mut outcome = Ok(());
        for (index, request) in requests.iter().enumerate() {
            if index > 0 && !input.delay().is_zero() {
                cx.clock().sleep(input.delay()).await;
            }
            let (line, page_ok) = match self.run_request(&*page, request).await {
                Ok(mut answer) => {
                    ok += 1;
                    records += answer["records"]
                        .as_array()
                        .map_or(0, |r| u64::try_from(r.len()).unwrap_or(u64::MAX));
                    answer["index"] = json!(index);
                    (answer, true)
                }
                Err(error @ PluginError::Capability { .. }) => {
                    outcome = Err(error);
                    break;
                }
                Err(error) => {
                    failed += 1;
                    (
                        json!({ "index": index, "url": request.url, "error": error.to_string() }),
                        false,
                    )
                }
            };
            if let Err(error) = cx.sink().record(&line) {
                outcome = Err(error);
                break;
            }
            if page_ok && let Some(writer) = artifacts {
                let bytes = match serde_json::to_vec_pretty(&line) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        outcome = Err(PluginError::with_source(
                            "extractor: failed to encode artifact JSON",
                            error,
                        ));
                        break;
                    }
                };
                if let Err(error) = writer.write(&format!("extractor/page-{index:04}.json"), &bytes)
                {
                    outcome = Err(error);
                    break;
                }
            }
        }
        // Close the tab unconditionally because this task owns it even if extraction fails.
        if page.close().await.is_err() {
            // Best-effort tab cleanup; preserve extraction outcome.
        }
        outcome?;
        Ok(json!({
            "total": requests.len(),
            "ok": ok,
            "failed": failed,
            "records": records,
        }))
    }
}

impl Configurable for Extractor {
    const NAME: &'static str = NAME;

    fn describe() -> Metadata {
        Metadata::new(Category::Core)
            .version(env!("CARGO_PKG_VERSION"))
            .summary("Finds structured data on a page (JSON-LD, tables, cards, selectors) and extracts it as JSON")
            .capabilities([
                Capability::PageEvaluate,
                Capability::PageNavigate,
                Capability::Task,
            ])
            .optional(Capability::ArtifactsWrite)
    }

    /// Options: see [`ExtractorConfig`](crate::ExtractorConfig).
    fn configure(value: &Value) -> Result<Self> {
        Self::new(options(NAME, value)?)
    }
}
