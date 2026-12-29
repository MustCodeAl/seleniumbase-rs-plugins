//! Page script evaluation, link/metadata extraction, and robots.txt fetching.

use seleniumbase_rs_plugin::{PageHandle, PluginError, Result};
use serde_json::{Value, json};

use crate::config::{CrawlerConfig, HTTP_STATUS_MAX, HTTP_STATUS_MIN};
use crate::nav::robots::{AGENT, Robots};
use crate::nav::scope::Matcher;
use crate::url::normalise;

use super::types::{Crawl, Item, Landed, TaskInput, Visit, VisitOptions, shown};

const MAX_TITLE_CHARS: usize = 500;
const HTTP_CLIENT_ERROR_MIN: u64 = 400;
const HTTP_CLIENT_ERROR_MAX: u64 = 499;
const HTTP_SERVER_ERROR_MIN: u64 = 500;
const HTTP_SERVER_ERROR_MAX: u64 = 599;

/// The page script: reads the title, the status and the links of the page.
const PAGE_JS: &str = include_str!("../page.js");

/// The robots.txt script: reads the text of the document the tab is on.
const ROBOTS_JS: &str = include_str!("../robots.js");

pub(crate) fn read_landed(reply: &Value) -> Option<Landed> {
    let object = reply.as_object()?;
    let url = object.get("url")?.as_str()?.to_owned();
    let title: String = object
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .chars()
        .take(MAX_TITLE_CHARS)
        .collect();
    let status = object
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|s| u16::try_from(s).ok())
        .filter(|s| (HTTP_STATUS_MIN..=HTTP_STATUS_MAX).contains(s));
    let links = object
        .get("links")
        .and_then(Value::as_array)
        .map_or_default(|list| {
            list.iter()
                .filter_map(|link| link.as_str().map(str::to_owned))
                .collect()
        });
    let extracted = object.get("extracted").cloned();
    let markdown = object
        .get("markdown")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some(Landed {
        url,
        title,
        status,
        links,
        nofollow: object.get("nofollow").and_then(Value::as_bool) == Some(true),
        extracted,
        markdown,
    })
}

/// Pre-builds a standalone `page.js` snapshot evaluation script collecting the
/// current URL, title, navigation HTTP status, and up to `max_links` deduplicated
/// HTTP(S) anchor URLs.
#[must_use]
pub fn page_snapshot_script(max_links: usize) -> String {
    let req = json!({
        "max_links": max_links,
        "extract": Value::Null,
        "markdown": false,
    });
    format!("({PAGE_JS})({req})")
}

/// Pre-builds the invariant `PAGE_JS` invocation string once per crawl run.
pub(crate) fn build_page_script(config: &CrawlerConfig, input: &TaskInput) -> String {
    let req = json!({
        "max_links": config.max_links,
        "extract": input.extract.as_ref().or(config.extract.as_ref()),
        "markdown": input.markdown.unwrap_or(config.markdown),
    });
    format!("({PAGE_JS})({req})")
}

/// Opens `item` and reads the page. Only a missing capability is an `Err`.
pub(crate) async fn visit_page(
    page: &dyn PageHandle,
    item: &Item,
    options: &VisitOptions<'_>,
) -> Result<Visit> {
    match page.navigate(&item.url).await {
        Ok(()) => {}
        Err(error @ PluginError::Capability { .. }) => return Err(error),
        Err(error @ PluginError::NavigationCancelled { .. }) => {
            return Ok(Visit::Failed {
                error: error.to_string(),
                broken: false,
            });
        }
        // Mark unreachable pages as broken so behavior matches Python SeleniumBase's 404 accounting.
        Err(error) => {
            return Ok(Visit::Failed {
                error: error.to_string(),
                broken: true,
            });
        }
    }

    if let Some(sel) = options.wait_for {
        let escaped = sel.replace('\\', "\\\\").replace('"', "\\\"");
        let wait_script = format!(
            r#"(async () => {{
                const isXpath = "{escaped}".startsWith("//") || "{escaped}".startsWith("(//");
                const start = Date.now();
                while (Date.now() - start < 10000) {{
                    const el = isXpath
                        ? document.evaluate("{escaped}", document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null).singleNodeValue
                        : document.querySelector("{escaped}");
                    if (el) return true;
                    await new Promise(r => setTimeout(r, 50));
                }}
                return false;
            }})()"#
        );
        if page.evaluate(&wait_script).await.is_err() {
            // Best-effort wait before page extraction.
        }
    }

    if let Some(scroll_px) = options.scroll_y {
        let scroll_script = format!("window.scrollBy(0, {scroll_px})");
        if page.evaluate(&scroll_script).await.is_err() {
            // Best-effort scroll before page extraction.
        }
    }

    if let Some(delay) = options.wait_ms {
        let delay_script = format!(r"(new Promise(r => setTimeout(r, {delay})))");
        if page.evaluate(&delay_script).await.is_err() {
            // Best-effort settle delay before page extraction.
        }
    }

    let reply = match page.evaluate(&options.page_script).await {
        Ok(reply) => reply,
        Err(error @ PluginError::Capability { .. }) => return Err(error),
        Err(error) => {
            return Ok(Visit::Failed {
                error: error.to_string(),
                broken: false,
            });
        }
    };
    Ok(match read_landed(&reply) {
        Some(landed) if landed.url.starts_with("chrome-error:") => Visit::Failed {
            error: "the page did not load".to_owned(),
            broken: true,
        },
        Some(landed) => Visit::Page(Box::new(landed)),
        None => Visit::Failed {
            error: format!("unexpected reply from the page: {}", shown(&reply)),
            broken: false,
        },
    })
}

/// Takes in a page that was read: records its problems, queues its links,
/// and returns the line for the sink.
pub(crate) fn record_landed(
    crawl: &mut Crawl,
    matcher: &Matcher,
    config: &CrawlerConfig,
    recorded_status: Option<u16>,
    item: &Item,
    index: usize,
    landed: Landed,
) -> Value {
    let final_url = normalise(&landed.url).unwrap_or_else(|| item.url.clone());
    let status = landed.status.or(recorded_status);
    if final_url != item.url {
        crawl.landed_on(&final_url);
    }
    let mut line = json!({
        "index": index,
        "url": item.url,
        "depth": item.depth,
        "from": item.from,
        "status": status,
        "title": landed.title,
        "links": landed.links.len(),
    });
    let mut queued = 0;
    if !matcher.host_allows(&final_url) {
        line["error"] = json!(format!(
            "redirected to {final_url}, which is outside the crawl scope"
        ));
    } else if landed.nofollow && config.respect_robots {
        line["nofollow"] = json!(true);
    } else {
        queued = crawl.follow(matcher, config, &final_url, item.depth, &landed.links);
    }
    line["queued"] = json!(queued);
    if final_url != item.url {
        line["final_url"] = json!(final_url);
    }
    if let Some(extracted) = &landed.extracted {
        line["extracted"] = extracted.clone();
        crawl.record_extracted(&item.url, item.depth, extracted);
    }
    if let Some(md) = &landed.markdown {
        line["markdown"] = json!(md);
    }
    if let Some(status) = status {
        crawl.record_page_status(&item.url, status);
        if status > config.expect.max_status {
            crawl.record_broken(item.url.clone(), item.from.clone(), status);
        }
    }
    if config.warc_output.is_some() {
        const HTTP_STATUS_OK: u16 = 200;
        let body = landed.markdown.unwrap_or(landed.title);
        crawl.record_warc_page(final_url, status.unwrap_or(HTTP_STATUS_OK), body);
    }
    line
}

/// Fetches `<origin>/sitemap.xml` in `page` and returns parsed `<loc>` URLs.
/// Missing/non-XML responses return an empty list; missing capabilities fail.
pub(crate) async fn fetch_sitemap_page(page: &dyn PageHandle, origin: &str) -> Result<Vec<String>> {
    const SITEMAP_JS: &str = r#"(() => {
        const doc = document.documentElement ? document.documentElement.outerHTML : "";
        const text = document.body ? (document.body.innerText || document.body.textContent || "") : "";
        return doc.includes("<loc>") ? doc : text;
    })()"#;
    let url = format!("{origin}/sitemap.xml");
    match page.navigate(&url).await {
        Ok(()) => {}
        Err(error @ PluginError::Capability { .. }) => return Err(error),
        Err(_) => return Ok(Vec::new()),
    }
    let reply = match page.evaluate(SITEMAP_JS).await {
        Ok(reply) => reply,
        Err(error @ PluginError::Capability { .. }) => return Err(error),
        Err(_) => return Ok(Vec::new()),
    };
    let xml = reply.as_str().unwrap_or_default();
    Ok(crate::sitemap::parse_sitemap_urls(xml))
}

/// Reads robots.txt of `origin` by opening it in the tab, as any visitor
/// would, so the proxy and privacy plugins apply to it too. A 4xx answer
/// means no rules; a 5xx answer or no answer means the site is closed.
pub(crate) async fn fetch_robots_page(page: &dyn PageHandle, origin: &str) -> Result<Robots> {
    let url = format!("{origin}/robots.txt");
    match page.navigate(&url).await {
        Ok(()) => {}
        Err(error @ PluginError::Capability { .. }) => return Err(error),
        Err(_) => return Ok(Robots::disallow_all()),
    }
    let reply = match page.evaluate(&format!("({ROBOTS_JS})()")).await {
        Ok(reply) => reply,
        Err(error @ PluginError::Capability { .. }) => return Err(error),
        Err(_) => return Ok(Robots::disallow_all()),
    };
    let status = reply.get("status").and_then(Value::as_u64);
    let text = reply
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or_default();
    Ok(match status {
        Some(HTTP_SERVER_ERROR_MIN..=HTTP_SERVER_ERROR_MAX) => Robots::disallow_all(),
        Some(HTTP_CLIENT_ERROR_MIN..=HTTP_CLIENT_ERROR_MAX) => Robots::allow_all(),
        _ => Robots::parse(text, AGENT),
    })
}
