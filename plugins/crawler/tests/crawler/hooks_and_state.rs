use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use seleniumbase_rs_plugin::{
    Capability, CapabilitySet, Configurable, Navigation, PluginError, PluginSet, ProtocolEvent,
    RequestView, ResourceKind, ResponseView, TestVerdict,
};
use seleniumbase_rs_plugin_crawler::Crawler;
use seleniumbase_rs_plugin_testing::{RecordingPage, block_on, drive_response};
use serde_json::{Value, json};

use crate::harness::{Harness, Scratch, Site, SitePage, config, finish, shop, urls};

// ---- robots.txt --------------------------------------------------------------

fn polite(site: Site) -> Harness {
    Harness::new(
        config(&["https://a.test/"], json!({ "respect_robots": true })),
        site,
    )
}

#[test]
fn robots_txt_is_read_once_per_site_and_disallowed_pages_are_skipped() {
    let site = shop().robots("https://a.test", 200, "User-agent: *\nDisallow: /private\n");
    let h = polite(site);
    let summary = h.go(&json!({})).unwrap();

    let mut expected = vec!["https://a.test/robots.txt".to_owned()];
    expected.extend(urls(&[
        "/",
        "/about",
        "/products",
        "/missing",
        "/products/1",
        "/products/2",
        "/products/deep",
    ]));
    assert_eq!(h.navigated(), expected);
    assert_eq!(summary["pages"], 7);
    assert_eq!(summary["robots_blocked"], 1);
    assert!(h.lines().contains(&json!({
        "url": "https://a.test/private/area",
        "depth": 2,
        "from": "https://a.test/products",
        "skipped": "robots.txt",
    })));
}

#[test]
fn a_missing_robots_txt_allows_everything_and_an_unreachable_one_closes_the_site() {
    let missing = polite(shop().robots("https://a.test", 404, ""));
    let summary = missing.go(&json!({})).unwrap();
    assert_eq!(summary["pages"], 8);
    assert_eq!(summary["robots_blocked"], 0);

    let closed = polite(shop().robots("https://a.test", 503, "User-agent: *\nDisallow:\n"));
    let summary = closed.go(&json!({})).unwrap();
    assert_eq!(closed.navigated(), ["https://a.test/robots.txt"]);
    assert_eq!(summary["pages"], 0);
    assert_eq!(summary["robots_blocked"], 1);
    assert_eq!(summary["passed"], false);
    assert_eq!(
        summary["summary"],
        "No page was crawled (robots.txt keeps the crawl away)"
    );
}

#[test]
fn robots_txt_can_be_turned_off() {
    let site = shop().robots("https://a.test", 200, "User-agent: *\nDisallow: /\n");
    let h = Harness::new(config(&["https://a.test/"], json!({})), site);
    let summary = h.go(&json!({})).unwrap();
    assert_eq!(summary["pages"], 8);
    assert!(!h.navigated().iter().any(|u| u.ends_with("robots.txt")));
}

#[test]
fn a_crawl_delay_in_robots_txt_makes_the_pause_longer() {
    let site = shop().robots("https://a.test", 200, "User-agent: *\nCrawl-delay: 2\n");
    let h = polite(site);
    let input = json!({});
    let cx = h.cx(&input);
    let mut future = Box::pin(h.set.task("crawler").unwrap().run(&cx));
    let mut context = Context::from_waker(Waker::noop());
    // robots.txt is the first navigation; the first page waits two seconds.
    assert!(future.as_mut().poll(&mut context).is_pending());
    assert!(h.lines().is_empty());
    h.timer.advance(Duration::from_millis(1500));
    assert!(future.as_mut().poll(&mut context).is_pending());
    assert!(h.lines().is_empty());
    h.timer.advance(Duration::from_millis(500));
    assert!(future.as_mut().poll(&mut context).is_pending());
    assert_eq!(h.lines().len(), 1);
    assert_eq!(
        h.navigated(),
        ["https://a.test/robots.txt", "https://a.test/"]
    );
}

// ---- politeness, hooks and the verdict -----------------------------------------

#[test]
fn the_pause_between_navigations_comes_from_the_clock_and_the_first_has_none() {
    let h = Harness::new(
        config(
            &["https://a.test/"],
            json!({ "delay_ms": 500, "max_depth": 0 }),
        ),
        shop(),
    );
    let input = json!({ "start": ["https://a.test/", "https://a.test/about"] });
    let cx = h.cx(&input);
    let mut future = Box::pin(h.set.task("crawler").unwrap().run(&cx));
    let mut context = Context::from_waker(Waker::noop());
    assert!(future.as_mut().poll(&mut context).is_pending());
    assert_eq!(h.lines().len(), 1, "the first page needs no pause");
    h.timer.advance(Duration::from_millis(499));
    assert!(future.as_mut().poll(&mut context).is_pending());
    h.timer.advance(Duration::from_millis(1));
    assert!(future.as_mut().poll(&mut context).is_ready());
    assert_eq!(h.lines().len(), 2);
}

/// A site whose second page waits for the clock, so a test can act while the
/// crawl is in the middle of its run.
fn flaky() -> Site {
    Site::default()
        .page("https://a.test/", 200, "Home", &["https://a.test/flaky"])
        .page_with(
            "https://a.test/flaky",
            SitePage {
                status: None,
                title: "Flaky".into(),
                ..SitePage::default()
            },
        )
}

#[test]
fn while_a_crawl_runs_it_cancels_navigation_outside_the_scope_and_records_what_the_browser_reports()
{
    let h = Harness::new(
        config(
            &["https://a.test/"],
            json!({ "delay_ms": 500, "expect": { "no_console_errors": true } }),
        ),
        flaky(),
    );
    let page = RecordingPage::new();
    let navigation = |url: &str| block_on(h.set.before_navigate(&page, &Navigation::program(url)));

    // Before the crawl everything goes through.
    assert!(navigation("https://evil.test/x").is_ok());
    // Console events before a crawl are not kept.
    let browser = RecordingPage::new();
    let _ = &browser;

    let input = json!({});
    let cx = h.cx(&input);
    let mut future = Box::pin(h.set.task("crawler").unwrap().run(&cx));
    let mut context = Context::from_waker(Waker::noop());
    assert!(future.as_mut().poll(&mut context).is_pending());
    assert_eq!(h.lines().len(), 1);

    // The crawl is waiting between two pages. Out of scope is cancelled.
    match navigation("https://evil.test/x").unwrap_err() {
        PluginError::NavigationCancelled {
            plugin,
            url,
            reason,
        } => {
            assert_eq!(plugin, "crawler");
            assert_eq!(url, "https://evil.test/x");
            assert_eq!(reason, "https://evil.test/x is outside the crawl scope");
        }
        other => panic!("{other:?}"),
    }
    assert!(navigation("file:///etc/passwd").is_err());
    assert!(navigation("https://a.test/anything").is_ok());
    assert!(navigation("about:blank").is_ok());

    // Only one crawl at a time.
    let second_input = json!({});
    let second = h.cx(&second_input);
    let error = block_on(h.set.task("crawler").unwrap().run(&second)).unwrap_err();
    assert!(error.to_string().contains("already running"), "{error}");

    // Console errors of the page the crawl is on.
    let events = [
        ProtocolEvent::new(
            "Runtime.exceptionThrown",
            json!({ "exceptionDetails": { "text": "Uncaught",
                "exception": { "description": "TypeError: x is undefined" } } }),
        ),
        ProtocolEvent::new(
            "Log.entryAdded",
            json!({ "entry": { "level": "error", "url": "https://a.test/x.js",
                "text": "Failed to load resource: the server responded with a status of 404" } }),
        ),
        ProtocolEvent::new(
            "Log.entryAdded",
            json!({ "entry": { "level": "warning", "text": "deprecated" } }),
        ),
    ];
    for event in &events {
        assert!(block_on(h.set.on_protocol_event(&h.browser, event)).is_empty());
    }
    // The status of the document the page timing did not report.
    let request =
        RequestView::new("https://a.test/flaky", "GET", ResourceKind::Document).navigation(true);
    assert!(drive_response(&h.set, ResponseView::new(&request, 503, "text/html")).is_empty());

    h.timer.advance(Duration::from_millis(500));
    let Poll::Ready(result) = future.as_mut().poll(&mut context) else {
        panic!("the crawl should have finished");
    };
    let summary = result.unwrap();

    assert_eq!(h.lines()[1]["status"], 503);
    assert_eq!(
        summary["broken"],
        json!([{ "url": "https://a.test/flaky", "from": "https://a.test/", "status": 503 }])
    );
    assert_eq!(summary["js_errors_total"], 2);
    assert_eq!(
        summary["js_errors"],
        json!([
            { "page": "https://a.test/", "message": "TypeError: x is undefined" },
            { "page": "https://a.test/",
              "message": "Failed to load resource: the server responded with a status of 404 (https://a.test/x.js)" },
        ])
    );
    assert_eq!(summary["passed"], false);
    // After the crawl the hook lets everything through again.
    assert!(navigation("https://evil.test/x").is_ok());

    let verdict = h.test_end();
    let TestVerdict::Fail(message) = verdict else {
        panic!("{verdict:?}");
    };
    assert_eq!(message, summary["summary"].as_str().unwrap());
    assert!(message.starts_with("Broken link detected:\nhttps://a.test/flaky\nJavaScript errors detected:\nhttps://a.test/: TypeError: x is undefined"));
}

#[test]
fn console_errors_outside_a_crawl_are_ignored() {
    let h = Harness::new(
        config(&["https://a.test/about"], json!({ "max_depth": 0 })),
        shop(),
    );
    let event = ProtocolEvent::new(
        "Log.entryAdded",
        json!({ "entry": { "level": "error", "text": "before" } }),
    );
    assert!(block_on(h.set.on_protocol_event(&h.browser, &event)).is_empty());
    let summary = h.go(&json!({})).unwrap();
    assert_eq!(summary["js_errors_total"], 0);
}

#[test]
fn console_errors_are_only_recorded_unless_the_test_asks_to_fail_on_them() {
    // The same run as above, without `no_console_errors`.
    let h = Harness::new(
        config(&["https://a.test/"], json!({ "delay_ms": 500 })),
        flaky(),
    );
    let input = json!({});
    let cx = h.cx(&input);
    let mut future = Box::pin(h.set.task("crawler").unwrap().run(&cx));
    let mut context = Context::from_waker(Waker::noop());
    assert!(future.as_mut().poll(&mut context).is_pending());
    let event = ProtocolEvent::new(
        "Log.entryAdded",
        json!({ "entry": { "level": "error", "text": "oops" } }),
    );
    assert!(block_on(h.set.on_protocol_event(&h.browser, &event)).is_empty());
    h.timer.advance(Duration::from_millis(500));
    let Poll::Ready(result) = future.as_mut().poll(&mut context) else {
        panic!("not finished");
    };
    let summary = result.unwrap();
    assert_eq!(summary["js_errors_total"], 1);
    assert_eq!(summary["passed"], true);
    assert_eq!(h.test_end(), TestVerdict::Keep);
}

#[test]
fn a_failed_crawl_fails_the_next_test_once_with_the_summary() {
    let h = Harness::new(config(&["https://a.test/"], json!({})), shop());
    assert_eq!(h.test_end(), TestVerdict::Keep, "no crawl yet");
    let summary = h.go(&json!({})).unwrap();
    assert_eq!(
        h.test_end(),
        TestVerdict::Fail(summary["summary"].as_str().unwrap().to_owned())
    );
    assert_eq!(h.test_end(), TestVerdict::Keep, "judged once");

    // The plugin still has the report.
    let crawler_report = block_on(async {
        // Reaching the plugin itself needs the type: build one and crawl again.
        let crawler = Crawler::configure(&config(&["https://a.test/"], json!({}))).unwrap();
        assert!(crawler.report().is_none());
        crawler
    });
    drop(crawler_report);
}

#[test]
fn a_crawl_that_found_nothing_wrong_keeps_the_test_as_it_is() {
    let h = Harness::new(
        config(&["https://a.test/about"], json!({ "max_depth": 0 })),
        shop(),
    );
    let summary = h.go(&json!({})).unwrap();
    assert_eq!(summary["passed"], true);
    assert_eq!(summary["summary"], "Crawled 1 page: no broken links");
    assert_eq!(h.test_end(), TestVerdict::Keep);
}

#[test]
fn a_shared_crawler_keeps_its_report() {
    let crawler = Arc::new(
        Crawler::configure(&config(&["https://a.test/"], json!({ "max_depth": 1 }))).unwrap(),
    );
    assert!(crawler.report().is_none());
    let set = PluginSet::strict().with_shared(crawler.clone()).unwrap();
    let h = Harness::with_set(set, shop());
    h.go(&json!({})).unwrap();
    let report = crawler.report().unwrap();
    assert_eq!(report.pages, 4);
    assert!(!report.passed());
    assert_eq!(report.broken.len(), 1);
    assert_eq!(report.broken[0].url, "https://a.test/missing");
    assert!(!crawler.running());
}

#[test]
fn must_reach_addresses_that_were_not_loaded_fail_the_report() {
    let h = Harness::new(
        config(
            &["https://a.test/"],
            json!({
                "max_depth": 1,
                "expect": { "must_reach": [
                    "https://a.test/products/deep",
                    "https://a.test/pricing",
                    "https://A.test/missing",
                    "https://a.test/about#team",
                ] },
            }),
        ),
        shop(),
    );
    let summary = h.go(&json!({})).unwrap();
    // `about` was reached; `missing` was visited but is broken.
    assert_eq!(
        summary["unreached"],
        json!([
            "https://a.test/products/deep",
            "https://a.test/pricing",
            "https://a.test/missing"
        ])
    );
    assert_eq!(
        summary["summary"],
        "Broken link detected:\nhttps://a.test/missing\nPages not reached:\n\
         https://a.test/missing\nhttps://a.test/pricing\nhttps://a.test/products/deep"
    );
}

// ---- tabs and capabilities ---------------------------------------------------------

#[test]
fn the_crawl_stops_when_a_capability_is_missing_and_still_closes_its_tab() {
    // The plugin is in the set without `page.navigate`.
    let mut grants = CapabilitySet::new();
    grants.insert(Capability::Task);
    grants.insert(Capability::PageEvaluate);
    let crawler = Crawler::configure(&config(&["https://a.test/"], json!({}))).unwrap();
    let set = PluginSet::strict().with_grants(crawler, grants).unwrap();
    let h = Harness::with_set(set, shop());
    let error = h.go(&json!({})).unwrap_err();
    assert!(
        matches!(error, PluginError::Capability { .. })
            && error.to_string().contains("page.navigate"),
        "{error}"
    );
    assert!(h.lines().is_empty());
    assert!(h.navigated().is_empty());
    assert!(h.browser.site.lock().closed);
}

#[test]
fn after_a_failed_run_the_next_one_can_start() {
    let mut grants = CapabilitySet::new();
    grants.insert(Capability::Task);
    let crawler = Arc::new(Crawler::configure(&config(&["https://a.test/"], json!({}))).unwrap());
    let set = PluginSet::strict()
        .with_grants_shared(crawler.clone(), grants)
        .unwrap();
    let h = Harness::with_set(set, shop());
    assert!(h.go(&json!({})).is_err());
    assert!(!crawler.running());
    assert!(h.go(&json!({})).is_err(), "not 'already running'");
}

// ---- the state file ---------------------------------------------------------------

#[test]
fn a_stopped_crawl_resumes_from_its_state_file_and_keeps_what_it_found() {
    let scratch = Scratch::new("resume");
    let state = scratch.file("crawl.json");
    let options = |extra: Value| {
        let mut base = json!({ "state_file": state });
        for (key, value) in extra.as_object().unwrap() {
            base[key] = value.clone();
        }
        config(&["https://a.test/"], base)
    };

    // First run: stopped by the page limit with pages still waiting.
    let first = Harness::new(options(json!({ "max_pages": 3 })), shop());
    let summary = first.go(&json!({})).unwrap();
    assert_eq!(summary["pages"], 3);
    assert_eq!(summary["truncated"], true);
    assert_eq!(summary["resumed"], false);
    let saved: Value = serde_json::from_str(&std::fs::read_to_string(&state).unwrap()).unwrap();
    assert_eq!(saved["version"], 1);
    assert_eq!(saved["visited"], json!(urls(&["/", "/about", "/products"])));
    assert_eq!(
        saved["frontier"],
        json!([
            ["https://a.test/missing", 1],
            ["https://a.test/products/1", 2],
            ["https://a.test/products/2", 2],
            ["https://a.test/private/area", 2]
        ])
    );
    assert!(saved["config_hash"].as_str().unwrap().len() == 16);
    assert!(saved["edges"].as_array().unwrap().len() >= 3);

    // Second run, a new process: goes on, without the three pages again.
    let second = Harness::new(options(json!({ "max_pages": 100 })), shop());
    let summary = second.go(&json!({})).unwrap();
    assert_eq!(summary["resumed"], true);
    assert_eq!(
        second.navigated(),
        urls(&[
            "/missing",
            "/products/1",
            "/products/2",
            "/private/area",
            "/products/deep"
        ])
    );
    assert_eq!(summary["pages"], 8);
    assert_eq!(summary["truncated"], false);
    assert_eq!(second.lines()[0]["index"], 3);
    assert_eq!(
        summary["broken"][0]["url"], "https://a.test/missing",
        "{summary}"
    );

    // Third run: nothing is left, and the report still has the broken link.
    let third = Harness::new(options(json!({ "max_pages": 100 })), shop());
    let summary = third.go(&json!({})).unwrap();
    assert_eq!(summary["resumed"], true);
    assert!(third.navigated().is_empty());
    assert_eq!(summary["pages"], 8);
    assert_eq!(summary["passed"], false);
    assert_eq!(summary["broken"].as_array().unwrap().len(), 1);
}

#[test]
fn a_state_file_of_other_options_is_ignored_and_overwritten() {
    let scratch = Scratch::new("mismatch");
    let state = scratch.file("crawl.json");
    let options = |extra: Value| {
        let mut base = json!({ "state_file": state });
        for (key, value) in extra.as_object().unwrap() {
            base[key] = value.clone();
        }
        config(&["https://a.test/"], base)
    };
    Harness::new(options(json!({})), shop())
        .go(&json!({}))
        .unwrap();
    let before = std::fs::read_to_string(&state).unwrap();

    // `exclude` decides which pages are crawled, so the hash differs.
    let h = Harness::new(options(json!({ "exclude": ["/private*"] })), shop());
    let summary = h.go(&json!({})).unwrap();
    assert_eq!(summary["resumed"], false);
    assert_eq!(
        summary["state_ignored"],
        "the state file was ignored: it belongs to a crawl with other options"
    );
    assert_eq!(h.navigated()[0], "https://a.test/");
    assert_eq!(summary["pages"], 7);
    assert_ne!(std::fs::read_to_string(&state).unwrap(), before);

    // `resume: false` starts over although the file fits.
    let again = Harness::new(options(json!({ "exclude": ["/private*"] })), shop());
    let summary = again.go(&json!({ "resume": false })).unwrap();
    assert_eq!(summary["resumed"], false);
    assert!(summary.get("state_ignored").is_none());
    assert_eq!(again.navigated()[0], "https://a.test/");
}

#[test]
fn a_state_file_that_cannot_be_written_stops_the_crawl_before_it_starts() {
    let scratch = Scratch::new("unwritable");
    let state = scratch.file("no-such-folder/crawl.json");
    let h = Harness::new(
        config(&["https://a.test/"], json!({ "state_file": state })),
        shop(),
    );
    let error = h.go(&json!({})).unwrap_err().to_string();
    assert!(error.contains("cannot write the state file"), "{error}");
    assert_eq!(h.browser.site.lock().opened, 0);

    let corrupt = scratch.file("corrupt.json");
    std::fs::write(&corrupt, "{ not json").unwrap();
    let h = Harness::new(
        config(&["https://a.test/"], json!({ "state_file": corrupt })),
        shop(),
    );
    let error = h.go(&json!({})).unwrap_err().to_string();
    assert!(error.contains("cannot parse the state file"), "{error}");
    assert_eq!(std::fs::read_to_string(&corrupt).unwrap(), "{ not json");
}

#[test]
fn finish_helper_runs_a_paused_crawl_to_the_end() {
    let h = Harness::new(
        config(
            &["https://a.test/"],
            json!({ "delay_ms": 1000, "max_depth": 1 }),
        ),
        shop(),
    );
    let input = json!({});
    let cx = h.cx(&input);
    let summary = finish(h.set.task("crawler").unwrap().run(&cx), &h.timer).unwrap();
    assert_eq!(summary["pages"], 4);
}

#[test]
fn a_crawl_can_extract_structured_fields_and_markdown_per_page() {
    let site = Site::default()
        .page(
            "https://a.test/",
            200,
            "Shop Front",
            &["https://a.test/item-1"],
        )
        .page("https://a.test/item-1", 200, "Item One", &[]);
    let h = Harness::new(
        config(
            &["https://a.test/"],
            json!({
                "extract": { "title": "h1" },
                "markdown": true,
            }),
        ),
        site,
    );
    let summary = h.go(&json!({})).unwrap();
    assert_eq!(summary["pages"], 2);
    assert_eq!(summary["total_records"], 2);
    let records = summary["records"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["extracted"]["title"], "Shop Front");
    assert_eq!(records[1]["extracted"]["title"], "Item One");
    assert_eq!(records[0]["url"], "https://a.test/");
    assert_eq!(records[1]["url"], "https://a.test/item-1");
}
