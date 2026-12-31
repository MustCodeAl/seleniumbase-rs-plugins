use std::path::PathBuf;
use std::sync::Arc;

use seleniumbase_rs_plugin::{
    Capability, CapabilitySet, Configurable, MemoryArtifactWriter, PathScope, Plugin, PluginError,
    PluginSet,
};
use seleniumbase_rs_plugin_crawler::{Crawler, CrawlerConfig, LinkGraphStore, Scope};
use serde_json::{Value, json};

use crate::harness::{Harness, Site, SitePage, config, shop, urls};

fn config_error(config: &Value) -> String {
    match Crawler::configure(config) {
        Err(ref error) if error.is_config() => {
            error.config_message().unwrap_or_default().to_owned()
        }
        other => panic!("expected a configuration error, got {other:?}"),
    }
}

#[test]
fn no_options_means_the_defaults_and_a_start_is_asked_for_at_run_time() {
    let crawler = Crawler::configure(&Value::Null).expect("configure plugin");
    assert_eq!(*crawler.config(), CrawlerConfig::default());
    let config = crawler.config();
    assert!(
        config.start.is_empty(),
        "default crawler config should have no start URLs"
    );
    assert_eq!(config.scope, Scope::SameOrigin);
    assert_eq!(config.max_depth, 3);
    assert_eq!(config.max_pages, 500);
    assert_eq!(config.delay_ms, 1000);
    assert!(config.respect_robots);
    assert_eq!(config.expect.max_status, 399);
    assert!(!crawler.running());
}

#[test]
fn the_scope_has_three_spellings() {
    for (value, want) in [
        (json!("same-origin"), Scope::SameOrigin),
        (json!("same-site"), Scope::SameSite),
        (
            json!({ "hosts": ["a.test", "b.test"] }),
            Scope::Hosts(vec!["a.test".into(), "b.test".into()]),
        ),
    ] {
        let crawler = Crawler::configure(&json!({ "scope": value })).expect("configure plugin");
        assert_eq!(crawler.config().scope, want);
    }
    assert!(matches!(
        Crawler::configure(&json!({ "scope": "everywhere" })),
        Err(ref error) if error.is_config()
    ));
}

#[test]
fn bad_options_are_errors_that_name_the_option() {
    assert_eq!(
        config_error(&json!({ "max_pagess": 3 })),
        "crawler: unknown option `max_pagess`"
    );
    for (config, want) in [
        (
            json!({ "max_pages": 50_001 }),
            "crawler: `max_pages` must be 1 to 50000",
        ),
        (
            json!({ "max_pages": 0 }),
            "crawler: `max_pages` must be 1 to 50000",
        ),
        (
            json!({ "max_depth": 101 }),
            "crawler: `max_depth` is at most 100",
        ),
        (
            json!({ "delay_ms": 60_001 }),
            "crawler: `delay_ms` is at most 60000",
        ),
        (
            json!({ "max_links": 0 }),
            "crawler: `max_links` must be 1 to 100000",
        ),
        (
            json!({ "start": ["https://a.test/", "ftp://a.test/"] }),
            "crawler: `ftp://a.test/` in `start` is not an http or https address",
        ),
        (
            json!({ "include": ["/ok", ""] }),
            "crawler: bad glob `` in `include`",
        ),
        (
            json!({ "exclude": ["/a b"] }),
            "crawler: bad glob `/a b` in `exclude`",
        ),
        (
            json!({ "scope": { "hosts": [] } }),
            "crawler: `scope.hosts` needs at least one host",
        ),
        (
            json!({ "expect": { "max_status": 99 } }),
            "crawler: `expect.max_status` must be 100 to 599",
        ),
        (
            json!({ "expect": { "must_reach": ["/pricing"] } }),
            "crawler: `/pricing` in `expect.must_reach` is not an http or https address",
        ),
    ] {
        assert_eq!(config_error(&config), want);
    }
    let host = config_error(&json!({ "scope": { "hosts": ["https://a.test"] } }));
    assert!(
        host.starts_with("crawler: bad host `https://a.test` in `scope.hosts`"),
        "{host}"
    );
}

#[test]
fn it_declares_what_it_needs_and_nothing_more() {
    let meta = Crawler::describe();
    for capability in [
        Capability::Task,
        Capability::PageNavigate,
        Capability::PageEvaluate,
        Capability::NetObserve,
        Capability::TestHooks,
    ] {
        assert!(meta.capabilities.covers(&capability), "{capability}");
    }
    for capability in [Capability::NetBodies, Capability::NetIntercept] {
        assert!(!meta.capabilities.covers(&capability), "{capability}");
    }
    let set = PluginSet::strict()
        .with(Crawler::configure(&Value::Null).expect("configure plugin"))
        .expect("register plugin in PluginSet");
    assert_eq!(set.task_names(), ["crawler"]);
    assert!(!set.interest().is_empty());
    assert_eq!(
        set.protocol_events(),
        ["Log.entryAdded", "Runtime.exceptionThrown"]
    );
    assert!(set.job_runner("crawler").is_err());
}

#[test]
fn a_state_file_adds_its_own_file_access_and_nothing_wider() {
    let crawler =
        Crawler::configure(&json!({ "state_file": "/tmp/crawl.json" })).expect("configure plugin");
    let meta = crawler.metadata();
    let own = vec![
        PathBuf::from("/tmp/crawl.json"),
        PathBuf::from("/tmp/crawl.json.tmp"),
    ];
    assert!(
        meta.capabilities
            .covers(&Capability::HostFsWrite(PathScope::Declared(own)))
    );
    assert!(
        meta.capabilities
            .covers(&Capability::HostFsRead(PathScope::Declared(vec![
                PathBuf::from("/tmp/crawl.json")
            ])))
    );
    assert!(
        !meta
            .capabilities
            .covers(&Capability::HostFsWrite(PathScope::Declared(vec![
                PathBuf::from("/etc/passwd")
            ])))
    );
    let plain = Crawler::configure(&Value::Null)
        .expect("configure plugin")
        .metadata();
    assert!(
        !plain
            .capabilities
            .covers(&Capability::HostFsRead(PathScope::Temp))
    );
}

#[test]
fn the_crawl_visits_the_site_breadth_first_and_never_leaves_the_origin() {
    let harness = Harness::new(&config(&["https://a.test/"], &json!({})), shop());
    let summary = harness.go(&json!({})).expect("run test helper");

    assert_eq!(
        harness.navigated(),
        urls(&[
            "/",
            "/about",
            "/products",
            "/missing",
            "/products/1",
            "/products/2",
            "/private/area",
            "/products/deep",
        ])
    );
    assert_eq!(summary["pages"], 8);
    assert_eq!(summary["edges"], 9);
    assert_eq!(summary["truncated"], false);
    assert_eq!(summary["resumed"], false);
    assert_eq!(summary["passed"], false);
    assert_eq!(
        summary["broken"],
        json!([{ "url": "https://a.test/missing", "from": "https://a.test/", "status": 404 }])
    );
    assert_eq!(
        summary["summary"],
        "Broken link detected:\nhttps://a.test/missing"
    );

    let lines = harness.lines();
    assert_eq!(lines.len(), 8);
    assert_eq!(
        lines[0],
        json!({
            "index": 0, "url": "https://a.test/", "depth": 0, "from": null,
            "status": 200, "title": "Home", "links": 5, "queued": 3,
        })
    );
    assert_eq!(lines[3]["url"], "https://a.test/missing");
    assert_eq!(lines[3]["status"], 404);
    assert_eq!(lines[3]["from"], "https://a.test/");
    assert_eq!(lines[7]["depth"], 3);
    assert_eq!(lines[7]["index"], 7);
    assert!(
        harness.browser.site.lock().closed,
        "the tab is closed at the end"
    );
    assert_eq!(
        harness.browser.site.lock().opened,
        1,
        "one tab for the crawl"
    );
}

#[test]
fn a_link_outside_the_scope_is_never_navigated() {
    let harness = Harness::new(&config(&["https://a.test/"], &json!({})), shop());
    harness.go(&json!({})).expect("run test helper");
    assert!(
        harness
            .navigated()
            .iter()
            .all(|u| u.starts_with("https://a.test/")),
        "{:?}",
        harness.navigated()
    );
}

#[test]
fn max_depth_stops_the_crawl_a_level_early() {
    let harness = Harness::new(
        &config(&["https://a.test/"], &json!({ "max_depth": 1 })),
        shop(),
    );
    let summary = harness.go(&json!({})).expect("run test helper");
    assert_eq!(
        harness.navigated(),
        urls(&["/", "/about", "/products", "/missing"])
    );
    assert_eq!(summary["pages"], 4);
    assert_eq!(summary["truncated"], false);

    let zero = Harness::new(
        &config(&["https://a.test/"], &json!({ "max_depth": 0 })),
        shop(),
    );
    zero.go(&json!({})).expect("run test helper");
    assert_eq!(zero.navigated(), urls(&["/"]));
}

#[test]
fn max_pages_stops_the_crawl_and_says_so() {
    let harness = Harness::new(
        &config(&["https://a.test/"], &json!({ "max_pages": 3 })),
        shop(),
    );
    let summary = harness.go(&json!({})).expect("run test helper");
    assert_eq!(harness.navigated(), urls(&["/", "/about", "/products"]));
    assert_eq!(summary["pages"], 3);
    assert_eq!(summary["truncated"], true);
}

#[test]
fn include_and_exclude_patterns_decide_which_links_are_followed() {
    let excluded = Harness::new(
        &config(
            &["https://a.test/"],
            &json!({ "exclude": ["/private*", "/missing"] }),
        ),
        shop(),
    );
    let summary = excluded.go(&json!({})).expect("run test helper");
    assert_eq!(
        excluded.navigated(),
        urls(&[
            "/",
            "/about",
            "/products",
            "/products/1",
            "/products/2",
            "/products/deep"
        ])
    );
    assert_eq!(summary["passed"], true);
    assert_eq!(summary["summary"], "Crawled 6 pages: no broken links");

    let included = Harness::new(
        &config(
            &["https://a.test/"],
            &json!({ "include": ["/about", "https://a.test/products*"] }),
        ),
        shop(),
    );
    included.go(&json!({})).expect("run test helper");
    assert_eq!(
        included.navigated(),
        urls(&[
            "/",
            "/about",
            "/products",
            "/products/1",
            "/products/2",
            "/products/deep"
        ])
    );
}

fn scope_site() -> Site {
    Site::default()
        .page(
            "https://a.test/",
            200,
            "Home",
            &[
                "https://blog.a.test/post",
                "https://docs.test/x",
                "https://a.test:8443/other",
            ],
        )
        .page("https://blog.a.test/post", 200, "Post", &[])
        .page("https://docs.test/x", 200, "Docs", &[])
        .page("https://a.test:8443/other", 200, "Other", &[])
}

#[test]
fn the_scope_decides_which_hosts_are_visited() {
    for (scope, want) in [
        (json!("same-origin"), vec!["https://a.test/"]),
        (
            json!("same-site"),
            vec![
                "https://a.test/",
                "https://blog.a.test/post",
                "https://a.test:8443/other",
            ],
        ),
        (
            json!({ "hosts": ["a.test", "docs.test"] }),
            vec![
                "https://a.test/",
                "https://blog.a.test/post",
                "https://docs.test/x",
                "https://a.test:8443/other",
            ],
        ),
    ] {
        let harness = Harness::new(
            &config(&["https://a.test/"], &json!({ "scope": scope })),
            scope_site(),
        );
        harness.go(&json!({})).expect("run test helper");
        assert_eq!(harness.navigated(), want, "{scope}");
    }
}

#[test]
fn spellings_of_one_address_are_visited_once() {
    let site = Site::default()
        .page(
            "https://a.test/",
            200,
            "Home",
            &[
                "https://A.TEST/about",
                "https://a.test:443/about#x",
                "https://a.test/./about",
                "https://a.test/x/../about",
                "https://a.test/",
            ],
        )
        .page("https://a.test/about", 200, "About", &[]);
    let harness = Harness::new(&config(&["https://a.test/"], &json!({})), site);
    let summary = harness.go(&json!({})).expect("run test helper");
    assert_eq!(harness.navigated(), urls(&["/", "/about"]));
    assert_eq!(summary["edges"], 1);
}

#[test]
fn the_start_addresses_come_from_the_input_or_the_options() {
    let harness = Harness::new(&config(&["https://a.test/about"], &json!({})), shop());
    harness.go(&json!({})).expect("run test helper");
    assert_eq!(harness.navigated()[0], "https://a.test/about");

    let input = Harness::new(&config(&["https://a.test/about"], &json!({})), shop());
    input
        .go(&json!({ "start": ["https://A.test/products/2", "https://a.test/products/2#x"] }))
        .expect("run test helper");
    assert_eq!(input.navigated(), urls(&["/products/2"]));
}

#[test]
fn a_bad_input_is_an_error_before_a_tab_is_opened() {
    let nothing = Harness::new(&config(&[], &json!({})), shop());
    let hosts = Harness::new(
        &config(&[], &json!({ "scope": { "hosts": ["a.test"] } })),
        shop(),
    );
    for (harness, input, want) in [
        (&nothing, json!({}), "give `start` addresses"),
        (&nothing, Value::Null, "give `start` addresses"),
        (
            &nothing,
            json!({ "start": ["ftp://a.test/"] }),
            "`ftp://a.test/` is not an http or https address",
        ),
        (
            &nothing,
            json!({ "start": "https://a.test/" }),
            "bad task input",
        ),
        (&nothing, json!({ "startt": [] }), "bad task input"),
        (
            &hosts,
            json!({ "start": ["https://other.test/"] }),
            "the start address `https://other.test/` is outside the crawl scope",
        ),
    ] {
        let error = harness.go(&input).expect_err("go should fail");
        assert!(
            error.is_config() && error.to_string().contains(want),
            "{input}: {error}"
        );
        assert_eq!(harness.browser.site.lock().opened, 0);
    }
}

#[test]
fn a_page_that_cannot_be_opened_is_broken_like_a_404_in_python() {
    let harness = Harness::new(
        &config(&["https://a.test/"], &json!({})),
        shop().failing("https://a.test/about"),
    );
    let summary = harness.go(&json!({})).expect("run test helper");
    let line = &harness.lines()[1];
    assert_eq!(line["url"], "https://a.test/about");
    assert_eq!(line["error"], "net::ERR_NAME_NOT_RESOLVED");
    assert!(line.get("status").is_none());
    assert!(
        summary["broken"]
            .as_array()
            .expect("JSON value should be an array")
            .contains(
                &json!({ "url": "https://a.test/about", "from": "https://a.test/", "status": 404 })
            )
    );
    assert_eq!(summary["pages"], 8);
}

#[test]
fn a_status_above_max_status_is_broken_and_the_limit_can_be_raised() {
    let site = || {
        Site::default()
            .page("https://a.test/", 200, "Home", &["https://a.test/boom"])
            .page("https://a.test/boom", 500, "Boom", &[])
    };
    let strict = Harness::new(&config(&["https://a.test/"], &json!({})), site());
    let summary = strict.go(&json!({})).expect("run test helper");
    assert_eq!(summary["broken"][0]["status"], 500);
    assert_eq!(summary["passed"], false);

    let lenient = Harness::new(
        &config(
            &["https://a.test/"],
            &json!({ "expect": { "max_status": 599 } }),
        ),
        site(),
    );
    let summary = lenient.go(&json!({})).expect("run test helper");
    assert_eq!(summary["broken"], json!([]));
    assert_eq!(summary["passed"], true);
}

#[test]
fn redirects_in_scope_are_followed_once_and_redirects_out_are_not_followed_at_all() {
    let site = Site::default()
        .page(
            "https://a.test/",
            200,
            "Home",
            &[
                "https://a.test/go",
                "https://a.test/old",
                "https://a.test/new",
            ],
        )
        .page_with(
            "https://a.test/go",
            SitePage {
                status: Some(200),
                title: "Elsewhere".into(),
                links: vec!["https://a.test/after".into()],
                landing: Some("https://other.test/landing".into()),
                ..SitePage::default()
            },
        )
        .page_with(
            "https://a.test/old",
            SitePage {
                status: Some(200),
                title: "New".into(),
                links: vec!["https://a.test/leaf".into()],
                landing: Some("https://a.test/new".into()),
                ..SitePage::default()
            },
        )
        .page("https://a.test/leaf", 200, "Leaf", &[])
        .page("https://a.test/after", 200, "After", &[]);
    let harness = Harness::new(
        &config(
            &["https://a.test/"],
            &json!({ "expect": { "must_reach": ["https://a.test/new"] } }),
        ),
        site,
    );
    let summary = harness.go(&json!({})).expect("run test helper");
    assert_eq!(harness.navigated(), urls(&["/", "/go", "/old", "/leaf"]));
    let lines = harness.lines();
    assert_eq!(lines[1]["final_url"], "https://other.test/landing");
    assert_eq!(
        lines[1]["error"],
        "redirected to https://other.test/landing, which is outside the crawl scope"
    );
    assert_eq!(lines[1]["queued"], 0);
    assert_eq!(lines[2]["final_url"], "https://a.test/new");
    assert_eq!(summary["unreached"], json!([]));
    assert_eq!(summary["passed"], true);
}

#[test]
fn a_page_that_says_nofollow_is_read_but_not_followed_when_robots_are_respected() {
    let site = || {
        Site::default()
            .page("https://a.test/", 200, "Home", &["https://a.test/nf"])
            .page_with(
                "https://a.test/nf",
                SitePage {
                    status: Some(200),
                    title: "No follow".into(),
                    links: vec!["https://a.test/x".into()],
                    nofollow: true,
                    ..SitePage::default()
                },
            )
            .page("https://a.test/x", 200, "X", &[])
    };
    let polite = Harness::new(
        &config(&["https://a.test/"], &json!({ "respect_robots": true })),
        site(),
    );
    polite.go(&json!({})).expect("run test helper");
    assert_eq!(
        polite.navigated(),
        [
            "https://a.test/robots.txt",
            "https://a.test/",
            "https://a.test/nf"
        ]
    );
    assert_eq!(polite.lines()[1]["nofollow"], true);
    assert_eq!(polite.lines()[1]["links"], 1);
    assert_eq!(polite.lines()[1]["queued"], 0);

    let free = Harness::new(&config(&["https://a.test/"], &json!({})), site());
    free.go(&json!({})).expect("run test helper");
    assert_eq!(free.navigated(), urls(&["/", "/nf", "/x"]));
}

#[test]
fn use_sitemaps_discovers_and_crawls_in_scope_urls() {
    let site = Site::default()
        .page("https://a.test/", 200, "Home", &[])
        .page("https://a.test/from-map", 200, "Mapped", &[])
        .sitemap(
            "https://a.test",
            "<urlset><url><loc>https://a.test/from-map</loc></url><url><loc>https://other.test/skip</loc></url></urlset>",
        );
    let harness = Harness::new(
        &config(&["https://a.test/"], &json!({ "use_sitemaps": true })),
        site,
    );
    let summary = harness.go(&json!({})).expect("run test helper");
    assert_eq!(
        harness.navigated(),
        [
            "https://a.test/sitemap.xml",
            "https://a.test/",
            "https://a.test/from-map"
        ]
    );
    assert_eq!(summary["pages"], 2);
    assert_eq!(summary["passed"], true);
}

#[test]
fn crawler_persists_report_warc_and_graph_via_artifacts_write() {
    let site = Site::default()
        .page("https://a.test/", 200, "Home", &["https://a.test/child"])
        .page("https://a.test/child", 200, "Child", &[]);
    let artifacts = Arc::new(MemoryArtifactWriter::new());
    let artifacts_clone = Arc::clone(&artifacts);
    let harness = Harness::new(
        &config(
            &["https://a.test/"],
            &json!({
                "report_output": "out/report.json",
                "warc_output": "out/crawl.warc",
                "graph_output": "out/graph.json"
            }),
        ),
        site,
    )
    .with_artifacts(artifacts_clone);

    let summary = harness.go(&json!({})).expect("run test helper");
    assert_eq!(summary["pages"], 2);

    let report_json: Value = serde_json::from_slice(
        &artifacts
            .get("out/report.json")
            .expect("entry should be present"),
    )
    .expect("parse JSON bytes");
    assert_eq!(report_json["pages"], 2);
    assert_eq!(report_json["passed"], true);

    let warc_text = String::from_utf8(
        artifacts
            .get("out/crawl.warc")
            .expect("entry should be present"),
    )
    .expect("decode UTF-8");
    assert!(warc_text.contains("WARC/1.1"), "{warc_text}");
    assert!(warc_text.contains("WARC-Type: warcinfo"), "{warc_text}");
    assert!(
        warc_text.contains("WARC-Target-URI: https://a.test/"),
        "{warc_text}"
    );
    assert!(
        warc_text.contains("WARC-Target-URI: https://a.test/child"),
        "{warc_text}"
    );

    let graph: LinkGraphStore = serde_json::from_slice(
        &artifacts
            .get("out/graph.json")
            .expect("entry should be present"),
    )
    .expect("parse JSON bytes");
    assert_eq!(graph.runs, 1);
    assert!(graph.pages.contains_key("https://a.test/"));
    assert!(graph.edges.contains(&(
        "https://a.test/".to_owned(),
        "https://a.test/child".to_owned()
    )));
}

#[test]
fn crawler_artifact_outputs_require_artifacts_write_and_safe_paths() {
    for field in ["report_output", "warc_output", "graph_output"] {
        for bad_path in ["../escape.json", "/etc/passwd", "a\0b"] {
            let err = Crawler::configure(&json!({ field: bad_path }))
                .expect_err("Crawler::configure should fail");
            assert!(err.is_config(), "{field}={bad_path}: {err:?}");
        }
    }

    let crawler = Crawler::configure(&config(
        &["https://a.test/"],
        &json!({ "report_output": "report.json" }),
    ))
    .expect("configure plugin");
    assert!(
        crawler
            .metadata()
            .capabilities
            .covers(&Capability::ArtifactsWrite)
    );
    let grants = CapabilitySet::from_iter([
        Capability::Task,
        Capability::PageNavigate,
        Capability::PageEvaluate,
        Capability::NetObserve,
        Capability::TestHooks,
    ]);
    let set = PluginSet::new()
        .with_grants(crawler, grants)
        .expect("register plugin with grants");
    let artifacts = Arc::new(MemoryArtifactWriter::new());
    let harness = Harness::with_set(set, shop()).with_artifacts(artifacts);
    let err = harness.go(&json!({})).expect_err("go should fail");
    assert!(
        matches!(err, PluginError::Capability { ref capability, .. } if capability == "artifacts.write"),
        "{err:?}"
    );
}
