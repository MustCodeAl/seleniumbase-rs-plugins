//! Offline integration tests for the Crawlee-inspired crawler primitives.

use std::time::Duration;

use seleniumbase_rs_plugin::{Result, async_trait};
use seleniumbase_rs_plugin_crawler::{
    AcquireDecision, AutoscaledPool, ConcurrencySettings, CrawlContext, CrawlRequest, CrawlRouter,
    CrawlStatistics, Dataset, EnqueueFilter, EnqueueStrategy, KeyValueStore, ProxyConfiguration,
    ProxyTier, QueueOrder, ReclaimOutcome, RequestQueue, RouteHandler, RouteOutcome, SessionPool,
    SessionPoolConfig, SessionState, StorageError, TaskOutcome, redact_proxy_url,
};
use seleniumbase_rs_plugin_testing::block_on;
use serde_json::json;

#[test]
fn crawl_request_normalizes_unique_key_and_supports_builders() {
    let req = CrawlRequest::new("HTTPS://Example.COM:443/products/../item?id=7#top")
        .expect("valid url")
        .with_label("product")
        .with_user_data(json!({ "sku": "A-7" }))
        .with_max_retries(2)
        .with_depth(1)
        .with_referrer("https://example.com/")
        .with_priority(10);

    assert_eq!(req.unique_key, "https://example.com/item?id=7");
    assert_eq!(req.label.as_deref(), Some("product"));
    assert_eq!(req.user_data["sku"], "A-7");
    assert_eq!(req.max_retries, 2);
    assert_eq!(req.depth, 1);
    assert_eq!(req.referrer.as_deref(), Some("https://example.com/"));
    assert_eq!(req.priority, 10);
    assert!(req.can_retry());

    let no_retry = req.disable_retries();
    assert!(!no_retry.can_retry());
    assert!(CrawlRequest::new("javascript:alert(1)").is_err());
    assert!(CrawlRequest::new("ftp://example.com/a").is_err());
}

#[test]
fn enqueue_strategy_and_filter_enforce_boundaries_patterns_depth_and_limit() {
    let base = "https://shop.example.com/catalog";
    assert!(EnqueueStrategy::SameHostname.matches(base, "http://shop.example.com:8080/a"));
    assert!(!EnqueueStrategy::SameHostname.matches(base, "https://blog.example.com/a"));

    assert!(EnqueueStrategy::SameDomain.matches(base, "https://blog.example.com/a"));
    assert!(!EnqueueStrategy::SameDomain.matches(base, "https://other.org/a"));

    assert!(EnqueueStrategy::SameOrigin.matches(base, "https://shop.example.com/item/1"));
    assert!(!EnqueueStrategy::SameOrigin.matches(base, "http://shop.example.com/item/1"));
    assert!(!EnqueueStrategy::SameOrigin.matches(base, "https://shop.example.com:8443/item/1"));

    assert!(EnqueueStrategy::All.matches(base, "https://other.org/a"));
    assert!(!EnqueueStrategy::All.matches(base, "mailto:hi@other.org"));

    let parent = CrawlRequest::new(base).expect("base").with_depth(1);
    let filter = EnqueueFilter::new()
        .with_strategy(EnqueueStrategy::SameHostname)
        .include("/products/*")
        .include("featured")
        .exclude("*?sort=*")
        .with_label("product")
        .with_max_depth(2)
        .with_limit(2);

    let links = vec![
        "https://shop.example.com/products/1".to_owned(),
        "https://shop.example.com/products/1#dup".to_owned(),
        "https://shop.example.com/products/2?sort=asc".to_owned(),
        "https://shop.example.com/featured-deals".to_owned(),
        "https://shop.example.com/products/3".to_owned(),
        "https://external.example/products/4".to_owned(),
    ];

    let filtered = filter.filter_links(&parent, &links);
    assert_eq!(filtered.len(), 2);
    assert_eq!(
        filtered[0].unique_key,
        "https://shop.example.com/products/1"
    );
    assert_eq!(filtered[0].label.as_deref(), Some("product"));
    assert_eq!(filtered[0].depth, 2);
    assert_eq!(filtered[0].referrer.as_deref(), Some(base));
    assert_eq!(
        filtered[1].unique_key,
        "https://shop.example.com/featured-deals"
    );

    let too_deep = parent.with_depth(2);
    assert!(
        filter.filter_links(&too_deep, &links).is_empty(),
        "expected no enqueued links beyond max depth"
    );
}

#[test]
fn request_queue_fifo_priority_reclaim_and_atomic_persistence() {
    let dir = tempfile::tempdir().expect("tempdir");
    let queue_path = dir.path().join("nested").join("queue.json");

    let mut fifo = RequestQueue::new();
    let r1 = CrawlRequest::new("https://a.test/1")
        .expect("r1")
        .with_max_retries(1);
    let r1_dup = CrawlRequest::new("https://A.TEST:443/1#frag").expect("r1_dup");
    let r2 = CrawlRequest::new("https://a.test/2")
        .expect("r2")
        .disable_retries();

    let report = fifo.add_requests([r1, r1_dup, r2]);
    assert_eq!(report.added, 2);
    assert_eq!(report.deduplicated, 1);
    assert_eq!(fifo.pending_count(), 2);

    let first = fifo.fetch_next_request().expect("first");
    assert_eq!(first.unique_key, "https://a.test/1");
    assert_eq!(fifo.in_progress_count(), 1);
    assert_eq!(
        fifo.reclaim_request(&first.unique_key),
        ReclaimOutcome::Requeued { retry_count: 1 }
    );

    let second = fifo.fetch_next_request().expect("second");
    assert_eq!(second.unique_key, "https://a.test/2");
    assert_eq!(
        fifo.reclaim_request(&second.unique_key),
        ReclaimOutcome::Exhausted
    );

    fifo.save_to(&queue_path).expect("save queue");
    let mut restored = RequestQueue::load_from(&queue_path).expect("load queue");
    let retried = restored.fetch_next_request().expect("retried");
    assert_eq!(retried.unique_key, "https://a.test/1");
    assert_eq!(retried.retry_count, 1);
    assert_eq!(
        restored.reclaim_request(&retried.unique_key),
        ReclaimOutcome::Exhausted
    );
    assert!(restored.is_finished());

    let mut prio = RequestQueue::with_order(QueueOrder::Priority);
    prio.add_request(
        CrawlRequest::new("https://a.test/low")
            .expect("low")
            .with_priority(1),
    );
    prio.add_request(
        CrawlRequest::new("https://a.test/high")
            .expect("high")
            .with_priority(10),
    );
    prio.add_request(
        CrawlRequest::new("https://a.test/high2")
            .expect("high2")
            .with_priority(10),
    );
    assert_eq!(
        prio.fetch_next_request().expect("p1").unique_key,
        "https://a.test/high"
    );
    assert_eq!(
        prio.fetch_next_request().expect("p2").unique_key,
        "https://a.test/high2"
    );
    assert_eq!(
        prio.fetch_next_request().expect("p3").unique_key,
        "https://a.test/low"
    );
}

#[test]
fn dataset_and_key_value_store_support_exports_and_disk_persistence() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut dataset = Dataset::new();
    dataset.push_data(json!({ "id": 1, "name": "Widget" }));
    dataset.push_batch([json!({ "id": 2, "name": "Gadget" })]);
    assert_eq!(dataset.len(), 2);

    let jsonl_path = dir.path().join("items.jsonl");
    let json_path = dir.path().join("items.json");
    dataset.export_jsonl(&jsonl_path).expect("export jsonl");
    dataset.export_json(&json_path).expect("export json");

    let jsonl_text = std::fs::read_to_string(&jsonl_path).expect("read jsonl");
    assert_eq!(jsonl_text.lines().count(), 2);
    let parsed_array: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&json_path).expect("read json"))
            .expect("valid json");
    assert_eq!(parsed_array.len(), 2);

    let kv_dir = dir.path().join("kv");
    let mut kv = KeyValueStore::open(&kv_dir).expect("open kv");
    kv.set_json("stats.json", &json!({ "ok": true }))
        .expect("set json");
    kv.set_bytes("banner.bin", b"PNGDATA".to_vec())
        .expect("set bytes");
    assert!(matches!(
        kv.set_bytes("../escape", b"nope".to_vec()),
        Err(StorageError::InvalidKey { .. })
    ));

    let reopened = KeyValueStore::open(&kv_dir).expect("reopen kv");
    let loaded: Option<serde_json::Value> = reopened.get_json("stats.json").expect("get json");
    assert_eq!(loaded, Some(json!({ "ok": true })));
    assert_eq!(
        reopened.get_bytes("banner.bin").expect("get bytes"),
        Some(b"PNGDATA".to_vec())
    );
    assert_eq!(reopened.keys(), vec!["banner.bin", "stats.json"]);
}

#[test]
fn session_pool_rotates_scores_and_auto_blocks_on_401_403_429() {
    let config = SessionPoolConfig::new()
        .with_max_pool_size(2)
        .with_max_usage_count(3)
        .with_max_error_score(2.0);
    let mut pool = SessionPool::new(config);

    let s1 = pool.get_session().id.clone();
    let s2 = pool.get_session().id.clone();
    assert_ne!(s1, s2);
    assert_eq!(pool.active_count(), 2);

    assert_eq!(pool.record_status(&s1, 429), Some(SessionState::Blocked));
    assert_eq!(pool.blocked_count(), 1);
    assert_eq!(pool.active_count(), 1);

    // Next session pull skips the blocked s1 and hands out s2.
    assert_eq!(pool.get_session().id, s2);
    assert!(pool.mark_bad(&s2));
    assert!(pool.mark_bad(&s2));
    assert_eq!(pool.retired_count(), 1);
    assert_eq!(pool.active_count(), 0);

    // Pool automatically creates a fresh session when all existing slots are retired/blocked.
    let s3 = pool.get_session().id.clone();
    assert_ne!(s3, s1);
    assert_ne!(s3, s2);
    assert_eq!(pool.active_count(), 1);
    assert_eq!(pool.record_status(&s3, 403), Some(SessionState::Blocked));
    let s4 = pool.get_session().id.clone();
    assert_eq!(pool.record_status(&s4, 401), Some(SessionState::Blocked));
    assert_eq!(pool.blocked_count(), 3);
}

struct AsyncProductHandler;

#[async_trait]
impl RouteHandler for AsyncProductHandler {
    async fn handle(&self, ctx: &mut CrawlContext<'_>) -> Result<RouteOutcome> {
        let url = ctx.request().url.clone();
        ctx.push_data(json!({ "kind": "product", "url": url }));
        let _ = ctx.set_value("last_product", &url);
        Ok(RouteOutcome::Handled)
    }
}

#[test]
fn crawl_router_runs_middleware_label_handlers_and_default_fallback() {
    let router = CrawlRouter::new()
        .use_middleware(|ctx| {
            if let Some(session) = ctx.session_mut() {
                session.set_cookie("mw", "seen");
            }
            if ctx.request().label.as_deref() == Some("blocked") {
                return Ok(RouteOutcome::Stop);
            }
            Ok(RouteOutcome::Continue)
        })
        .async_handler("product", AsyncProductHandler)
        .default_handler(|ctx| {
            let filter = EnqueueFilter::new().with_label("product");
            let links = vec!["https://shop.test/item/1".to_owned()];
            let report = ctx.enqueue_links(&links, &filter);
            ctx.push_data(json!({ "kind": "default", "enqueued": report.added }));
            Ok(RouteOutcome::Handled)
        });

    let mut queue = RequestQueue::new();
    let mut dataset = Dataset::new();
    let mut kv = KeyValueStore::in_memory();
    let mut pool = SessionPool::default();

    block_on(async {
        let seed = CrawlRequest::new("https://shop.test/").expect("seed");
        {
            let session = pool.get_session();
            let mut ctx = CrawlContext::new(seed, &mut queue, &mut dataset, &mut kv, Some(session));
            let outcome = router.dispatch(&mut ctx).await.expect("dispatch default");
            assert_eq!(outcome, RouteOutcome::Handled);
            assert_eq!(
                ctx.session()
                    .and_then(|s| s.cookies.get("mw"))
                    .map(String::as_str),
                Some("seen")
            );
        }

        let next = queue.fetch_next_request().expect("enqueued product");
        assert_eq!(next.label.as_deref(), Some("product"));
        {
            let mut ctx = CrawlContext::new(next, &mut queue, &mut dataset, &mut kv, None);
            let outcome = router.dispatch(&mut ctx).await.expect("dispatch product");
            assert_eq!(outcome, RouteOutcome::Handled);
        }

        let blocked = CrawlRequest::new("https://shop.test/private")
            .expect("blocked")
            .with_label("blocked");
        let mut ctx = CrawlContext::new(blocked, &mut queue, &mut dataset, &mut kv, None);
        let outcome = router.dispatch(&mut ctx).await.expect("dispatch stopped");
        assert_eq!(outcome, RouteOutcome::Stop);
    });

    assert_eq!(dataset.len(), 2);
    assert_eq!(dataset.items()[0]["kind"], "default");
    assert_eq!(dataset.items()[1]["kind"], "product");
    let saved: Option<String> = kv.get_json("last_product").expect("get kv");
    assert_eq!(saved.as_deref(), Some("https://shop.test/item/1"));
}

#[test]
fn proxy_configuration_rotates_pins_sessions_falls_back_and_redacts_debug() {
    let tier0 = ProxyTier::new([
        "http://alice:supersecret@dc1.proxy.test:8080".to_owned(),
        "http://bob:topsecret@dc2.proxy.test:8080".to_owned(),
    ])
    .expect("tier0");
    let tier1 =
        ProxyTier::new(["socks5://res:hidden@res1.proxy.test:1080".to_owned()]).expect("tier1");

    let mut cfg = ProxyConfiguration::with_tiers(vec![tier0, tier1]).expect("cfg");
    let debug_str = format!("{cfg:?}");
    assert!(!debug_str.contains("supersecret"));
    assert!(!debug_str.contains("topsecret"));
    assert!(!debug_str.contains("hidden"));
    assert!(debug_str.contains("***:***@dc1.proxy.test:8080"));
    assert_eq!(
        redact_proxy_url("http://user:pass@proxy.test:3128"),
        "http://***:***@proxy.test:3128"
    );

    let p1 = cfg.next_proxy().expect("p1");
    let p2 = cfg.next_proxy().expect("p2");
    assert_eq!(p1.tier(), 0);
    assert_ne!(p1.url(), p2.url());
    assert!(!format!("{p1:?}").contains("supersecret"));

    let pinned_a = cfg.proxy_for_session("sess-1").expect("pinned a");
    let pinned_b = cfg.proxy_for_session("sess-1").expect("pinned b");
    assert_eq!(pinned_a.url(), pinned_b.url());

    // Failing all tier-0 proxies falls back automatically to tier 1.
    cfg.mark_proxy_failed("http://alice:supersecret@dc1.proxy.test:8080");
    cfg.mark_proxy_failed("http://bob:topsecret@dc2.proxy.test:8080");
    let escalated = cfg.proxy_for_session("sess-1").expect("escalated");
    assert_eq!(escalated.tier(), 1);
    assert_eq!(escalated.url(), "socks5://res:hidden@res1.proxy.test:1080");
}

#[test]
fn autoscaled_pool_adapts_concurrency_and_enforces_token_bucket() {
    let settings = ConcurrencySettings::new()
        .with_bounds(1, 2, 4)
        .with_max_tasks_per_minute(120)
        .with_error_rate_threshold(0.2);
    let mut pool = AutoscaledPool::new(settings).expect("valid settings");

    // Initial capacity allows 2 tokens (120/min = 2/sec) and desired_concurrency = 2.
    assert!(matches!(
        pool.try_acquire_after(Duration::ZERO),
        AcquireDecision::Granted {
            active: 1,
            desired: 2
        }
    ));
    assert!(matches!(
        pool.try_acquire_after(Duration::ZERO),
        AcquireDecision::Granted {
            active: 2,
            desired: 2
        }
    ));
    assert!(matches!(
        pool.try_acquire_after(Duration::ZERO),
        AcquireDecision::AtCapacity {
            active: 2,
            desired: 2
        }
    ));

    // Releasing two clean completions scales desired_concurrency up to 3.
    pool.release(TaskOutcome::Succeeded);
    pool.release(TaskOutcome::Succeeded);
    assert_eq!(pool.desired_concurrency(), 3);

    // Token bucket is empty at t0, so immediate acquire is RateLimited until time advances.
    assert!(matches!(
        pool.try_acquire_after(Duration::ZERO),
        AcquireDecision::RateLimited { .. }
    ));
    assert!(matches!(
        pool.try_acquire_after(Duration::from_millis(600)),
        AcquireDecision::Granted {
            active: 1,
            desired: 3
        }
    ));

    // HTTP 429 rate-limit feedback immediately scales desired_concurrency down.
    pool.release(TaskOutcome::RateLimited);
    assert_eq!(pool.desired_concurrency(), 2);
}

#[test]
fn crawl_statistics_tracks_rates_durations_and_error_histogram() {
    let mut stats = CrawlStatistics::new();
    stats.record_finished(Duration::from_millis(100));
    stats.record_finished(Duration::from_millis(300));
    stats.record_retry("Timeout");
    stats.record_failed("Http429", Duration::from_millis(200));

    assert_eq!(stats.requests_finished(), 2);
    assert_eq!(stats.requests_failed(), 1);
    assert_eq!(stats.requests_retries(), 1);
    assert_eq!(stats.requests_total(), 3);
    assert!((stats.avg_duration_ms() - 200.0).abs() < 1e-6);

    let snap = stats.snapshot_after(Duration::from_secs(30));
    assert_eq!(snap.elapsed_ms, 30_000);
    assert!((snap.requests_per_minute - 6.0).abs() < 1e-6);
    assert_eq!(snap.error_classes.get("Timeout"), Some(&1));
    assert_eq!(snap.error_classes.get("Http429"), Some(&1));

    let json_val = stats.to_json().expect("json");
    assert_eq!(json_val["requests_total"], 3);
    assert_eq!(json_val["error_classes"]["Http429"], 1);
}
