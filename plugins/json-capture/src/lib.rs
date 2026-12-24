//! Captures JSON API responses matched by URL pattern and content-type,
//! streams them to a caller-supplied [`Sink`], and supports replay stubbing.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use seleniumbase_rs_plugin::{
    Capability, Category, Configurable, FulfilledResponse, Metadata, NetRule, NetworkInterest,
    Outcome, Plugin, PluginError, RequestDecision, RequestFilter, RequestView, ResponseView,
    Result, Sink, async_trait,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Default maximum response body size captured per JSON response (1 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;

/// Hard cap for response body capture (16 MiB).
pub const MAX_BODY_CAP_BYTES: usize = 16 * 1024 * 1024;

/// Configuration for [`JsonCapture`].
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct JsonCaptureConfig {
    /// URL glob patterns to observe (defaults to `["*"]`).
    pub url_patterns: Vec<String>,
    /// Maximum body size in bytes per response.
    pub max_body_bytes: usize,
    /// When `true`, `on_request` fulfills live requests that already have a
    /// registered replay stub without hitting the network.
    pub block_live_on_replay: bool,
    /// Optional request headers to attach to matching API requests.
    pub headers: BTreeMap<String, String>,
}

impl Default for JsonCaptureConfig {
    fn default() -> Self {
        Self {
            url_patterns: vec!["*".to_owned()],
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            block_live_on_replay: false,
            headers: BTreeMap::new(),
        }
    }
}

/// A captured JSON API response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CapturedJson {
    /// Request URL.
    pub url: String,
    /// HTTP method.
    pub method: String,
    /// HTTP status code.
    pub status: u16,
    /// Response MIME type.
    pub mime: String,
    /// Parsed JSON payload.
    pub body: Value,
}

/// Plugin that observes JSON API responses, streams them to a [`Sink`], and
/// stores replay stubs keyed by URL.
pub struct JsonCapture {
    config: JsonCaptureConfig,
    sink: Option<Arc<dyn Sink>>,
    captured: Mutex<Vec<CapturedJson>>,
    stubs: Mutex<BTreeMap<String, CapturedJson>>,
}

impl std::fmt::Debug for JsonCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JsonCapture")
            .field("config", &self.config)
            .field("has_sink", &self.sink.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for JsonCapture {
    fn default() -> Self {
        Self::new(JsonCaptureConfig::default())
    }
}

impl JsonCapture {
    /// Construct a [`JsonCapture`] plugin with `config`.
    #[must_use]
    pub fn new(config: JsonCaptureConfig) -> Self {
        Self {
            config,
            sink: None,
            captured: Mutex::default(),
            stubs: Mutex::default(),
        }
    }

    /// Attach a caller-supplied [`Sink`] for streaming captured JSON records.
    #[must_use]
    pub fn with_sink(mut self, sink: Arc<dyn Sink>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// Register or overwrite a replay stub for `url_pattern`.
    pub fn register_stub(&self, url_pattern: impl Into<String>, status: u16, body: Value) {
        let pattern = url_pattern.into();
        let entry = CapturedJson {
            url: pattern.clone(),
            method: "GET".to_owned(),
            status,
            mime: "application/json".to_owned(),
            body,
        };
        seleniumbase_rs_plugin::lock_unpoisoned(&self.stubs).insert(pattern, entry);
    }

    /// Look up a replay stub matching `url`.
    #[must_use]
    pub fn stub_for(&self, url: &str) -> Option<CapturedJson> {
        let stubs = seleniumbase_rs_plugin::lock_unpoisoned(&self.stubs);
        stubs
            .get(url)
            .or_else(|| {
                stubs
                    .iter()
                    .find(|(pat, _)| glob_match(pat, url))
                    .map(|(_, entry)| entry)
            })
            .cloned()
    }

    /// Promote all captured responses into replay stubs keyed by their URL.
    pub fn load_captured_into_replay(&self) -> usize {
        let captured = seleniumbase_rs_plugin::lock_unpoisoned(&self.captured).clone();
        let mut stubs = seleniumbase_rs_plugin::lock_unpoisoned(&self.stubs);
        let count = captured.len();
        for item in captured {
            stubs.insert(item.url.clone(), item);
        }
        count
    }

    /// Snapshot all captured JSON records so far.
    #[must_use]
    pub fn captured(&self) -> Vec<CapturedJson> {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.captured).clone()
    }

    /// Drain and return all captured JSON records.
    #[must_use]
    pub fn drain_captured(&self) -> Vec<CapturedJson> {
        let mut guard = seleniumbase_rs_plugin::lock_unpoisoned(&self.captured);
        std::mem::take(&mut *guard)
    }

    fn matches_url(&self, url: &str) -> bool {
        self.config
            .url_patterns
            .iter()
            .any(|pat| glob_match(pat, url))
    }
}

impl Configurable for JsonCapture {
    const NAME: &'static str = "json-capture";

    fn describe() -> Metadata {
        Metadata::new(Category::Core)
            .version(env!("CARGO_PKG_VERSION"))
            .summary(
                "Captures matching JSON API responses, streams them to a sink, and replays stubs.",
            )
            .capabilities([
                Capability::NetObserve,
                Capability::NetBodies,
                Capability::NetIntercept,
            ])
            .optional(Capability::NetFulfill)
    }

    fn configure(config: &Value) -> Result<Self> {
        let cfg: JsonCaptureConfig = if config.is_null() {
            JsonCaptureConfig::default()
        } else {
            JsonCaptureConfig::deserialize(config)
                .map_err(|e| PluginError::config_source("json-capture: invalid config", e))?
        };
        if cfg.url_patterns.is_empty() {
            return Err(PluginError::Config(
                "json-capture: url_patterns must not be empty".into(),
            ));
        }
        if cfg.max_body_bytes == 0 || cfg.max_body_bytes > MAX_BODY_CAP_BYTES {
            return Err(PluginError::Config(format!(
                "json-capture: max_body_bytes must be between 1 and {MAX_BODY_CAP_BYTES}"
            )));
        }
        Ok(Self::new(cfg))
    }
}

#[async_trait]
impl Plugin for JsonCapture {
    fn name(&self) -> &str {
        Self::NAME
    }

    fn metadata(&self) -> Metadata {
        let mut meta = Self::describe();
        if self.config.block_live_on_replay {
            meta = meta.capability(Capability::NetFulfill);
        }
        meta
    }

    fn network(&self) -> NetworkInterest {
        let mut interest = NetworkInterest::none();
        let has_headers = !self.config.headers.is_empty();
        let block = self.config.block_live_on_replay;
        for pat in &self.config.url_patterns {
            let filter = RequestFilter::any()
                .url(pat.as_str())
                .max_body(self.config.max_body_bytes);
            if block || has_headers {
                interest = interest.observe(filter.clone());
                if has_headers {
                    if block {
                        interest = interest.intercept(filter.clone());
                    }
                    interest =
                        interest.rule(NetRule::set_headers(filter, self.config.headers.clone()));
                } else {
                    interest = interest.intercept(filter);
                }
            } else {
                interest = interest.observe(filter);
            }
        }
        interest
    }

    async fn on_request(&self, request: &RequestView) -> Result<RequestDecision> {
        if self.config.block_live_on_replay
            && let Some(stub) = self.stub_for(&request.url)
        {
            let body = serde_json::to_vec(&stub.body)
                .map_err(|e| PluginError::with_source("json-capture: serialize stub body", e))?;
            return Ok(RequestDecision::Fulfill(FulfilledResponse::new(
                stub.status,
                vec![("content-type".to_owned(), stub.mime)],
                body,
            )));
        }
        Ok(RequestDecision::Continue)
    }

    async fn on_response(&self, response: &ResponseView<'_>) -> Result<()> {
        if response.outcome != Outcome::Ok || response.status == 0 {
            return Ok(());
        }
        if !is_json_mime(response.mime) || !self.matches_url(&response.request.url) {
            return Ok(());
        }
        let Some(bytes) = response.body else {
            return Ok(());
        };
        let Ok(body) = serde_json::from_slice::<Value>(bytes) else {
            return Ok(());
        };
        let record = CapturedJson {
            url: response.request.url.clone(),
            method: response.request.method.clone(),
            status: response.status,
            mime: response.mime.to_owned(),
            body,
        };
        if let Some(sink) = &self.sink {
            sink.record(&json!({
                "url": record.url,
                "method": record.method,
                "status": record.status,
                "mime": record.mime,
                "body": record.body,
            }))?;
        }
        seleniumbase_rs_plugin::lock_unpoisoned(&self.captured).push(record);
        Ok(())
    }
}

fn is_json_mime(mime: &str) -> bool {
    let base = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    base == "application/json" || base == "text/json" || base.ends_with("+json")
}

fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut rest = text;
    if let Some(first) = parts.first()
        && !first.is_empty()
    {
        let Some(after) = rest.strip_prefix(first) else {
            return false;
        };
        rest = after;
    }
    if let Some(last) = parts.last()
        && !last.is_empty()
    {
        let Some(before) = rest.strip_suffix(last) else {
            return false;
        };
        rest = before;
    }
    for mid in &parts[1..parts.len().saturating_sub(1)] {
        if mid.is_empty() {
            continue;
        }
        let Some(pos) = rest.find(mid) else {
            return false;
        };
        rest = &rest[pos + mid.len()..];
    }
    true
}

#[cfg(test)]
mod tests {
    use seleniumbase_rs_plugin::{
        CapabilitySet, Descriptor, PluginSet, PluginSpec, Registry, RequestView, ResourceKind,
    };
    use seleniumbase_rs_plugin_testing::{VecSink, drive_request, drive_response};

    use super::*;

    #[test]
    fn captures_matching_json_streams_to_sink_and_replays_stub() {
        let sink = Arc::new(VecSink::new());
        let plugin = JsonCapture::new(JsonCaptureConfig {
            url_patterns: vec!["https://api.example.com/v1/*".into()],
            block_live_on_replay: true,
            ..JsonCaptureConfig::default()
        })
        .with_sink(sink.clone());

        let caps = CapabilitySet::from_iter([
            Capability::NetObserve,
            Capability::NetBodies,
            Capability::NetIntercept,
        ]);
        let registry = Registry::new().with(Descriptor::of::<JsonCapture>());
        assert_eq!(registry.names(), ["json-capture"]);
        let built = registry
            .build(
                &PluginSpec::new("json-capture")
                    .options(serde_json::to_value(&plugin.config).unwrap()),
            )
            .unwrap();
        assert_eq!(built.name(), "json-capture");

        let req = RequestView::new(
            "https://api.example.com/v1/items",
            "GET",
            ResourceKind::Fetch,
        );
        let resp = ResponseView::new(&req, 200, "application/json; charset=utf-8")
            .body(br#"{"items":[1,2,3]}"#);
        let errors = drive_response(
            &PluginSet::new().with_grants(plugin, caps.clone()).unwrap(),
            resp,
        );
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(sink.lines().len(), 1);
        assert_eq!(sink.lines()[0]["body"]["items"][1], 2);

        let replay = JsonCapture::new(JsonCaptureConfig {
            url_patterns: vec!["https://api.example.com/*".into()],
            block_live_on_replay: true,
            ..JsonCaptureConfig::default()
        });
        replay.register_stub("https://api.example.com/v1/*", 200, json!({"cached": true}));
        assert_eq!(
            replay
                .stub_for("https://api.example.com/v1/users")
                .map(|s| s.body),
            Some(json!({"cached": true}))
        );
        let denied_set = PluginSet::new().with_grants(replay, caps.clone()).unwrap();
        let denied = drive_request(&denied_set, req.clone());
        assert!(
            matches!(&denied, RequestDecision::Block(msg) if msg.contains("net.fulfill")),
            "{denied:?}"
        );

        let replay_strict = JsonCapture::new(JsonCaptureConfig {
            url_patterns: vec!["https://api.example.com/*".into()],
            block_live_on_replay: true,
            ..JsonCaptureConfig::default()
        });
        replay_strict.register_stub("https://api.example.com/v1/*", 200, json!({"cached": true}));
        let strict_set = PluginSet::strict().with(replay_strict).unwrap();
        let decision = drive_request(&strict_set, req);
        match decision {
            RequestDecision::Fulfill(fulfilled) => {
                assert_eq!(fulfilled.status, 200);
                assert_eq!(
                    fulfilled.headers,
                    vec![("content-type".to_owned(), "application/json".to_owned())]
                );
                let parsed: Value = serde_json::from_slice(&fulfilled.body).unwrap();
                assert_eq!(parsed, json!({"cached": true}));
            }
            other => panic!("expected Fulfill decision, got {other:?}"),
        }
    }
}
