//! Containerized persistent browser sessions for `seleniumbase-rs`.
//!
//! Keep cookies, `localStorage`, `sessionStorage`, authentication state, open
//! tabs, and regional identity alive across calls and runs without reconnecting
//! or repeating logins. Pair with built-in geolocation targeting, proxy/IP
//! auto-rotation across isolated contexts, session TTL expiry, interactive
//! manual sign-in capture, and dynamic SPA flow/extraction tasks.
//!
//! Browser extension loading (`.crx`, `.zip`, unpacked Manifest V3 folders) is
//! handled exclusively by `seleniumbase-rs-plugin-crx` (`--plugin crx`). Both
//! plugins compose cleanly in the same [`PluginSet`](seleniumbase_rs_plugin::PluginSet).
//!
//! ```
//! use seleniumbase_rs_plugin::PluginSet;
//! use seleniumbase_rs_plugin_browser::BrowserSession;
//!
//! // One-line containerized persistent session
//! let plugin = BrowserSession::container("checkout-account")?;
//! let plugins = PluginSet::strict().with(plugin)?;
//! assert_eq!(plugins.names(), ["browser"]);
//! # Ok::<(), seleniumbase_rs_plugin::PluginError>(())
//! ```

mod config;
mod flow;
pub mod geo;
mod interactive;
pub mod profile_set;
mod session;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use seleniumbase_rs_plugin::config::options;
use seleniumbase_rs_plugin::{
    BrowserHandle, Capability, Category, Configurable, ContextSettings, Engine, HostScope,
    LaunchSettings, Metadata, NavOutcome, NetRule, NetworkInterest, OptionSpec, OptionType,
    PageHandle, PathScope, Plugin, PluginError, RequestFilter, Requirements, Result, Task,
    TaskContext, async_trait,
};
use serde_json::{Value, json};

pub use config::{
    ProfileReferrerRule, RotationMode, SessionConfig, SessionConfigBuilder, TargetBrowser,
};
pub use geo::GeoProfile;
pub use profile_set::{BucketSignature, ProfileEntry, ProfileSet};
pub use session::{ContainerIdentity, OriginStorage, SaveSummary};

const NAME: &str = "browser";
pub(crate) const MS_PER_SECOND: u64 = 1_000;
const MAX_RECORDED_TABS: usize = 32;
const MAX_CDP_OVERRIDES: usize = 5;

struct BlockingState<T> {
    result: Option<std::thread::Result<T>>,
    waker: Option<Waker>,
}

struct BlockingOp<T> {
    state: Arc<Mutex<BlockingState<T>>>,
}

impl<T> Future for BlockingOp<T> {
    type Output = std::thread::Result<T>;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(result) = guard.result.take() {
            Poll::Ready(result)
        } else {
            guard.waker = Some(context.waker().clone());
            Poll::Pending
        }
    }
}

async fn spawn_blocking_io<T, F>(work: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let state: Arc<Mutex<BlockingState<Result<T>>>> = Arc::new(Mutex::new(BlockingState {
        result: None,
        waker: None,
    }));
    let worker_state = Arc::clone(&state);
    std::thread::Builder::new()
        .name("sbrs-browser-io".to_owned())
        .spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
            let waker = {
                let mut guard = worker_state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.result = Some(outcome);
                guard.waker.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        })
        .map_err(|error| PluginError::with_source("browser: spawn blocking I/O thread", error))?;

    BlockingOp { state }
        .await
        .unwrap_or_else(|_| Err(PluginError::other("browser: blocking I/O worker panicked")))
}

struct JoinAll<F> {
    futures: Vec<Option<F>>,
}

impl<F: Future + Unpin> Future for JoinAll<F> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        let mut all_done = true;
        for slot in &mut self.futures {
            if let Some(future) = slot.as_mut() {
                if Pin::new(future).poll(context).is_ready() {
                    *slot = None;
                } else {
                    all_done = false;
                }
            }
        }
        if all_done {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProxyTarget {
    Browser,
    Context,
}

/// Live state tracked for one running browser instance.
#[derive(Debug, Default)]
struct LiveState {
    /// Cached storage hydration init script from the loaded container.
    storage_init_script: Option<String>,
    /// Per-origin `localStorage` and `sessionStorage` captured during this run.
    storage: BTreeMap<String, OriginStorage>,
    /// Open `http://`/`https://` tab URLs observed during this run.
    tabs: Vec<String>,
    /// Resolved container identity (loaded + config overrides).
    identity: ContainerIdentity,
}

/// Containerized persistent browser sessions plugin. See the [crate docs](crate).
#[derive(Debug)]
pub struct BrowserSession {
    config: SessionConfig,
    store: Option<session::Store>,
    proxy_cursor: Arc<AtomicUsize>,
    live: Mutex<LiveState>,
}

impl BrowserSession {
    /// One-line constructor for a named persistent container (`save_on_close = true`,
    /// `restore_tabs = true`).
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] when `name` is invalid or persistence is unavailable.
    pub fn container(name: impl Into<String>) -> Result<Self> {
        let config = SessionConfig::builder()
            .session(name)
            .save_on_close(/* save = */ true)
            .restore_tabs(/* restore = */ true)
            .build()?;
        Self::new(config)
    }

    /// One-line constructor for a geo-targeted persistent container.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] when `name` or `country` is invalid.
    pub fn for_country(name: impl Into<String>, country: impl Into<String>) -> Result<Self> {
        let config = SessionConfig::builder()
            .session(name)
            .country(country)
            .save_on_close(/* save = */ true)
            .restore_tabs(/* restore = */ true)
            .build()?;
        Self::new(config)
    }

    /// One-line constructor for a Firefox persistent session (`TargetBrowser::Firefox`,
    /// WebDriver BiDi preload scripts + Firefox locale/UA preferences).
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] when `name` is invalid or persistence is unavailable.
    pub fn for_firefox(name: impl Into<String>) -> Result<Self> {
        let config = SessionConfig::builder()
            .session(name)
            .browser(TargetBrowser::Firefox)
            .restore_tabs(/* restore = */ true)
            .build()?;
        Self::new(config)
    }

    /// One-line constructor for a Safari persistent session (`TargetBrowser::Safari`,
    /// `safaridriver`-safe launch settings + storage/identity init scripts).
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] when `name` is invalid or persistence is unavailable.
    pub fn for_safari(name: impl Into<String>) -> Result<Self> {
        let config = SessionConfig::builder()
            .session(name)
            .browser(TargetBrowser::Safari)
            .restore_tabs(/* restore = */ true)
            .build()?;
        Self::new(config)
    }

    /// Builds the plugin from a validated [`SessionConfig`].
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] when any option in `config` is invalid.
    pub fn new(mut config: SessionConfig) -> Result<Self> {
        config.normalize_and_check()?;
        let store = session::Store::from_config(&config)?;
        let loaded_identity = match &store {
            Some(store) => store.peek_identity(config.ttl_secs)?,
            None => None,
        };
        let identity = Self::merge_identity(&config, loaded_identity.as_ref());
        Ok(Self::from_identity(
            config,
            store,
            Arc::new(AtomicUsize::new(0)),
            identity,
        ))
    }

    fn from_identity(
        config: SessionConfig,
        store: Option<session::Store>,
        proxy_cursor: Arc<AtomicUsize>,
        identity: ContainerIdentity,
    ) -> Self {
        let live = LiveState {
            identity,
            ..LiveState::default()
        };
        Self {
            config,
            store,
            proxy_cursor,
            live: Mutex::new(live),
        }
    }

    /// Returns the configuration this plugin was built with.
    #[must_use]
    pub fn config(&self) -> &SessionConfig {
        &self.config
    }

    /// Attach or replace the 256-bit AES-GCM key used to encrypt saved profiles.
    #[must_use]
    pub fn with_encryption_key(mut self, key: [u8; 32]) -> Self {
        self.config.encryption_key = Some(key);
        self.store = self.store.take().map(|s| s.with_encryption_key(key));
        self
    }

    /// Capture cookies, Web Storage, open tabs, fingerprint, `user_data_dir`,
    /// and referrer policy into this profile's persistent store.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if no `session` is configured or persistence fails.
    pub async fn save_profile(&self, browser: &dyn BrowserHandle) -> Result<SaveSummary> {
        self.save_container(browser).await
    }

    /// Restore a saved profile's cookies, storage init script, and identity into
    /// `browser`. Returns `false` if no saved profile exists or its TTL expired.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if no `session` is configured or loading/restoring fails.
    pub async fn load_profile(&self, browser: &dyn BrowserHandle) -> Result<bool> {
        let Some(ref store) = self.store else {
            return Err(PluginError::Config(
                "browser: `load_profile` requires a configured `session` name".into(),
            ));
        };
        let Some(snapshot) = self.load_store_async(store).await? else {
            return Ok(false);
        };
        let _restored = session::restore_cookies(browser, &snapshot.cookies).await?;
        let mut live = self.live();
        live.storage_init_script = snapshot.storage_init_script();
        live.storage = snapshot.storage;
        live.tabs = snapshot.tabs;
        live.identity = self.build_identity(Some(&snapshot.identity));
        Ok(true)
    }

    /// Delete the saved container profile on disk for this plugin's configured session.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if no session is configured, or [`PluginError`] on I/O failure.
    pub fn delete_profile(&self) -> Result<bool> {
        let Some(store) = &self.store else {
            return Err(PluginError::Config(
                "browser: `delete_profile` requires a configured `session` name".into(),
            ));
        };
        store.delete()
    }

    /// List saved profile names inside `dir` (or the default `saved_sessions` directory).
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if the directory cannot be read.
    pub fn list_profiles(dir: Option<&std::path::Path>) -> Result<Vec<String>> {
        let fallback = std::path::PathBuf::from(config::DEFAULT_SESSION_DIR);
        let root = dir.unwrap_or(&fallback);
        session::Store::list_in(root)
    }

    fn live(&self) -> MutexGuard<'_, LiveState> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn build_identity(&self, loaded: Option<&ContainerIdentity>) -> ContainerIdentity {
        Self::merge_identity(&self.config, loaded)
    }

    fn merge_identity(
        config: &SessionConfig,
        loaded: Option<&ContainerIdentity>,
    ) -> ContainerIdentity {
        let base = loaded.cloned().unwrap_or_default();
        let fingerprint = config.fingerprint.clone().or(base.fingerprint);
        let fp_str = |key: &str| {
            fingerprint
                .as_ref()
                .and_then(|v| v.get(key))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        let fp_geo = fingerprint
            .as_ref()
            .and_then(|v| v.get("geolocation"))
            .and_then(|g| Some([g.get("latitude")?.as_f64()?, g.get("longitude")?.as_f64()?]));
        ContainerIdentity {
            country: config.country.clone().or(base.country),
            locale: config
                .effective_locale()
                .map(str::to_owned)
                .or(base.locale)
                .or_else(|| fp_str("locale")),
            timezone: config
                .effective_timezone()
                .map(str::to_owned)
                .or(base.timezone)
                .or_else(|| fp_str("timezone")),
            geolocation: config
                .effective_geolocation()
                .map(|(lat, lon)| [lat, lon])
                .or(base.geolocation)
                .or(fp_geo),
            user_agent: config
                .user_agent
                .clone()
                .or(base.user_agent)
                .or_else(|| fp_str("user_agent")),
            proxy_index: base.proxy_index,
            fingerprint,
            user_data_dir: config.user_data_dir.clone().or(base.user_data_dir),
            referrer_policy: config.referrer_policy.clone().or(base.referrer_policy),
            referrer_rules: if config.referrer_rules.is_empty() {
                base.referrer_rules
            } else {
                config.referrer_rules.clone()
            },
        }
    }

    fn effective_referrer_interest(&self) -> NetworkInterest {
        let mut interest = NetworkInterest::none();
        let live_id = self.live().identity.clone();
        let policy = self
            .config
            .referrer_policy
            .as_deref()
            .or(live_id.referrer_policy.as_deref());
        if let Some(policy) = policy {
            interest = interest.rule(NetRule::set_headers(
                RequestFilter::any(),
                [("Referrer-Policy", policy)],
            ));
        }
        let rules = if self.config.referrer_rules.is_empty() {
            &live_id.referrer_rules
        } else {
            &self.config.referrer_rules
        };
        for rule in rules {
            interest = interest.rule(rule.to_net_rule());
        }
        interest
    }

    fn next_proxy(&self, target: ProxyTarget) -> Option<(usize, String)> {
        if self.config.proxies.is_empty() {
            return None;
        }
        let len = self.config.proxies.len();
        let idx = match self.config.rotation {
            RotationMode::Sticky => {
                if target == ProxyTarget::Context {
                    return None;
                }
                self.live().identity.proxy_index.unwrap_or(0) % len
            }
            RotationMode::RoundRobin => self.proxy_cursor.fetch_add(1, Ordering::Relaxed) % len,
            RotationMode::PerContext => {
                if target == ProxyTarget::Context {
                    self.proxy_cursor.fetch_add(1, Ordering::Relaxed) % len
                } else {
                    0
                }
            }
        };
        Some((idx, self.config.proxies[idx].clone()))
    }

    async fn save_container(&self, browser: &dyn BrowserHandle) -> Result<SaveSummary> {
        let Some(ref store) = self.store else {
            return Err(PluginError::other(
                "browser: saving a container requires `session`",
            ));
        };
        let cookies = session::capture_cookies(browser).await?;
        let now_ms = session::unix_millis();
        let expires_at_ms = self
            .config
            .ttl_secs
            .map(|ttl| now_ms.saturating_add(ttl.saturating_mul(MS_PER_SECOND)));
        let (storage, tabs, identity) = {
            let live = self.live();
            (
                live.storage.clone(),
                live.tabs.clone(),
                live.identity.clone(),
            )
        };
        let summary = SaveSummary {
            session: store.name().to_owned(),
            cookies: cookies.len(),
            storage_origins: storage.len(),
            tabs: tabs.len(),
        };
        let snapshot = session::ContainerSnapshot {
            saved_at_ms: now_ms,
            expires_at_ms,
            cookies,
            storage,
            tabs,
            identity,
        };
        let store = store.clone();
        spawn_blocking_io(move || store.write(&snapshot)).await?;
        Ok(summary)
    }

    async fn load_store_async(
        &self,
        store: &session::Store,
    ) -> Result<Option<session::ContainerSnapshot>> {
        let store = store.clone();
        let ttl_secs = self.config.ttl_secs;
        spawn_blocking_io(move || store.load(ttl_secs)).await
    }

    fn record_tab(&self, url: &str) {
        if !session::is_http_url(url) {
            return;
        }
        let mut live = self.live();
        if !live.tabs.iter().any(|existing| existing == url) && live.tabs.len() < MAX_RECORDED_TABS
        {
            live.tabs.push(url.to_owned());
        }
    }

    fn record_storage(&self, origin: String, storage: OriginStorage) {
        if storage.local_storage.is_empty() && storage.session_storage.is_empty() {
            return;
        }
        let mut live = self.live();
        live.storage.insert(origin, storage);
    }
}

fn option_specs() -> [OptionSpec; 14] {
    [
        OptionSpec::new("session", OptionType::String)
            .description("Persistent container name (alias: container)"),
        OptionSpec::new(
            "browser",
            OptionType::Enum(vec!["chromium".into(), "firefox".into(), "safari".into()]),
        )
        .default_value("chromium")
        .description("Target browser family (also accepts chrome, edge, brave, opera, vivaldi)"),
        OptionSpec::new("save_on_close", OptionType::Bool)
            .default_value("false")
            .description("Persist cookies, storage, tabs, and identity before close (CDP)"),
        OptionSpec::new("session_dir", OptionType::String)
            .default_value(config::DEFAULT_SESSION_DIR)
            .description("Directory storing <session>.json container files"),
        OptionSpec::new("restore_tabs", OptionType::Bool)
            .default_value("true")
            .description("Reopen saved HTTP(S) tab URLs on restore"),
        OptionSpec::new("ttl_secs", OptionType::Integer)
            .description("Optional container expiry TTL in seconds (1..=2592000)"),
        OptionSpec::new("country", OptionType::String)
            .description("Two-letter ISO country code deriving locale, timezone, and coords"),
        OptionSpec::new("locale", OptionType::String)
            .description("Explicit BCP-47 locale override (for example de-DE)"),
        OptionSpec::new("timezone", OptionType::String)
            .description("Explicit IANA timezone override (for example Europe/Berlin)"),
        OptionSpec::new("geolocation", OptionType::Object)
            .description("Explicit [latitude, longitude] coordinates"),
        OptionSpec::new("user_agent", OptionType::String)
            .description("Explicit User-Agent override"),
        OptionSpec::new("proxies", OptionType::StringList)
            .description("Proxy URL pool for IP rotation"),
        OptionSpec::new(
            "rotation",
            OptionType::Enum(vec![
                "sticky".into(),
                "round-robin".into(),
                "per-context".into(),
            ]),
        )
        .default_value("sticky")
        .description("Proxy rotation policy across launches and contexts"),
        OptionSpec::new("interactive", OptionType::Bool)
            .default_value("false")
            .description("Open headed browser for manual sign-in capture (CDP task)"),
    ]
}

fn non_cdp_identity_script(identity: &ContainerIdentity) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(ref locale) = identity.locale
        && let Ok(locale_js) = serde_json::to_string(locale)
    {
        let primary = locale.split('-').next().unwrap_or(locale);
        let langs = if primary == locale {
            vec![locale.as_str()]
        } else {
            vec![locale.as_str(), primary]
        };
        if let Ok(langs_js) = serde_json::to_string(&langs) {
            parts.push(format!(
                "Object.defineProperty(Object.getPrototypeOf(navigator), 'language', {{ get: () => {locale_js}, configurable: true }});\
                 Object.defineProperty(Object.getPrototypeOf(navigator), 'languages', {{ get: () => Object.freeze({langs_js}), configurable: true }});"
            ));
        }
    }
    if let Some(ref ua) = identity.user_agent
        && let Ok(ua_js) = serde_json::to_string(ua)
    {
        parts.push(format!(
            "Object.defineProperty(Object.getPrototypeOf(navigator), 'userAgent', {{ get: () => {ua_js}, configurable: true }});"
        ));
    }
    if let Some([lat, lon]) = identity.geolocation {
        parts.push(format!(
            "if (navigator.geolocation) {{ const _pos = {{ coords: {{ latitude: {lat}, longitude: {lon}, accuracy: 100, altitude: null, altitudeAccuracy: null, heading: null, speed: null }}, timestamp: Date.now() }}; \
             navigator.geolocation.getCurrentPosition = (ok) => {{ if (typeof ok === 'function') ok(_pos); }}; }}"
        ));
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!(
        "(() => {{ try {{ {} }} catch (_) {{}} }})();",
        parts.join("\n")
    ))
}

fn declared() -> Metadata {
    Metadata::new(Category::Environment)
        .version(env!("CARGO_PKG_VERSION"))
        .summary(
            "Containerized persistent browser sessions across Chromium, Firefox, and Safari: \
             cookies, Web Storage, open tabs, identity, TTL expiry, geolocation, IP rotation, and SPA flows",
        )
        .optional(Capability::LaunchArgs)
        .optional(Capability::LaunchPrefs)
        .optional(Capability::LaunchProxy)
        .optional(Capability::Contexts)
        .optional(Capability::CookiesRead)
        .optional(Capability::CookiesWrite)
        .optional(Capability::PageScript(HostScope::Everywhere))
        .optional(Capability::PageEvaluate)
        .optional(Capability::PageNavigate)
        .optional(Capability::Cdp("Emulation".into()))
        .optional(Capability::Cdp("Network".into()))
        .optional(Capability::Clock)
        .optional(Capability::NetIntercept)
        .optional(Capability::Task)
        .options(option_specs())
}

impl Configurable for BrowserSession {
    const NAME: &'static str = NAME;

    fn describe() -> Metadata {
        declared()
    }

    fn configure(value: &Value) -> Result<Self> {
        let config = if value.is_null() {
            SessionConfig::new()
        } else {
            options::<SessionConfig>(NAME, value)?
        };
        Self::new(config)
    }
}

#[async_trait]
impl Task for BrowserSession {
    async fn run(&self, cx: &TaskContext<'_>) -> Result<Value> {
        let browser = cx.plugins.guarded_browser(NAME, cx.browser)?;
        if self.config.interactive {
            let Some(ref store) = self.store else {
                return Err(PluginError::other(
                    "browser: `interactive` requires `session`",
                ));
            };
            let url = interactive::start_url(cx.input)?;
            let store_check = store.clone();
            spawn_blocking_io(move || store_check.check_writable()).await?;
            let page = browser.new_page(url).await?;
            cx.prompt
                .wait(self.config.pause_message_or_default(), &*page)
                .await
                .map_err(|error| {
                    PluginError::with_source(
                        "browser: `interactive` needs a person at the keyboard",
                        error,
                    )
                })?;
            if let Ok(current) = page.url().await {
                self.record_tab(&current);
            }
            if let Some((origin, st)) = flow::snapshot_page_storage(&*page).await? {
                self.record_storage(origin, st);
            }
            let summary = self.save_container(&browser).await?;
            let out = serde_json::to_value(&summary)
                .map_err(|e| PluginError::with_source("browser", e))?;
            cx.sink.record(&out)?;
            return Ok(out);
        }

        let (extracted, visited_urls, captured_storage, save_flag) =
            flow::execute(&browser, cx.input).await?;
        for url in visited_urls {
            self.record_tab(&url);
        }
        for (origin, st) in captured_storage {
            self.record_storage(origin, st);
        }
        let saved = if (save_flag || self.config.save_on_close) && self.store.is_some() {
            Some(self.save_container(&browser).await?)
        } else {
            None
        };
        let out = json!({
            "session": self.config.session,
            "extracted": extracted,
            "saved": saved,
        });
        cx.sink.record(&out)?;
        Ok(out)
    }
}

#[async_trait]
impl Plugin for BrowserSession {
    fn name(&self) -> &str {
        NAME
    }

    fn requirements(&self) -> Requirements {
        let mut needs = Requirements::empty();
        if self.config.interactive {
            needs = needs | Requirements::HEADFUL | Requirements::CHROMIUM_ONLY;
        }
        needs
    }

    fn metadata(&self) -> Metadata {
        let mut meta = Metadata::new(Category::Environment)
            .version(env!("CARGO_PKG_VERSION"))
            .summary(
                "Containerized persistent browser sessions across Chromium, Firefox, and Safari: \
                 cookies, Web Storage, open tabs, identity, TTL expiry, geolocation, IP rotation, and SPA flows",
            )
            .capability(Capability::PageNavigate)
            .capability(Capability::PageEvaluate)
            .capability(Capability::PageScript(HostScope::Everywhere))
            .capability(Capability::Clock)
            .options(option_specs());

        if self.config.browser.is_chromium() {
            meta = meta.capability(Capability::Task);
            if self.config.effective_locale().is_some()
                || self.config.effective_timezone().is_some()
                || self.config.effective_geolocation().is_some()
            {
                meta = meta
                    .capability(Capability::LaunchArgs)
                    .capability(Capability::Cdp("Emulation".into()));
            }
            if self.config.user_agent.is_some() {
                meta = meta.capability(Capability::Cdp("Network".into()));
            }
            if !self.config.proxies.is_empty() {
                meta = meta
                    .capability(Capability::LaunchProxy)
                    .capability(Capability::Contexts);
            }
        } else if self.config.browser == TargetBrowser::Firefox {
            if self.config.effective_locale().is_some() || self.config.user_agent.is_some() {
                meta = meta.capability(Capability::LaunchPrefs);
            }
            if !self.config.proxies.is_empty() {
                meta = meta.capability(Capability::LaunchProxy);
            }
        }
        if !self.effective_referrer_interest().is_empty() {
            meta = meta.capability(Capability::NetIntercept);
        }
        if let Some(ref store) = self.store {
            meta = meta
                .capability(Capability::CookiesWrite)
                .capability(Capability::HostFsRead(PathScope::Declared(vec![
                    store.file().to_path_buf(),
                ])));
            if self.config.saves() {
                meta =
                    meta.capability(Capability::CookiesRead)
                        .capability(Capability::HostFsWrite(PathScope::Declared(vec![
                            store.dir().to_path_buf(),
                        ])));
            }
        }
        meta
    }

    fn task(&self) -> Option<&dyn Task> {
        self.config
            .browser
            .is_chromium()
            .then_some(self as &dyn Task)
    }

    fn network(&self) -> NetworkInterest {
        self.effective_referrer_interest()
    }

    fn per_launch(&self) -> Option<Arc<dyn Plugin>> {
        let identity = self.live().identity.clone();
        Some(Arc::new(Self::from_identity(
            self.config.clone(),
            self.store.clone(),
            Arc::clone(&self.proxy_cursor),
            identity,
        )))
    }

    async fn before_launch(&self, launch: &mut LaunchSettings) -> Result<()> {
        let loaded = match &self.store {
            Some(store) => self.load_store_async(store).await?,
            None => None,
        };
        let mut identity = self.build_identity(loaded.as_ref().map(|s| &s.identity));

        match self.config.browser {
            TargetBrowser::Chromium => {
                if let Some(ref locale) = identity.locale {
                    let arg = format!("--lang={locale}");
                    if !launch.args.contains(&arg) {
                        launch.args.push(arg);
                    }
                }
                if launch.proxy.is_none()
                    && let Some((idx, proxy_url)) = self.next_proxy(ProxyTarget::Browser)
                {
                    launch.proxy = Some(proxy_url);
                    identity.proxy_index = Some(idx);
                }
            }
            TargetBrowser::Firefox => {
                if let Some(ref locale) = identity.locale {
                    launch
                        .prefs
                        .insert("intl.accept_languages".to_owned(), json!(locale));
                    launch
                        .prefs
                        .insert("intl.locale.requested".to_owned(), json!(locale));
                }
                if let Some(ref ua) = identity.user_agent {
                    launch
                        .prefs
                        .insert("general.useragent.override".to_owned(), json!(ua));
                }
                if launch.proxy.is_none()
                    && let Some((idx, proxy_url)) = self.next_proxy(ProxyTarget::Browser)
                {
                    launch.proxy = Some(proxy_url);
                    identity.proxy_index = Some(idx);
                }
            }
            TargetBrowser::Safari => {}
        }

        let mut live = self.live();
        live.identity = identity;
        if let Some(snapshot) = loaded {
            live.storage_init_script = snapshot.storage_init_script();
            live.storage = snapshot.storage;
            live.tabs = snapshot.tabs;
        }
        Ok(())
    }

    async fn before_context(&self, settings: &mut ContextSettings) -> Result<()> {
        if settings.proxy.is_none()
            && let Some((_, proxy_url)) = self.next_proxy(ProxyTarget::Context)
        {
            settings.proxy = Some(proxy_url);
        }
        Ok(())
    }

    async fn on_browser(&self, browser: &dyn BrowserHandle) -> Result<()> {
        if self.config.save_on_close && browser.engine() != Engine::Cdp {
            return Err(PluginError::other(
                "browser: `save_on_close` requires the pure CDP engine (`before_close` hook)",
            ));
        }
        let Some(ref store) = self.store else {
            return Ok(());
        };
        if let Some(snapshot) = self.load_store_async(store).await? {
            let _restored = session::restore_cookies(browser, &snapshot.cookies).await?;
            let tabs_to_open = if self.config.restore_tabs {
                snapshot.tabs.clone()
            } else {
                Vec::new()
            };
            {
                let mut live = self.live();
                live.storage_init_script = snapshot.storage_init_script();
                live.storage = snapshot.storage;
                live.tabs = snapshot.tabs;
                live.identity = self.build_identity(Some(&snapshot.identity));
            }
            for url in tabs_to_open {
                if browser.new_page(Some(&url)).await.is_err() {
                    // Best-effort tab restore: keep restoring remaining tabs if one fails to open.
                }
            }
        }
        Ok(())
    }

    async fn on_page_created(&self, page: &dyn PageHandle) -> Result<()> {
        let (script, identity) = {
            let live = self.live();
            (live.storage_init_script.clone(), live.identity.clone())
        };
        if let Some(src) = script {
            page.add_init_script(&src).await?;
        }
        if page.engine() == Engine::Cdp {
            let mut overrides = Vec::with_capacity(MAX_CDP_OVERRIDES);
            if let Some(ref locale) = identity.locale {
                overrides.push(Some(
                    page.send("Emulation.setLocaleOverride", json!({ "locale": locale })),
                ));
            }
            if let Some(ref tz) = identity.timezone {
                overrides.push(Some(
                    page.send("Emulation.setTimezoneOverride", json!({ "timezoneId": tz })),
                ));
            }
            if let Some([lat, lon]) = identity.geolocation {
                overrides.push(Some(page.send(
                    "Emulation.setGeolocationOverride",
                    json!({ "latitude": lat, "longitude": lon, "accuracy": 100.0 }),
                )));
            }
            if let Some(ref ua) = identity.user_agent {
                overrides.push(Some(
                    page.send("Network.setUserAgentOverride", json!({ "userAgent": ua })),
                ));
            }
            if let Some(screen) = identity
                .fingerprint
                .as_ref()
                .and_then(|fp| fp.get("screen"))
                && let (Some(width), Some(height)) = (
                    screen.get("width").and_then(Value::as_u64),
                    screen.get("height").and_then(Value::as_u64),
                )
            {
                let dpr = screen
                    .get("pixel_ratio")
                    .or_else(|| screen.get("deviceScaleFactor"))
                    .and_then(Value::as_f64)
                    .unwrap_or(1.0);
                overrides.push(Some(page.send(
                    "Emulation.setDeviceMetricsOverride",
                    json!({
                        "width": width,
                        "height": height,
                        "deviceScaleFactor": dpr,
                        "mobile": false,
                    }),
                )));
            }
            if !overrides.is_empty() {
                JoinAll { futures: overrides }.await;
            }
        } else if let Some(identity_script) = non_cdp_identity_script(&identity) {
            page.add_init_script(&identity_script).await?;
        }
        Ok(())
    }

    async fn after_navigate(&self, page: &dyn PageHandle, outcome: &NavOutcome) -> Result<()> {
        self.record_tab(&outcome.url);
        if let Some((origin, st)) = flow::snapshot_page_storage(page).await? {
            self.record_storage(origin, st);
        }
        Ok(())
    }

    async fn before_close(&self, browser: &dyn BrowserHandle) -> Result<()> {
        if self.config.save_on_close && self.store.is_some() {
            drop(self.save_container(browser).await?);
        }
        Ok(())
    }
}

impl ProfileSet {
    /// Build a [`BrowserSession`] plugin instance for every provisioned profile.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if any profile configuration is invalid.
    pub fn into_plugins(&self) -> Result<Vec<BrowserSession>> {
        self.entries()
            .iter()
            .map(|entry| BrowserSession::new(entry.config.clone()))
            .collect()
    }
}
