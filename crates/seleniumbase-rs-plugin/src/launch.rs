//! Launch settings, packages, and interaction descriptors.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::cert_trust::{self, CertTrustError};
use crate::handles::{BrowserFamily, Engine, PageId};

/// Whether the browser runs headless or with a visible window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DisplayMode {
    /// Browser runs without a window.
    #[default]
    Headless,
    /// Browser runs with a visible window.
    Headed,
}
impl From<bool> for DisplayMode {
    fn from(headless: bool) -> Self {
        if headless {
            Self::Headless
        } else {
            Self::Headed
        }
    }
}
/// Whether the host launches a fresh browser or attaches to a running one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConnectionMode {
    /// Host launches a new browser process.
    #[default]
    Launch,
    /// Host attaches to an existing browser process.
    Attach,
}
impl From<bool> for ConnectionMode {
    fn from(connecting: bool) -> Self {
        if connecting {
            Self::Attach
        } else {
            Self::Launch
        }
    }
}

/// What the set checks a plugin against before a browser starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaunchContext {
    /// The engine that will run the browser.
    pub engine: Engine,
    /// The browser's family.
    pub family: BrowserFamily,
    /// Whether the browser runs without a window.
    pub headless: bool,
    /// Whether the program attaches to a running browser instead of starting one.
    pub connecting: bool,
}

impl LaunchContext {
    /// A headless Chromium launch over the pure CDP engine.
    #[must_use]
    pub const fn cdp() -> Self {
        Self {
            engine: Engine::Cdp,
            family: BrowserFamily::Chromium,
            headless: true,
            connecting: false,
        }
    }
    /// A headless launch over the WebDriver engine for `family`.
    #[must_use]
    pub const fn webdriver(family: BrowserFamily) -> Self {
        Self {
            engine: Engine::WebDriver,
            family,
            headless: true,
            connecting: false,
        }
    }
    /// Sets whether the browser runs without a window.
    #[must_use]
    pub fn headless(mut self, mode: impl Into<DisplayMode>) -> Self {
        self.headless = matches!(mode.into(), DisplayMode::Headless);
        self
    }
    /// Sets whether the host attaches to an already-running browser instead of launching one.
    #[must_use]
    pub fn connecting(mut self, mode: impl Into<ConnectionMode>) -> Self {
        self.connecting = matches!(mode.into(), ConnectionMode::Attach);
        self
    }
}

/// Start-up settings a plugin may change in [`Plugin::before_launch`](crate::Plugin::before_launch);
/// seleniumbase-rs converts them into engine options after all plugins run.
#[derive(Clone, Debug, Default, PartialEq)]
#[non_exhaustive]
pub struct LaunchSettings {
    /// Command-line switches for the browser, such as `--lang=de`.
    pub args: Vec<String>,
    /// Browser preferences, as in Chrome's `Preferences` file.
    pub prefs: serde_json::Map<String, Value>,
    /// Unpacked extension folders to load.
    pub extensions: Vec<PathBuf>,
    /// The proxy server, such as `http://127.0.0.1:8080`.
    pub proxy: Option<String>,
    /// Validated 44-char Base64 SHA-256 SPKI pins for trusted CA certs (requires [`Capability::LaunchCertTrust`](crate::Capability::LaunchCertTrust)).
    pub trusted_ca_spkis: Vec<String>,
    /// Whether the browser runs without a window.
    pub headless: bool,
    /// Host-resolver rules; the host joins them into one switch.
    pub host_resolver_rules: Vec<String>,
    /// The WebRTC IP-handling policy.
    pub webrtc_policy: Option<WebRtcPolicy>,
    /// Features to disable; the host merges them into one switch.
    pub disable_features: Vec<String>,
    /// Features to enable; the host merges them into one switch.
    pub enable_features: Vec<String>,
    /// Whether to turn QUIC off.
    pub disable_quic: bool,
    profile: ProfileView,
    family: BrowserFamily,
    user_data_dir: Option<PathBuf>,
}

impl LaunchSettings {
    /// Browser family being launched, read-only for plugins (defaults to [`BrowserFamily::Chromium`]).
    #[must_use]
    pub const fn family(&self) -> BrowserFamily {
        self.family
    }
    /// Sets the browser family. For the host, before plugins run.
    pub fn set_family(&mut self, family: BrowserFamily) {
        self.family = family;
    }
    /// Inserts a Firefox preference into [`Self::prefs`].
    pub fn firefox_pref(&mut self, name: impl Into<String>, value: impl Into<Value>) {
        self.prefs.insert(name.into(), value.into());
    }
    /// Browser profile, read-only for plugins.
    #[must_use]
    pub fn profile(&self) -> &ProfileView {
        &self.profile
    }
    /// Sets the profile. For the host, before plugins run.
    pub fn set_profile(&mut self, profile: ProfileView) {
        self.profile = profile;
    }
    /// Optional custom browser user-data directory requested by a plugin.
    #[must_use]
    pub fn user_data_dir(&self) -> Option<&Path> {
        self.user_data_dir.as_deref()
    }
    /// Sets the browser user-data directory (requires [`Capability::LaunchProfile`](crate::Capability::LaunchProfile)).
    pub fn set_user_data_dir(&mut self, dir: impl Into<PathBuf>) {
        self.user_data_dir = Some(dir.into());
    }
    /// Validates and appends a 44-char Base64 SHA-256 SPKI pin to [`Self::trusted_ca_spkis`] without duplicates.
    /// # Errors
    /// Returns [`CertTrustError::InvalidSpkiPin`] when `pin` is not a valid SPKI hash.
    pub fn trust_ca_spki(&mut self, pin: impl Into<String>) -> Result<(), CertTrustError> {
        let pin = pin.into();
        cert_trust::validate_spki_sha256_pin(&pin)?;
        if !self.trusted_ca_spkis.contains(&pin) {
            self.trusted_ca_spkis.push(pin);
        }
        Ok(())
    }
    /// Computes a validated SHA-256 SPKI pin from PEM/DER certificate bytes and appends it to [`Self::trusted_ca_spkis`].
    /// # Errors
    /// Returns [`CertTrustError`] when `cert_bytes` is empty or not a valid PEM/DER certificate.
    pub fn trust_ca_cert_bytes(&mut self, cert_bytes: &[u8]) -> Result<String, CertTrustError> {
        let pin = cert_trust::spki_sha256_pin_from_cert_bytes(cert_bytes)?;
        self.trust_ca_spki(pin.clone())?;
        Ok(pin)
    }
    /// Computes a validated 44-char Base64 SHA-256 SPKI pin from PEM/DER certificate bytes without mutating settings.
    /// # Errors
    /// Returns [`CertTrustError`] when `cert_bytes` is empty or not a valid PEM/DER certificate.
    pub fn spki_pin_from_cert_bytes(cert_bytes: &[u8]) -> Result<String, CertTrustError> {
        cert_trust::spki_sha256_pin_from_cert_bytes(cert_bytes)
    }
    /// Deterministically sorts and deduplicates [`Self::trusted_ca_spkis`].
    pub fn normalize_trusted_ca_spkis(&mut self) {
        let unique: BTreeSet<String> = self.trusted_ca_spkis.drain(..).collect();
        self.trusted_ca_spkis.extend(unique);
    }
}

/// The browser profile a launch uses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProfileView {
    /// A fresh profile thrown away at close.
    #[default]
    Ephemeral,
    /// A profile kept in this folder.
    Persistent(PathBuf),
}

/// Chrome's WebRTC IP-handling policies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WebRtcPolicy {
    /// Chrome's default.
    Default,
    /// Use only the default public interface.
    DefaultPublicInterfaceOnly,
    /// Use the public and private default interfaces.
    DefaultPublicAndPrivateInterfaces,
    /// Send UDP only through the proxy.
    DisableNonProxiedUdp,
}

/// Conditions a plugin needs, combined with `|`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Requirements(u8);

impl Requirements {
    /// Run after the plugins without this flag.
    pub const RUN_LAST: Self = Self(1);
    /// Refuse a headless browser.
    pub const HEADFUL: Self = Self(1 << 1);
    /// Refuse a browser the program attaches to instead of starting.
    pub const LAUNCH_ONLY: Self = Self(1 << 2);
    /// Refuse browsers that are not Chromium-based.
    pub const CHROMIUM_ONLY: Self = Self(1 << 3);
    /// No requirements.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }
    /// Whether every flag of `other` is set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl std::ops::BitOr for Requirements {
    type Output = Self;
    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
    ScriptUrl(String),
    StyleUrl(String),
    Script(String),
    Style(String),
}
#[derive(Clone, Debug, PartialEq, Eq)]
enum Hosts {
    Unset,
    Only(Vec<String>),
    Everywhere,
}

/// JavaScript or CSS a plugin loads into pages; callers must scope it via [`only_on`](Self::only_on)
/// or [`everywhere`](Self::everywhere) (and prefer pinning versions with [`integrity`](Self::integrity)).
///
/// ```
/// use seleniumbase_rs_plugin::Package;
/// let intro = Package::script_url("https://cdn.jsdelivr.net/npm/intro.js@7.2.0/intro.min.js")
///     .only_on(["example.com"]);
/// assert!(intro.init_script().is_some_and(|s| s.contains("intro.min.js")));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    kind: Kind,
    integrity: Option<String>,
    hosts: Hosts,
}

impl Package {
    fn new(kind: Kind) -> Self {
        Self {
            kind,
            integrity: None,
            hosts: Hosts::Unset,
        }
    }
    /// A script loaded from `url`.
    pub fn script_url(url: impl Into<String>) -> Self {
        Self::new(Kind::ScriptUrl(url.into()))
    }
    /// A stylesheet loaded from `url`.
    pub fn style_url(url: impl Into<String>) -> Self {
        Self::new(Kind::StyleUrl(url.into()))
    }
    /// JavaScript run in every matching document before the page's own scripts.
    pub fn script(code: impl Into<String>) -> Self {
        Self::new(Kind::Script(code.into()))
    }
    /// CSS added to every matching document.
    pub fn style(css: impl Into<String>) -> Self {
        Self::new(Kind::Style(css.into()))
    }
    /// Subresource Integrity hash (e.g. `sha384-...`); browser refuses mismatches.
    #[must_use]
    pub fn integrity(mut self, hash: impl Into<String>) -> Self {
        self.integrity = Some(hash.into());
        self
    }
    /// Loads only on these hosts and their subdomains.
    #[must_use]
    pub fn only_on<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.hosts = Hosts::Only(hosts.into_iter().map(Into::into).collect());
        self
    }
    /// Loads on every site.
    #[must_use]
    pub fn everywhere(mut self) -> Self {
        self.hosts = Hosts::Everywhere;
        self
    }

    /// Init script for [`PageHandle::add_init_script`](crate::PageHandle::add_init_script), or `None` if unscoped.
    #[must_use]
    pub fn init_script(&self) -> Option<String> {
        let hosts = match &self.hosts {
            Hosts::Unset => return None,
            Hosts::Only(hosts) => js(hosts.clone()),
            Hosts::Everywhere => "null".to_owned(),
        };
        let integrity = self.integrity.as_ref().map_or_else(String::new, |hash| {
            format!("el.integrity = {}; ", js(hash.as_str()))
        });
        let add = match &self.kind {
            Kind::ScriptUrl(url) => format!(
                "const el = document.createElement('script'); el.src = {}; el.crossOrigin = 'anonymous'; {integrity}(document.head || document.documentElement).appendChild(el);",
                js(url.as_str())
            ),
            Kind::StyleUrl(url) => format!(
                "const el = document.createElement('link'); el.rel = 'stylesheet'; el.href = {}; el.crossOrigin = 'anonymous'; {integrity}(document.head || document.documentElement).appendChild(el);",
                js(url.as_str())
            ),
            Kind::Style(css) => format!(
                "const el = document.createElement('style'); el.textContent = {}; (document.head || document.documentElement).appendChild(el);",
                js(css.as_str())
            ),
            // Return early because inline scripts must run at document start instead of waiting for DOMContentLoaded.
            Kind::Script(code) => {
                return Some(format!(
                    "(() => {{ const hosts = {hosts}; if (hosts && !hosts.some((h) => location.hostname === h || location.hostname.endsWith('.' + h))) return; {code}\n}})();"
                ));
            }
        };
        Some(format!(
            "(() => {{ const hosts = {hosts}; if (hosts && !hosts.some((h) => location.hostname === h || location.hostname.endsWith('.' + h))) return; const add = () => {{ {add} }}; if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', add, {{ once: true }}); else add(); }})();"
        ))
    }
}

/// A JSON (and so JavaScript) literal of `value`.
fn js(value: impl Into<Value>) -> String {
    value.into().to_string()
}

/// Parameters passed to [`Plugin::before_human_input`](crate::Plugin::before_human_input) before typing or clicking.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HumanInputRequest {
    /// Target page identifier.
    pub page: PageId,
    /// CSS or semantic selector targeted by the action.
    pub selector: String,
    /// Kind of input action (`"click"`, `"type"`, `"move"`, `"scroll"`, etc.).
    pub kind: String,
    /// Character count when typing, if applicable.
    pub text_len: Option<usize>,
}

impl HumanInputRequest {
    /// Build a new human-input request descriptor.
    #[must_use]
    pub fn new(page: PageId, selector: impl Into<String>, kind: impl Into<String>) -> Self {
        Self {
            page,
            selector: selector.into(),
            kind: kind.into(),
            text_len: None,
        }
    }
    /// Attach the length of text being typed.
    #[must_use]
    pub fn with_text_len(mut self, len: usize) -> Self {
        self.text_len = Some(len);
        self
    }
}

/// Signal emitted to [`Plugin::on_captcha_detected`](crate::Plugin::on_captcha_detected) when a challenge is observed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CaptchaSignal {
    /// Page where the challenge was observed.
    pub page: PageId,
    /// Page URL when detected.
    pub url: String,
    /// Challenge provider or detector label (for example `"turnstile"`, `"recaptcha"`).
    pub kind: String,
    /// HTTP status code if known.
    pub status: Option<u16>,
}

impl CaptchaSignal {
    /// Build a new CAPTCHA detection signal.
    #[must_use]
    pub fn new(page: PageId, url: impl Into<String>, kind: impl Into<String>) -> Self {
        Self {
            page,
            url: url.into(),
            kind: kind.into(),
            status: None,
        }
    }
    /// Attach the HTTP status code observed alongside the challenge.
    #[must_use]
    pub fn with_status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }
}

/// Decision returned by [`Plugin::on_captcha_detected`](crate::Plugin::on_captcha_detected).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CaptchaOutcome {
    /// Plugin did not handle the challenge; continue checking remaining plugins.
    #[default]
    Skipped,
    /// Plugin solved or cleared the challenge; stop dispatching further handlers.
    Solved,
    /// Plugin requests aborting/failing the current navigation due to the challenge.
    Abort,
}
