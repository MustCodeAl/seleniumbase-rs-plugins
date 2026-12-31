//! Capabilities: what a plugin may do, as a scoped enum with stable strings.

mod codec;

use std::borrow::Cow;
use std::path::PathBuf;

pub use codec::{CapabilitySet, ParseCapabilityError};

/// Known W3C WebDriver BiDi module names accepted by [`Capability::Bidi`].
const BIDI_DOMAINS: &[&str] = &[
    "browser",
    "browsingContext",
    "emulation",
    "input",
    "log",
    "network",
    "script",
    "session",
    "storage",
    "webExtension",
];

/// Returns the canonical static WebDriver BiDi module name for `domain`, if known.
#[must_use]
pub(crate) fn known_bidi_domain(domain: &str) -> Option<&'static str> {
    BIDI_DOMAINS.iter().copied().find(|&known| known == domain)
}

/// Which sites a page script may run on.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum HostScope {
    /// Only these hosts and their subdomains.
    Hosts(Vec<String>),
    /// Every site.
    Everywhere,
}

/// Which network peers a plugin may talk to from the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum NetScope {
    /// Loopback addresses only.
    Loopback,
    /// Any address.
    Any,
}

/// Which files a plugin may use.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum PathScope {
    /// A temporary folder owned by the plugin.
    Temp,
    /// The run's output folder.
    RunOutput,
    /// These paths.
    Declared(Vec<PathBuf>),
}

/// The kind of raw access a plugin has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum RawKind {
    /// Any Chrome DevTools Protocol command.
    Cdp,
    /// Any browser switch that is not refused for everyone.
    Switches,
}

/// How dangerous a capability is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Risk {
    /// Harmless to the user's data and network.
    Low,
    /// Changes browser behaviour in the plugin's own area.
    Medium,
    /// Can read or redirect user data or the network.
    High,
    /// Never granted without being named, and never to WASM.
    Critical,
}

/// Execution runtime of a plugin for capability enforcement checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RuntimeKind {
    /// Native Rust plugin running in the host process.
    Native,
    /// Sandboxed WebAssembly plugin module.
    Wasm,
}

impl From<bool> for RuntimeKind {
    fn from(wasm: bool) -> Self {
        if wasm { Self::Wasm } else { Self::Native }
    }
}

/// Whether the host stops a plugin that goes beyond a capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Enforcement {
    /// The API surface or a sandbox stops it.
    Enforced,
    /// The plugin promises; a native Rust plugin can still use `std`.
    DeclaredOnly,
}

/// One thing a plugin may do.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Capability {
    /// Add browser switches (the refused list applies).
    LaunchArgs,
    /// Set browser preferences.
    LaunchPrefs,
    /// Change headless mode.
    LaunchHeadless,
    /// Change network settings: host rules, WebRTC policy, QUIC.
    LaunchNetwork,
    /// Override the outbound proxy server at launch or context creation.
    LaunchProxy,
    /// Trust additional CA certificate SPKI pins for TLS inspection proxies.
    LaunchCertTrust,
    /// Load extensions.
    LaunchExtensions,
    /// Use the profile folder.
    LaunchProfile,
    /// Add scripts to pages.
    PageScript(HostScope),
    /// Evaluate JavaScript in pages.
    PageEvaluate,
    /// Navigate browser tabs to new URLs via [`PageHandle`](crate::PageHandle).
    PageNavigate,
    /// Use one CDP domain.
    Cdp(Cow<'static, str>),
    /// Use one WebDriver BiDi module (for example `"emulation"`, `"session"`,
    /// `"browsingContext"`, `"network"`, `"script"`, or `"storage"`).
    Bidi(&'static str),
    /// Observe requests and responses.
    NetObserve,
    /// See cookies and authorization headers.
    NetSensitive,
    /// Read response bodies.
    NetBodies,
    /// Intercept and change requests.
    NetIntercept,
    /// Answer requests without the network.
    NetFulfill,
    /// Inspect browser cookies across origins.
    CookiesRead,
    /// Set or modify browser cookies.
    CookiesWrite,
    /// Wipe browser cookies, cache, or site storage.
    StorageClear,
    /// Create browser contexts.
    Contexts,
    /// Hook test start and end.
    TestHooks,
    /// Run as a task.
    Task,
    /// Run scheduled or batched jobs.
    JobRunner,
    /// Write files to the run's output.
    ArtifactsWrite,
    /// Host network access.
    HostNet(NetScope),
    /// Host file reads.
    HostFsRead(PathScope),
    /// Host file writes.
    HostFsWrite(PathScope),
    /// Start host processes.
    HostProcess,
    /// Read the clock.
    Clock,
    /// Use randomness.
    Random,
    /// Keep state, optionally across runs.
    State {
        /// Whether the state outlives the run.
        persist: bool,
    },
    /// Raw access.
    Raw(RawKind),
}

impl Capability {
    /// Creates a Chrome DevTools Protocol domain capability (`cdp:<domain>`).
    #[must_use]
    pub fn cdp(domain: impl Into<String>) -> Self {
        Self::Cdp(Cow::Owned(domain.into()))
    }

    /// Creates a W3C WebDriver BiDi module capability (`bidi:<domain>`).
    ///
    /// # Errors
    ///
    /// Returns [`ParseCapabilityError`] when `domain` is not a known WebDriver BiDi module name.
    pub fn bidi(domain: impl Into<String>) -> std::result::Result<Self, ParseCapabilityError> {
        let domain = domain.into();
        known_bidi_domain(&domain)
            .map(Self::Bidi)
            .ok_or_else(|| ParseCapabilityError(format!("bidi:{domain}")))
    }

    /// How dangerous the capability is.
    #[must_use]
    pub fn risk(&self) -> Risk {
        use Capability as C;
        match self {
            C::LaunchArgs
            | C::NetObserve
            | C::TestHooks
            | C::Clock
            | C::Random
            | C::State { .. }
            | C::PageScript(HostScope::Hosts(_)) => Risk::Low,
            C::PageScript(HostScope::Everywhere)
            | C::CookiesRead
            | C::CookiesWrite
            | C::NetSensitive
            | C::NetBodies
            | C::NetFulfill
            | C::LaunchProxy
            | C::LaunchCertTrust
            | C::LaunchNetwork
            | C::LaunchExtensions
            | C::HostNet(_)
            | C::HostFsRead(_)
            | C::HostFsWrite(_) => Risk::High,
            C::Raw(_) | C::HostProcess | C::Bidi("browser") => Risk::Critical,
            C::Cdp(domain) if matches!(domain.as_ref(), "Target" | "Browser") => Risk::Critical,
            _ => Risk::Medium,
        }
    }

    /// Whether a WASM module or manifest may be granted it.
    #[must_use]
    pub fn wasm_grantable(&self) -> bool {
        self.risk() != Risk::Critical
            && !matches!(
                self,
                Self::HostProcess
                    | Self::HostFsRead(_)
                    | Self::HostFsWrite(_)
                    | Self::HostNet(_)
                    | Self::LaunchCertTrust
                    | Self::LaunchExtensions
                    | Self::LaunchProfile
            )
    }

    /// Whether the host enforces it for a plugin of this runtime kind. Host I/O is
    /// enforced only for [`RuntimeKind::Wasm`]; for [`RuntimeKind::Native`] Rust
    /// plugins it is declared only.
    #[must_use]
    pub fn enforcement(&self, runtime: impl Into<RuntimeKind>) -> Enforcement {
        let runtime = runtime.into();
        match self {
            Self::HostNet(_) | Self::HostFsRead(_) | Self::HostFsWrite(_) | Self::HostProcess
                if runtime == RuntimeKind::Native =>
            {
                Enforcement::DeclaredOnly
            }
            _ => Enforcement::Enforced,
        }
    }

    /// Whether holding `self` allows `wanted`.
    #[must_use]
    pub fn covers(&self, wanted: &Self) -> bool {
        use Capability as C;
        match (self, wanted) {
            (C::PageScript(HostScope::Everywhere), C::PageScript(_))
            | (C::HostNet(NetScope::Any), C::HostNet(_))
            | (C::Raw(RawKind::Cdp), C::Cdp(_)) => true,
            (C::PageScript(HostScope::Hosts(have)), C::PageScript(HostScope::Hosts(want))) => {
                want.iter().all(|host| have.contains(host))
            }
            (C::HostFsRead(have_scope), C::HostFsRead(want_scope))
            | (C::HostFsWrite(have_scope), C::HostFsWrite(want_scope)) => {
                have_scope == want_scope
                    || matches!((have_scope, want_scope), (PathScope::Declared(have), PathScope::Declared(want))
                        if want.iter().all(|path| have.contains(path)))
            }
            _ => self == wanted,
        }
    }

    /// Human-readable consent and risk justification shown when requesting or auditing this capability.
    #[must_use]
    pub fn consent_summary(&self) -> &'static str {
        use Capability as C;
        match self {
            C::LaunchArgs => "Add non-refused browser command-line switches at launch",
            C::LaunchPrefs => "Modify browser profile preferences at launch",
            C::LaunchHeadless => "Change whether the browser launches headless or with a window",
            C::LaunchNetwork => {
                "Modify browser host-resolver rules, WebRTC policy, or QUIC settings"
            }
            C::LaunchProxy => "Route browser traffic through an alternate proxy server",
            C::LaunchCertTrust => {
                "Trust additional CA certificate SHA-256 SPKI pins for browser TLS connections (scoped to pinned CAs only; preserves general TLS verification and CORS/SOP)"
            }
            C::LaunchExtensions => "Load unpacked browser extensions at launch",
            C::LaunchProfile => "Access the browser profile directory",
            C::PageScript(HostScope::Hosts(_)) => "Inject scripts into pages on declared hosts",
            C::PageScript(HostScope::Everywhere) => "Inject scripts into pages on every origin",
            C::PageEvaluate => "Evaluate JavaScript inside open browser pages",
            C::PageNavigate => "Navigate browser tabs to new URLs",
            C::Cdp(_) => "Send Chrome DevTools Protocol commands in the declared domain",
            C::Bidi(_) => "Send WebDriver BiDi commands in the declared module",
            C::NetObserve => "Passively observe HTTP requests and responses",
            C::NetSensitive => {
                "Read sensitive request and response headers such as cookies and authorization tokens"
            }
            C::NetBodies => "Read HTTP response bodies",
            C::NetIntercept => "Intercept, modify, or block HTTP requests",
            C::NetFulfill => "Synthesize HTTP responses without hitting the network",
            C::CookiesRead => "Read browser cookies across origins",
            C::CookiesWrite => "Set, modify, or delete browser cookies",
            C::StorageClear => "Clear browser cookies, cache, or site storage",
            C::Contexts => "Create and dispose isolated browser contexts",
            C::TestHooks => "Inspect and fail tests in test lifecycle hooks",
            C::Task => "Run explicit user-invoked plugin tasks",
            C::JobRunner => "Execute batched jobs across browser tabs",
            C::ArtifactsWrite => "Write output artifacts to the run output directory",
            C::HostNet(NetScope::Loopback) => {
                "Connect from the host process to loopback network services"
            }
            C::HostNet(NetScope::Any) => {
                "Connect from the host process to arbitrary network endpoints"
            }
            C::HostFsRead(_) => "Read files from the host filesystem within the declared scope",
            C::HostFsWrite(_) => "Write files to the host filesystem within the declared scope",
            C::HostProcess => "Spawn external host operating system processes",
            C::Clock => "Read system time",
            C::Random => "Generate random values",
            C::State { persist: false } => "Keep transient in-memory state during a run",
            C::State { persist: true } => "Persist plugin state across runs",
            C::Raw(RawKind::Cdp) => "Send unrestricted Chrome DevTools Protocol commands",
            C::Raw(RawKind::Switches) => "Pass restricted browser command-line switches at launch",
        }
    }
}
