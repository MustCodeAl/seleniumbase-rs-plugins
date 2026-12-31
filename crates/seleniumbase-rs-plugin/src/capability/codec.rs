//! String formatting, parsing, and set operations for [`Capability`].

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use super::{Capability, HostScope, NetScope, PathScope, RawKind, Risk, known_bidi_domain};

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use Capability as C;
        match self {
            C::LaunchArgs => f.write_str("launch.args"),
            C::LaunchPrefs => f.write_str("launch.prefs"),
            C::LaunchHeadless => f.write_str("launch.headless"),
            C::LaunchNetwork => f.write_str("launch.network"),
            C::LaunchProxy => f.write_str("launch.proxy"),
            C::LaunchCertTrust => f.write_str("launch.cert-trust"),
            C::LaunchExtensions => f.write_str("launch.extensions"),
            C::LaunchProfile => f.write_str("launch.profile"),
            C::PageScript(HostScope::Everywhere) => f.write_str("page.script:*"),
            C::PageScript(HostScope::Hosts(hosts)) => {
                write!(f, "page.script:{}", hosts.join(","))
            }
            C::PageEvaluate => f.write_str("page.evaluate"),
            C::PageNavigate => f.write_str("page.navigate"),
            C::Cdp(domain) => write!(f, "cdp:{domain}"),
            C::Bidi(domain) => write!(f, "bidi:{domain}"),
            C::NetObserve => f.write_str("net.observe"),
            C::NetSensitive => f.write_str("net.sensitive"),
            C::NetBodies => f.write_str("net.bodies"),
            C::NetIntercept => f.write_str("net.intercept"),
            C::NetFulfill => f.write_str("net.fulfill"),
            C::CookiesRead => f.write_str("cookies.read"),
            C::CookiesWrite => f.write_str("cookies.write"),
            C::StorageClear => f.write_str("storage.clear"),
            C::Contexts => f.write_str("contexts"),
            C::TestHooks => f.write_str("test.hooks"),
            C::Task => f.write_str("task"),
            C::JobRunner => f.write_str("job.runner"),
            C::ArtifactsWrite => f.write_str("artifacts.write"),
            C::HostNet(NetScope::Loopback) => f.write_str("host.net:loopback"),
            C::HostNet(NetScope::Any) => f.write_str("host.net:any"),
            C::HostFsRead(scope) => write!(f, "host.fs.read:{}", path_scope(scope)),
            C::HostFsWrite(scope) => write!(f, "host.fs.write:{}", path_scope(scope)),
            C::HostProcess => f.write_str("host.process"),
            C::Clock => f.write_str("clock"),
            C::Random => f.write_str("random"),
            C::State { persist: false } => f.write_str("state"),
            C::State { persist: true } => f.write_str("state:persist"),
            C::Raw(RawKind::Cdp) => f.write_str("raw:cdp"),
            C::Raw(RawKind::Switches) => f.write_str("raw:switches"),
        }
    }
}

fn path_scope(scope: &PathScope) -> String {
    match scope {
        PathScope::Temp => "temp".to_owned(),
        PathScope::RunOutput => "run-output".to_owned(),
        PathScope::Declared(paths) => paths
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(","),
    }
}

/// A capability string that does not parse.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown capability `{0}`")]
pub struct ParseCapabilityError(pub String);

impl FromStr for Capability {
    type Err = ParseCapabilityError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        use Capability as C;
        let list = |raw: &str| -> Vec<String> {
            raw.split(',')
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect()
        };
        let scope = |raw: &str| match raw {
            "temp" => PathScope::Temp,
            "run-output" => PathScope::RunOutput,
            other => PathScope::Declared(list(other).into_iter().map(PathBuf::from).collect()),
        };
        let (head, arg) = match text.split_once(':') {
            Some((prefix, value)) => (prefix, Some(value)),
            None => (text, None),
        };
        Ok(match (head, arg) {
            ("launch.args", None) => C::LaunchArgs,
            ("launch.prefs", None) => C::LaunchPrefs,
            ("launch.headless", None) => C::LaunchHeadless,
            ("launch.network", None) => C::LaunchNetwork,
            ("launch.proxy", None) => C::LaunchProxy,
            ("launch.cert-trust", None) => C::LaunchCertTrust,
            ("launch.extensions", None) => C::LaunchExtensions,
            ("launch.profile", None) => C::LaunchProfile,
            ("page.script", Some("*")) => C::PageScript(HostScope::Everywhere),
            ("page.script", Some(hosts)) if !hosts.is_empty() => {
                C::PageScript(HostScope::Hosts(list(hosts)))
            }
            ("page.evaluate", None) => C::PageEvaluate,
            ("page.navigate", None) => C::PageNavigate,
            ("cdp", Some(domain)) if !domain.is_empty() => C::Cdp(Cow::Owned(domain.to_owned())),
            ("bidi", Some(domain)) => known_bidi_domain(domain)
                .map(C::Bidi)
                .ok_or_else(|| ParseCapabilityError(text.to_owned()))?,
            ("net.observe", None) => C::NetObserve,
            ("net.sensitive", None) => C::NetSensitive,
            ("net.bodies", None) => C::NetBodies,
            ("net.intercept", None) => C::NetIntercept,
            ("net.fulfill", None) => C::NetFulfill,
            ("cookies.read", None) => C::CookiesRead,
            ("cookies.write", None) => C::CookiesWrite,
            ("storage.clear", None) => C::StorageClear,
            ("contexts", None) => C::Contexts,
            ("test.hooks", None) => C::TestHooks,
            ("task", None) => C::Task,
            ("job.runner", None) => C::JobRunner,
            ("artifacts.write", None) => C::ArtifactsWrite,
            ("host.net", Some("loopback")) => C::HostNet(NetScope::Loopback),
            ("host.net", Some("any")) => C::HostNet(NetScope::Any),
            ("host.fs.read", Some(raw)) if !raw.is_empty() => C::HostFsRead(scope(raw)),
            ("host.fs.write", Some(raw)) if !raw.is_empty() => C::HostFsWrite(scope(raw)),
            ("host.process", None) => C::HostProcess,
            ("clock", None) => C::Clock,
            ("random", None) => C::Random,
            ("state", None) => C::State { persist: false },
            ("state", Some("persist")) => C::State { persist: true },
            ("raw", Some("cdp")) => C::Raw(RawKind::Cdp),
            ("raw", Some("switches")) => C::Raw(RawKind::Switches),
            _ => return Err(ParseCapabilityError(text.to_owned())),
        })
    }
}

/// A set of capabilities.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapabilitySet(BTreeSet<Capability>);

impl CapabilitySet {
    /// The empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// What a plugin that declares nothing is treated as having: today's
    /// behaviour, `raw:cdp` included.
    #[must_use]
    pub fn legacy() -> Self {
        [
            Capability::LaunchArgs,
            Capability::LaunchPrefs,
            Capability::LaunchHeadless,
            Capability::LaunchProxy,
            Capability::LaunchExtensions,
            Capability::PageScript(HostScope::Everywhere),
            Capability::PageEvaluate,
            Capability::Raw(RawKind::Cdp),
        ]
        .into_iter()
        .collect()
    }

    /// Parses every item in `items` into a [`CapabilitySet`].
    ///
    /// # Errors
    ///
    /// Returns [`ParseCapabilityError`] on the first item that does not match a known capability string.
    pub fn parse_all<I, S>(items: I) -> std::result::Result<Self, ParseCapabilityError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        items
            .into_iter()
            .map(|item| item.as_ref().parse::<Capability>())
            .collect()
    }

    /// Adds a capability.
    pub fn insert(&mut self, capability: Capability) {
        self.0.insert(capability);
    }

    /// Whether some member allows `wanted`.
    #[must_use]
    pub fn covers(&self, wanted: &Capability) -> bool {
        self.0.iter().any(|have| have.covers(wanted))
    }

    /// The members, in order.
    pub fn iter(&self) -> impl Iterator<Item = &Capability> {
        self.0.iter()
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The union of two sets.
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        Self(self.0.union(&other.0).cloned().collect())
    }

    /// The members that are not [`Risk::Critical`].
    #[must_use]
    pub fn without_critical(&self) -> Self {
        Self(
            self.0
                .iter()
                .filter(|cap| cap.risk() != Risk::Critical)
                .cloned()
                .collect(),
        )
    }
}

impl FromIterator<Capability> for CapabilitySet {
    fn from_iter<I: IntoIterator<Item = Capability>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl<const N: usize> From<[Capability; N]> for CapabilitySet {
    fn from(capabilities: [Capability; N]) -> Self {
        capabilities.into_iter().collect()
    }
}

impl<const N: usize> From<&[Capability; N]> for CapabilitySet {
    fn from(capabilities: &[Capability; N]) -> Self {
        Self::from(capabilities.as_slice())
    }
}

impl From<&[Capability]> for CapabilitySet {
    fn from(capabilities: &[Capability]) -> Self {
        capabilities.iter().cloned().collect()
    }
}

impl From<Vec<Capability>> for CapabilitySet {
    fn from(capabilities: Vec<Capability>) -> Self {
        capabilities.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{Enforcement, RuntimeKind};

    #[test]
    fn strings_round_trip() {
        for text in [
            "launch.args",
            "launch.cert-trust",
            "page.script:*",
            "page.script:example.com,example.org",
            "cdp:Network",
            "bidi:emulation",
            "bidi:browsingContext",
            "bidi:session",
            "bidi:network",
            "bidi:script",
            "bidi:storage",
            "net.bodies",
            "host.net:loopback",
            "host.fs.write:temp",
            "state:persist",
            "raw:cdp",
            "raw:switches",
        ] {
            let parsed: Capability = text.parse().expect("valid capability string");
            assert_eq!(parsed.to_string(), text);
        }
        assert!("nonsense".parse::<Capability>().is_err());
        assert!("page.script:".parse::<Capability>().is_err());
        assert!("bidi:unknownDomain".parse::<Capability>().is_err());
    }

    #[test]
    fn risk_levels_follow_the_adr() {
        assert_eq!(Capability::LaunchArgs.risk(), Risk::Low);
        assert_eq!(Capability::LaunchPrefs.risk(), Risk::Medium);
        assert_eq!(Capability::LaunchProxy.risk(), Risk::High);
        assert_eq!(Capability::LaunchCertTrust.risk(), Risk::High);
        assert!(!Capability::LaunchCertTrust.wasm_grantable());
        assert!(!CapabilitySet::legacy().covers(&Capability::LaunchCertTrust));
        assert!(
            Capability::LaunchCertTrust
                .consent_summary()
                .contains("SPKI")
        );
        assert_eq!(Capability::Raw(RawKind::Cdp).risk(), Risk::Critical);
        assert_eq!(Capability::Cdp("Target".into()).risk(), Risk::Critical);
        assert_eq!(Capability::Cdp("Network".into()).risk(), Risk::Medium);
        assert_eq!(Capability::Bidi("browser").risk(), Risk::Critical);
        assert_eq!(Capability::Bidi("emulation").risk(), Risk::Medium);
        assert_eq!(Capability::Bidi("session").risk(), Risk::Medium);
        assert!(Capability::Bidi("emulation").wasm_grantable());
        assert!(!Capability::Bidi("browser").wasm_grantable());
        assert!(!Capability::HostProcess.wasm_grantable());
        assert!(Capability::NetObserve.wasm_grantable());
        assert_eq!(
            Capability::HostNet(NetScope::Any).enforcement(RuntimeKind::Native),
            Enforcement::DeclaredOnly
        );
        assert_eq!(
            Capability::HostNet(NetScope::Any).enforcement(RuntimeKind::Wasm),
            Enforcement::Enforced
        );
    }

    #[test]
    fn scopes_cover_narrower_scopes() {
        let wide: CapabilitySet = [Capability::PageScript(HostScope::Everywhere)]
            .into_iter()
            .collect();
        assert!(wide.covers(&"page.script:a.com".parse().expect("parse page.script")));
        let narrow: CapabilitySet = ["page.script:a.com".parse().expect("parse page.script")]
            .into_iter()
            .collect();
        assert!(!narrow.covers(&"page.script:*".parse().expect("parse wildcard")));
        assert!(narrow.covers(&"page.script:a.com".parse().expect("parse page.script")));
        assert!(CapabilitySet::legacy().covers(&Capability::Cdp("Page".into())));
        assert!(!CapabilitySet::legacy().covers(&Capability::Bidi("emulation")));
    }

    #[test]
    fn cdp_bidi_parse_all_and_from_conversions() {
        assert_eq!(
            Capability::cdp("Network"),
            Capability::Cdp("Network".into())
        );
        assert_eq!(
            Capability::bidi("emulation").expect("known BiDi module"),
            Capability::Bidi("emulation")
        );
        assert_eq!(
            Capability::bidi("unknownModule").expect_err("unknown BiDi module"),
            ParseCapabilityError("bidi:unknownModule".to_owned())
        );

        let parsed = CapabilitySet::parse_all(["launch.args", "cdp:Network", "bidi:session"])
            .expect("valid capability strings");
        assert!(parsed.covers(&Capability::LaunchArgs));
        assert!(parsed.covers(&Capability::cdp("Network")));
        assert!(parsed.covers(&Capability::Bidi("session")));
        assert!(CapabilitySet::parse_all(["launch.args", "bad.cap"]).is_err());

        let from_array = CapabilitySet::from([Capability::LaunchArgs, Capability::NetObserve]);
        let from_array_ref = CapabilitySet::from(&[Capability::LaunchArgs, Capability::NetObserve]);
        let slice: &[Capability] = &[Capability::LaunchArgs, Capability::NetObserve];
        let from_slice = CapabilitySet::from(slice);
        let from_vec = CapabilitySet::from(vec![Capability::LaunchArgs, Capability::NetObserve]);
        assert_eq!(from_array, from_array_ref);
        assert_eq!(from_array, from_slice);
        assert_eq!(from_array, from_vec);
    }
}
