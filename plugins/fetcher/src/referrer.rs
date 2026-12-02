//! Named reusable referrer policy maps that compile into [`NetRule`]s
//! when the browser starts.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use seleniumbase_rs_plugin::{NetRule, PluginError, RequestFilter, Result};
use serde::{Deserialize, Serialize};

use crate::validate::{check_glob, check_header_value};

/// A standard `Referrer-Policy` directive for plugin request rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ReferrerPolicy {
    /// `no-referrer`: omit the `Referer` header across requests.
    NoReferrer,
    /// `no-referrer-when-downgrade`: send full URL over equal security, omit on downgrade.
    NoReferrerWhenDowngrade,
    /// `origin`: send only scheme, host, and port.
    Origin,
    /// `origin-when-cross-origin`: send full URL same-origin and origin-only cross-origin.
    OriginWhenCrossOrigin,
    /// `same-origin`: send `Referer` only on same-origin requests.
    SameOrigin,
    /// `strict-origin`: send origin when security level stays equal.
    StrictOrigin,
    /// `strict-origin-when-cross-origin`: full URL same-origin, origin cross-origin at equal security.
    StrictOriginWhenCrossOrigin,
    /// `unsafe-url`: always send the full URL.
    UnsafeUrl,
}

impl ReferrerPolicy {
    /// Canonical HTTP `Referrer-Policy` header value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoReferrer => "no-referrer",
            Self::NoReferrerWhenDowngrade => "no-referrer-when-downgrade",
            Self::Origin => "origin",
            Self::OriginWhenCrossOrigin => "origin-when-cross-origin",
            Self::SameOrigin => "same-origin",
            Self::StrictOrigin => "strict-origin",
            Self::StrictOriginWhenCrossOrigin => "strict-origin-when-cross-origin",
            Self::UnsafeUrl => "unsafe-url",
        }
    }

    /// Compile into a [`NetRule`] applying `Referrer-Policy` to every request.
    #[must_use]
    pub fn into_net_rule(self) -> NetRule {
        NetRule::set_headers(RequestFilter::any(), [("Referrer-Policy", self.as_str())])
    }
}

impl fmt::Display for ReferrerPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReferrerPolicy {
    type Err = PluginError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "no-referrer" => Ok(Self::NoReferrer),
            "no-referrer-when-downgrade" => Ok(Self::NoReferrerWhenDowngrade),
            "origin" => Ok(Self::Origin),
            "origin-when-cross-origin" => Ok(Self::OriginWhenCrossOrigin),
            "same-origin" => Ok(Self::SameOrigin),
            "strict-origin" => Ok(Self::StrictOrigin),
            "strict-origin-when-cross-origin" => Ok(Self::StrictOriginWhenCrossOrigin),
            "unsafe-url" => Ok(Self::UnsafeUrl),
            other => Err(PluginError::Config(format!(
                "fetcher: unknown Referrer-Policy `{other}`"
            ))),
        }
    }
}

/// One `{ url_match, replace_with }` mapping in a named [`ReferrerRuleSet`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ReferrerRule {
    /// URL glob passed to [`RequestFilter::url`].
    pub url_match: String,
    /// Optional replacement `Referer` header value; `None` applies `no-referrer`.
    pub replace_with: Option<String>,
    /// Optional explicit `Referrer-Policy` directive for matching URLs.
    pub policy: Option<ReferrerPolicy>,
}

impl ReferrerRule {
    /// Create a rule rewriting or suppressing `Referer` on requests matching `url_match`.
    #[must_use]
    pub fn new(url_match: impl Into<String>, replace_with: Option<String>) -> Self {
        Self {
            url_match: url_match.into(),
            replace_with,
            policy: None,
        }
    }

    /// Attach a [`ReferrerPolicy`] header alongside this URL rule.
    #[must_use]
    pub fn with_policy(mut self, policy: ReferrerPolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Validate URL pattern and header values.
    pub(crate) fn check(&self) -> Result<()> {
        check_glob("referrer_rules", &self.url_match)?;
        if let Some(ref val) = self.replace_with {
            check_header_value("Referer", val)?;
        }
        Ok(())
    }

    /// Compile into a validated [`NetRule`].
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if the URL glob or header value is invalid.
    pub fn try_into_net_rule(&self) -> Result<NetRule> {
        self.check()?;
        let mut headers = BTreeMap::new();
        match (&self.replace_with, self.policy) {
            (Some(val), Some(policy)) => {
                headers.insert("Referer".to_owned(), val.clone());
                headers.insert("Referrer-Policy".to_owned(), policy.as_str().to_owned());
            }
            (Some(val), None) => {
                headers.insert("Referer".to_owned(), val.clone());
            }
            (None, Some(policy)) => {
                headers.insert("Referrer-Policy".to_owned(), policy.as_str().to_owned());
            }
            (None, None) => {
                headers.insert("Referrer-Policy".to_owned(), "no-referrer".to_owned());
            }
        }
        Ok(NetRule::set_headers(
            RequestFilter::any().url(self.url_match.as_str()),
            headers,
        ))
    }
}

/// Reusable, serializable named collection of [`ReferrerRule`] entries that
/// compiles into [`NetRule`]s when the plugin initializes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct ReferrerRuleSet {
    /// Policy name (for example `"strict-checkout"` or a profile name).
    pub name: String,
    /// Ordered URL referrer mappings.
    pub rules: Vec<ReferrerRule>,
}

impl ReferrerRuleSet {
    /// Create a named, empty [`ReferrerRuleSet`].
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            rules: Vec::new(),
        }
    }

    /// Build from `(url_match, replace_with)` pairs.
    #[must_use]
    pub fn from_pairs<I, U, R>(name: impl Into<String>, pairs: I) -> Self
    where
        I: IntoIterator<Item = (U, Option<R>)>,
        U: Into<String>,
        R: Into<String>,
    {
        Self {
            name: name.into(),
            rules: pairs
                .into_iter()
                .map(|(u, r)| ReferrerRule::new(u, r.map(Into::into)))
                .collect(),
        }
    }

    /// Append a [`ReferrerRule`] to the set.
    #[must_use]
    pub fn with_rule(mut self, rule: ReferrerRule) -> Self {
        self.rules.push(rule);
        self
    }

    /// Validate all contained rules.
    pub(crate) fn check(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(PluginError::Config(
                "fetcher: `referrer_rules.name` cannot be empty".into(),
            ));
        }
        for rule in &self.rules {
            rule.check()?;
        }
        Ok(())
    }

    /// Compile all entries into [`NetRule`]s for [`NetworkInterest`](seleniumbase_rs_plugin::NetworkInterest).
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if any rule fails validation.
    pub fn to_net_rules(&self) -> Result<Vec<NetRule>> {
        self.check()?;
        self.rules
            .iter()
            .map(ReferrerRule::try_into_net_rule)
            .collect()
    }
}
