//! Network interest merging, request interception, response observation, and protocol event dispatch.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use crate::capability::{Capability, CapabilitySet, Risk};
use crate::error::PluginError;
use crate::guard::handles::Scope;
use crate::handles::BrowserHandle;
use crate::network::{
    FulfilledResponse, NetworkInterest, ProtocolEvent, RequestDecision, RequestView, ResponseView,
    RuleAction,
};

use super::core::PluginSet;

/// The request as a plugin holding `grants` may see it.
fn view_for<'a>(grants: &CapabilitySet, request: &'a RequestView) -> Cow<'a, RequestView> {
    if grants.covers(&Capability::NetSensitive) || !request.has_sensitive_headers() {
        Cow::Borrowed(request)
    } else {
        Cow::Owned(request.redacted())
    }
}

/// Whether a plugin holding `grants` may receive events named `method`.
fn event_allowed(grants: &CapabilitySet, method: &str) -> bool {
    let domain = method.split('.').next().unwrap_or_default();
    let capability = crate::capability::known_bidi_domain(domain).map_or_else(
        || Capability::Cdp(Cow::Owned(domain.to_owned())),
        Capability::Bidi,
    );
    capability.risk() != Risk::Critical || grants.covers(&capability)
}

impl PluginSet {
    /// What the host has to watch for: the plugins' declarations merged, in run
    /// order, and cut down to what each plugin may use.
    #[must_use]
    pub fn interest(&self) -> NetworkInterest {
        let mut blocking = Vec::new();
        let mut other = Vec::new();
        let mut merged = NetworkInterest::none();
        for &idx in self.ordered_indices() {
            let entry = &self.entries[idx];
            if entry.grants.covers(&Capability::NetIntercept) {
                for rule in &entry.interest.rules {
                    if matches!(rule.action, RuleAction::Block) {
                        blocking.push(rule.clone());
                    } else {
                        other.push(rule.clone());
                    }
                }
                merged
                    .intercept
                    .extend(entry.interest.intercept.iter().cloned());
            }
            if entry.grants.covers(&Capability::NetObserve) {
                let bodies = entry.grants.covers(&Capability::NetBodies);
                for filter in &entry.interest.observe {
                    let mut filter = filter.clone();
                    if !bodies {
                        filter.max_body = None;
                    }
                    merged.observe.push(filter);
                }
            }
        }
        blocking.append(&mut other);
        merged.rules = blocking;
        merged
    }

    /// The event names the host has to deliver from
    /// [`Plugin::protocol_events`](crate::Plugin::protocol_events).
    #[must_use]
    pub fn protocol_events(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for &idx in self.ordered_indices() {
            let entry = &self.entries[idx];
            for name in entry.plugin.protocol_events() {
                if event_allowed(&entry.grants, name) {
                    names.insert((*name).to_owned());
                }
            }
        }
        names.into_iter().collect()
    }

    /// Decides what happens to a request the host paused. Evaluation short-circuits
    /// on the first block, unauthorized fulfill, hook failure, or timeout so
    /// downstream [`Plugin::on_request`](crate::Plugin::on_request) hooks do not run.
    pub async fn on_request(&self, request: &RequestView) -> RequestDecision {
        let mut fulfilled: Option<FulfilledResponse> = None;
        for idx in self.holding_indices(&Capability::NetIntercept) {
            let entry = &self.entries[idx];
            let name = entry.plugin.name();
            let by_rule = entry.interest.rules.iter().any(|rule| {
                matches!(rule.action, RuleAction::Block) && rule.filter.matches(request)
            });
            if by_rule {
                return RequestDecision::Block(format!("{name}: blocked by a network rule"));
            }
            if entry.interest.intercept.iter().any(|f| f.matches(request)) {
                let view = view_for(&entry.grants, request);
                let result = self
                    .run_hook(idx, "on_request", entry.plugin.on_request(&view))
                    .await;
                match result {
                    Ok(RequestDecision::Continue) => {}
                    Ok(RequestDecision::Block(reason)) => {
                        return RequestDecision::Block(format!("{name}: {reason}"));
                    }
                    Ok(RequestDecision::Fulfill(response)) => {
                        if !entry.grants.covers(&Capability::NetFulfill) {
                            return RequestDecision::Block(format!(
                                "{name}: fulfilled a request without `{}`",
                                Capability::NetFulfill
                            ));
                        }
                        if fulfilled.is_none() {
                            fulfilled = Some(response);
                        }
                    }
                    Err(PluginError::Timeout(limit)) => {
                        return RequestDecision::Block(format!(
                            "{name}: on_request timed out after {limit:?}"
                        ));
                    }
                    Err(error) => {
                        return RequestDecision::Block(error.to_string());
                    }
                }
            }
        }
        if let Some(response) = fulfilled {
            RequestDecision::Fulfill(response)
        } else {
            RequestDecision::Continue
        }
    }

    /// The headers the `SetHeaders` rules of plugins holding [`Capability::NetIntercept`] add.
    #[must_use]
    pub fn extra_headers(&self, request: &RequestView) -> BTreeMap<String, String> {
        let mut headers = BTreeMap::new();
        for idx in self.holding_indices(&Capability::NetIntercept) {
            for rule in &self.entries[idx].interest.rules {
                if let RuleAction::SetHeaders(set) = &rule.action
                    && rule.filter.matches(request)
                {
                    headers.extend(set.iter().map(|(k, v)| (k.clone(), v.clone())));
                }
            }
        }
        headers
    }

    /// Gives a response to each plugin holding [`Capability::NetObserve`] with a matching filter.
    pub async fn on_response(&self, response: &ResponseView<'_>) -> Vec<PluginError> {
        let mut failures = Vec::new();
        for idx in self.holding_indices(&Capability::NetObserve) {
            let entry = &self.entries[idx];
            let allow_body = entry.grants.covers(&Capability::NetBodies);
            let mut matched = false;
            let mut max_cap: Option<usize> = None;
            for filter in &entry.interest.observe {
                if !filter.matches(response.request) {
                    continue;
                }
                matched = true;
                if !allow_body {
                    break;
                }
                if let Some(bytes) = filter.max_body {
                    max_cap = Some(max_cap.map_or(bytes, |current| current.max(bytes)));
                }
            }
            if !matched {
                continue;
            }
            let (body, truncated) = match (response.body, max_cap) {
                (Some(body), Some(max)) if body.len() > max => (Some(&body[..max]), true),
                (Some(body), Some(_)) => (Some(body), response.truncated),
                _ => (None, false),
            };
            let request = view_for(&entry.grants, response.request);
            let view = ResponseView {
                request: &request,
                status: response.status,
                mime: response.mime,
                body,
                truncated,
                outcome: response.outcome.clone(),
            };
            if let Err(error) = self
                .run_hook(idx, "on_response", entry.plugin.on_response(&view))
                .await
            {
                failures.push(error);
            }
        }
        failures
    }

    /// Gives a protocol event to each plugin that asked for its name.
    pub async fn on_protocol_event(
        &self,
        browser: &dyn BrowserHandle,
        event: &ProtocolEvent,
    ) -> Vec<PluginError> {
        let mut failures = Vec::new();
        for &idx in self.ordered_indices() {
            let entry = &self.entries[idx];
            if !entry
                .plugin
                .protocol_events()
                .contains(&event.method.as_str())
                || !event_allowed(&entry.grants, &event.method)
            {
                continue;
            }
            if let Err(error) = self
                .run_hook(
                    idx,
                    "on_protocol_event",
                    entry
                        .plugin
                        .on_protocol_event(&self.guard_browser(idx, Scope::Free, browser), event),
                )
                .await
            {
                failures.push(error);
            }
        }
        failures
    }
}
