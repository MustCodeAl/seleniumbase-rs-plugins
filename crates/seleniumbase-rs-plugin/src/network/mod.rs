//! Network hooks: what a plugin declares about requests, and the views it gets.
//!
//! The host owns interception. A plugin states what it cares about in
//! [`Plugin::network`](crate::Plugin::network) as a [`NetworkInterest`]:
//!
//! - `rules` are run by the host and the plugin is never called: block a URL,
//!   or add request headers. They are the cheap way and the only way a plugin
//!   written without code can use.
//! - `observe` filters name the responses [`Plugin::on_response`](crate::Plugin::on_response)
//!   sees. It never changes anything.
//! - `intercept` filters name the requests [`Plugin::on_request`](crate::Plugin::on_request)
//!   may block or fulfill.
//!
//! The host asks [`PluginSet::interest`](crate::PluginSet::interest) which requests to pause at all, so
//! Chrome stops only the matching ones. What a plugin may declare follows its
//! capabilities: rules and intercept filters need [`Capability::NetIntercept`](crate::Capability::NetIntercept),
//! synthetic fulfillment [`Capability::NetFulfill`](crate::Capability::NetFulfill),
//! observe filters [`Capability::NetObserve`](crate::Capability::NetObserve), response bodies
//! [`Capability::NetBodies`](crate::Capability::NetBodies), and `Cookie`, `Authorization`,
//! `Proxy-Authorization` and `Set-Cookie` headers [`Capability::NetSensitive`](crate::Capability::NetSensitive);
//! without it their values read `[redacted]`.

mod filter;
mod views;

pub use filter::{NetRule, NetworkInterest, RequestFilter, RuleAction, glob_match};
pub use views::{
    BodyTruncation, FulfilledResponse, NavigationKind, Outcome, ProtocolEvent, REDACTED,
    RequestDecision, RequestView, ResourceKind, ResponseView,
};
