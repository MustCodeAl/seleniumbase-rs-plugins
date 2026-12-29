//! Consolidated Tor integration test harness (`config`, `forwarder`, `health`, `plugin`)
//! sharing the fake `SocksPort` and control-port support module without dead-code suppressions.
#![cfg(feature = "tor")]

mod config;
mod forwarder;
mod health;
mod plugin;
mod support;
