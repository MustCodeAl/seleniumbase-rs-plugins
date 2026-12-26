//! Passive DOM, mixed-content, SRI, tabnabbing, storage secret, and `postMessage` auditor.

mod checks;
mod hardening;
mod parser;
mod scripts;
mod secrets;
mod snapshot;
mod types;

pub use checks::audit_dom;
pub(crate) use secrets::detect_high_confidence_token;
pub use snapshot::DomSnapshot;
pub use types::{
    AnchorElement, DomAuditOptions, JsGlobals, PasswordField, ResourceRef, ScriptElement,
    StylesheetElement,
};
