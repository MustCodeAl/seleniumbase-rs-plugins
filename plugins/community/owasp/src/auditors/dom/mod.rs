//! Passive DOM, mixed-content, SRI, tabnabbing, storage secret, and `postMessage` auditor.

mod checks;
mod parser;
mod snapshot;
mod types;

pub use checks::audit_dom;
pub use snapshot::DomSnapshot;
pub use types::{
    AnchorElement, DomAuditOptions, JsGlobals, PasswordField, ResourceRef, ScriptElement,
    StylesheetElement,
};
