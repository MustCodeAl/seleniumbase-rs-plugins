//! OWASP Pentest-Kit (`DenisPodgurskii/pentestkit`) extension, rule catalog, and
//! passive scan envelope integration.

mod agent;
mod catalog;
mod extension;
mod types;

pub use agent::{PtkAgentSnapshot, PtkFinding, PtkScanResult, PtkStats};
pub use catalog::{
    PtkModule, PtkModuleCatalog, PtkModuleMetadata, PtkRuleDefinition, normalize_cwe_string,
    parse_cwe_number,
};
pub use extension::{PackedArchiveFormat, PtkExtensionConfig, PtkExtensionStatus, PtkManifestInfo};
pub use types::PtkEngine;
