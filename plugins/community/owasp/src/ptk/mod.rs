//! OWASP Pentest-Kit (`DenisPodgurskii/pentestkit`) extension, rule catalog, and
//! passive scan envelope integration.

mod agent;
mod catalog;
mod extension;
mod finding;
mod matcher;
mod types;

pub use agent::{PtkAgentSnapshot, PtkScanResult};
pub use catalog::{
    PtkModule, PtkModuleCatalog, PtkModuleMetadata, PtkRuleDefinition, normalize_cwe_string,
    parse_cwe_number,
};
pub use extension::{
    ManifestIdentityPolicy, PackedArchiveFormat, PtkExtensionConfig, PtkExtensionStatus,
    PtkManifestInfo,
};
pub use finding::{PtkFinding, PtkStats};
pub use types::{PtkEngine, PtkRuleMatcher};
