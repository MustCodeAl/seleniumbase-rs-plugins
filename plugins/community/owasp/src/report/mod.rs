//! Audit reporting: severity summary, OWASP Top 10:2021 mapping, Markdown, PTK JSON, and SARIF v2.1.0.

mod format;
mod model;

pub use format::SARIF_SCHEMA_URL;
pub use model::{DeduplicationMode, IntoDeduplicationMode, OwaspAuditReport, SeveritySummary};
