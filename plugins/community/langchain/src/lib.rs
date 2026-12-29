//! LangChain integration plugin for seleniumbase-rs.
//!
//! Provides two core components for LLM and agentic workflows:
//! 1. [`SeleniumBaseLoader`]: Loads web pages into LangChain-compatible [`Document`] structures.
//!    Extracts token-efficient, clean Markdown via [`seleniumbase_rs_plugin_extractor::html::html_to_markdown`]
//!    and structured metadata (`url`, `title`, `description`, `source`) via
//!    [`seleniumbase_rs_plugin_extractor::html::PageMetadata`].
//! 2. [`SeleniumBaseTool`]: Tool-calling interface for LangChain and OpenAI-compatible agents.
//!    Supports `navigate`, `click`, `type_text`, and `extract_markdown` actions with full JSON Schema.
//!
//! # Examples
//!
//! ## Loading Documents for RAG / Search
//!
//! ```
//! use seleniumbase_rs_plugin_langchain::{Document, SeleniumBaseLoader};
//!
//! let html = r#"
//!     <!doctype html>
//!     <html>
//!     <head>
//!         <title>LangChain Integration</title>
//!         <meta name="description" content="Connecting SeleniumBase to LangChain pipelines.">
//!     </head>
//!     <body>
//!         <main>
//!             <h1>Automation with Rust</h1>
//!             <p>High speed, memory safe web extraction.</p>
//!         </main>
//!     </body>
//!     </html>
//! "#;
//!
//! let loader = SeleniumBaseLoader::new();
//! let doc = loader.load_html(html, "https://example.com/docs");
//!
//! assert!(doc.page_content.contains("# Automation with Rust"));
//! assert_eq!(doc.metadata.url, "https://example.com/docs");
//! assert_eq!(doc.metadata.title.as_deref(), Some("LangChain Integration"));
//! ```
//!
//! ## Agent Tool Calling
//!
//! ```
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use seleniumbase_rs_plugin_langchain::{SeleniumBaseTool, ToolAction, ToolInput};
//!
//! let tool = SeleniumBaseTool::new();
//! let schema = tool.schema();
//! assert_eq!(schema["type"], "object");
//!
//! // Deserializing an LLM tool call payload:
//! let json_call = serde_json::json!({
//!     "action": "navigate",
//!     "url": "https://example.com"
//! });
//! let action: ToolAction = serde_json::from_value(json_call)?;
//! assert_eq!(action, ToolAction::Navigate { url: "https://example.com".into() });
//! # Ok(())
//! # }
//! ```

#![warn(missing_docs)]

pub mod document;
pub mod error;
pub mod loader;
#[cfg(feature = "plugin")]
mod plugin;
pub mod tool;

pub use document::{Document, DocumentMetadata};
pub use error::{LangChainError, Result};
pub use loader::{ImageHandling, LinkHandling, MetadataExtraction, SeleniumBaseLoader};
#[cfg(feature = "plugin")]
pub use plugin::{LangChainConfig, LangChainPlugin};
pub use tool::{SeleniumBaseTool, ToolAction, ToolInput, ToolOutput};
