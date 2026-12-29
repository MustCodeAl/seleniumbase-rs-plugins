//! Typed action, input, and output payloads for [`SeleniumBaseTool`](super::SeleniumBaseTool).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::{LangChainError, Result};

/// Actions supported by the [`SeleniumBaseTool`](super::SeleniumBaseTool).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ToolAction {
    /// Navigates the browser to the specified URL.
    Navigate {
        /// Target URL to navigate to.
        url: String,
    },
    /// Clicks on an element identified by CSS selector.
    Click {
        /// CSS selector of the element to click.
        selector: String,
    },
    /// Types text into an input or textarea element identified by CSS selector.
    TypeText {
        /// CSS selector of the target input element.
        selector: String,
        /// Keystroke payload typed verbatim into the focused target element.
        text: String,
    },
    /// Extracts the page (or a scoped element) as clean LLM-friendly Markdown.
    ExtractMarkdown {
        /// Optional CSS selector to scope markdown extraction.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selector: Option<String>,
    },
}

/// Raw input payload accepted by the tool from LLM tool-calling invocations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolInput {
    /// The action name (`"navigate"`, `"click"`, `"type_text"`, or `"extract_markdown"`).
    pub action: String,
    /// Destination URL for `"navigate"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Target selector for `"click"`, `"type_text"`, or optional for `"extract_markdown"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    /// Text to enter for `"type_text"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

impl ToolInput {
    /// Converts a raw [`ToolInput`] into a typed [`ToolAction`].
    ///
    /// # Errors
    ///
    /// Returns [`LangChainError::InvalidInput`] if required fields for the action are missing.
    pub fn into_action(self) -> Result<ToolAction> {
        match self.action.to_ascii_lowercase().as_str() {
            "navigate" | "open" | "goto" => {
                let url = self.url.ok_or_else(|| {
                    LangChainError::InvalidInput("missing 'url' for 'navigate' action".into())
                })?;
                Ok(ToolAction::Navigate { url })
            }
            "click" => {
                let selector = self.selector.ok_or_else(|| {
                    LangChainError::InvalidInput("missing 'selector' for 'click' action".into())
                })?;
                Ok(ToolAction::Click { selector })
            }
            "type_text" | "type" | "send_keys" | "fill" => {
                let selector = self.selector.ok_or_else(|| {
                    LangChainError::InvalidInput("missing 'selector' for 'type_text' action".into())
                })?;
                let text = self.text.ok_or_else(|| {
                    LangChainError::InvalidInput("missing 'text' for 'type_text' action".into())
                })?;
                Ok(ToolAction::TypeText { selector, text })
            }
            "extract_markdown" | "extract" | "to_markdown" => Ok(ToolAction::ExtractMarkdown {
                selector: self.selector,
            }),
            other => Err(LangChainError::InvalidInput(format!(
                "unrecognized tool action: '{other}'. Expected 'navigate', 'click', 'type_text', or 'extract_markdown'"
            ))),
        }
    }
}

impl From<ToolAction> for ToolInput {
    fn from(action: ToolAction) -> Self {
        match action {
            ToolAction::Navigate { url } => Self {
                action: "navigate".into(),
                url: Some(url),
                selector: None,
                text: None,
            },
            ToolAction::Click { selector } => Self {
                action: "click".into(),
                url: None,
                selector: Some(selector),
                text: None,
            },
            ToolAction::TypeText { selector, text } => Self {
                action: "type_text".into(),
                url: None,
                selector: Some(selector),
                text: Some(text),
            },
            ToolAction::ExtractMarkdown { selector } => Self {
                action: "extract_markdown".into(),
                url: None,
                selector,
                text: None,
            },
        }
    }
}

/// The result returned from executing a [`SeleniumBaseTool`](super::SeleniumBaseTool) action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolOutput {
    /// Whether the action succeeded.
    pub success: bool,
    /// Result payload or summary on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    /// Error description on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ToolOutput {
    /// Creates a successful tool execution output.
    #[must_use]
    pub fn success(result: impl Into<String>) -> Self {
        Self {
            success: true,
            result: Some(result.into()),
            error: None,
        }
    }

    /// Creates a failed tool execution output.
    #[must_use]
    pub fn failure(error: impl Into<String>) -> Self {
        Self {
            success: false,
            result: None,
            error: Some(error.into()),
        }
    }

    /// Converts output to a JSON [`Value`].
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        json!(self)
    }

    /// Serializes output to a JSON string.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if serialization fails.
    pub fn to_json_string(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}
