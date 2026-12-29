//! Tool-calling interface for LangChain agents using seleniumbase-rs.

mod types;

#[cfg(feature = "plugin")]
use seleniumbase_rs_plugin::PageHandle;
use seleniumbase_rs_plugin_extractor::html::html_to_markdown;
use serde_json::{Value, json};

#[cfg(feature = "plugin")]
use crate::error::LangChainError;
use crate::error::Result;

pub use types::{ToolAction, ToolInput, ToolOutput};

/// LangChain agent tool for browser automation and content extraction.
///
/// Implements standard `OpenAI` / LangChain function-calling JSON schema
/// and executes `navigate`, `click`, `type_text`, and `extract_markdown` commands.
///
/// # Examples
///
/// ```
/// use seleniumbase_rs_plugin_langchain::{SeleniumBaseTool, ToolAction};
///
/// let tool = SeleniumBaseTool::new();
/// assert_eq!(tool.name(), "seleniumbase");
///
/// let schema = tool.schema();
/// assert_eq!(schema["type"], "object");
/// assert!(schema["properties"]["action"]["enum"]
///     .as_array()
///     .is_some_and(|arr| arr.contains(&serde_json::json!("navigate"))));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeleniumBaseTool {
    name: String,
    description: String,
}

impl Default for SeleniumBaseTool {
    fn default() -> Self {
        Self {
            name: "seleniumbase".to_string(),
            description: "Web automation tool for navigating web pages, clicking elements, typing text, and extracting clean markdown content.".to_string(),
        }
    }
}

impl SeleniumBaseTool {
    /// Creates a new `SeleniumBaseTool` with default name and description.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Customizes the tool name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Customizes the tool description.
    #[must_use]
    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = desc.into();
        self
    }

    /// Returns the tool name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the tool description.
    #[must_use]
    pub fn description(&self) -> &str {
        &self.description
    }

    /// Generates the standard JSON Schema describing tool input parameters.
    #[must_use]
    pub fn schema(&self) -> Value {
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "SeleniumBaseToolInput",
            "type": "object",
            "description": "Input parameters for SeleniumBase browser automation",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["navigate", "click", "type_text", "extract_markdown"],
                    "description": "The browser action to execute: 'navigate' to visit a URL, 'click' to click an element, 'type_text' to enter text into an input field, 'extract_markdown' to convert HTML to Markdown."
                },
                "url": {
                    "type": "string",
                    "description": "The destination URL (required when action is 'navigate')."
                },
                "selector": {
                    "type": "string",
                    "description": "CSS selector of the target element (required for 'click' and 'type_text', optional for 'extract_markdown')."
                },
                "text": {
                    "type": "string",
                    "description": "Text to type into the element (required when action is 'type_text')."
                }
            },
            "required": ["action"]
        })
    }

    /// Returns the full `OpenAI` / LangChain function-calling tool definition object.
    #[must_use]
    pub fn tool_definition(&self) -> Value {
        json!({
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.schema()
            }
        })
    }

    /// Executes a [`ToolAction`] against a [`PageHandle`].
    ///
    /// # Errors
    ///
    /// Returns [`LangChainError`] if page communication fails or script evaluation fails.
    #[cfg(feature = "plugin")]
    pub async fn execute(&self, action: ToolAction, page: &dyn PageHandle) -> Result<ToolOutput> {
        match action {
            ToolAction::Navigate { url } => {
                page.navigate(&url)
                    .await
                    .map_err(|source| LangChainError::PageAction {
                        context: format!("navigation to {url} failed"),
                        source,
                    })?;
                Ok(ToolOutput::success(format!("Navigated to {url}")))
            }
            ToolAction::Click { selector } => Self::execute_click(&selector, page).await,
            ToolAction::TypeText { selector, text } => {
                Self::execute_type_text(&selector, &text, page).await
            }
            ToolAction::ExtractMarkdown { selector } => {
                Self::execute_extract_markdown(selector.as_deref(), page).await
            }
        }
    }

    #[cfg(feature = "plugin")]
    async fn execute_click(selector: &str, page: &dyn PageHandle) -> Result<ToolOutput> {
        let sel_escaped = serde_json::to_string(selector)?;
        let script = format!(
            r#"(() => {{
                const el = document.querySelector({sel_escaped});
                if (!el) {{
                    return {{ success: false, error: "Element not found" }};
                }}
                el.scrollIntoView({{ block: 'center', inline: 'center' }});
                el.click();
                return {{ success: true }};
            }})()"#
        );
        let reply = page
            .evaluate(&script)
            .await
            .map_err(|source| LangChainError::PageAction {
                context: "click evaluation failed".to_owned(),
                source,
            })?;
        if reply
            .get("success")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            Ok(ToolOutput::success(format!(
                "Successfully clicked element '{selector}'"
            )))
        } else {
            let err = reply
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Element not found");
            Ok(ToolOutput::failure(format!(
                "Failed to click '{selector}': {err}"
            )))
        }
    }

    #[cfg(feature = "plugin")]
    async fn execute_type_text(
        selector: &str,
        text: &str,
        page: &dyn PageHandle,
    ) -> Result<ToolOutput> {
        let sel_escaped = serde_json::to_string(selector)?;
        let text_escaped = serde_json::to_string(text)?;
        let script = format!(
            r#"(() => {{
                const el = document.querySelector({sel_escaped});
                if (!el) {{
                    return {{ success: false, error: "Element not found" }};
                }}
                el.scrollIntoView({{ block: 'center', inline: 'center' }});
                el.focus();
                el.value = {text_escaped};
                el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                el.dispatchEvent(new Event('change', {{ bubbles: true }}));
                return {{ success: true }};
            }})()"#
        );
        let reply = page
            .evaluate(&script)
            .await
            .map_err(|source| LangChainError::PageAction {
                context: "type_text evaluation failed".to_owned(),
                source,
            })?;
        if reply
            .get("success")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            Ok(ToolOutput::success(format!(
                "Successfully typed text into element '{selector}'"
            )))
        } else {
            let err = reply
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Element not found");
            Ok(ToolOutput::failure(format!(
                "Failed to type into '{selector}': {err}"
            )))
        }
    }

    #[cfg(feature = "plugin")]
    async fn execute_extract_markdown(
        selector: Option<&str>,
        page: &dyn PageHandle,
    ) -> Result<ToolOutput> {
        let script = if let Some(sel) = selector {
            let sel_escaped = serde_json::to_string(sel)?;
            format!(
                r#"(() => {{
                    const el = document.querySelector({sel_escaped});
                    if (!el) {{
                        return {{ success: false, error: "Element not found" }};
                    }}
                    return {{ success: true, html: el.outerHTML }};
                }})()"#
            )
        } else {
            r"(() => {
                return { success: true, html: document.documentElement.outerHTML };
            })()"
                .to_string()
        };
        let reply = page
            .evaluate(&script)
            .await
            .map_err(|source| LangChainError::PageAction {
                context: "extract_markdown evaluation failed".to_owned(),
                source,
            })?;
        if reply
            .get("success")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            let html = reply
                .get("html")
                .and_then(Value::as_str)
                .unwrap_or_default();
            Ok(ToolOutput::success(html_to_markdown(html)))
        } else {
            let err = reply
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Element not found");
            let sel_name = selector.unwrap_or("page");
            Ok(ToolOutput::failure(format!(
                "Failed to extract markdown from '{sel_name}': {err}"
            )))
        }
    }

    /// Parses and executes a raw [`ToolInput`] against a [`PageHandle`].
    ///
    /// # Errors
    ///
    /// Returns [`LangChainError`] if input validation or action execution fails.
    #[cfg(feature = "plugin")]
    pub async fn execute_input(
        &self,
        input: ToolInput,
        page: &dyn PageHandle,
    ) -> Result<ToolOutput> {
        let action = input.into_action()?;
        self.execute(action, page).await
    }

    /// Parses JSON arguments into an action and executes them against a [`PageHandle`].
    ///
    /// # Errors
    ///
    /// Returns [`LangChainError`] if JSON parsing or execution fails.
    #[cfg(feature = "plugin")]
    pub async fn execute_json(&self, args: &Value, page: &dyn PageHandle) -> Result<ToolOutput> {
        let action: ToolAction = serde_json::from_value(args.clone()).or_else(|_| {
            let input: ToolInput = serde_json::from_value(args.clone())?;
            input.into_action()
        })?;
        self.execute(action, page).await
    }

    /// Parses a JSON string argument, executes the action, and returns a JSON string response.
    ///
    /// # Errors
    ///
    /// Returns [`LangChainError`] if deserialization, execution, or serialization fails.
    #[cfg(feature = "plugin")]
    pub async fn execute_raw(&self, json_str: &str, page: &dyn PageHandle) -> Result<String> {
        let val: Value = serde_json::from_str(json_str)?;
        let output = self.execute_json(&val, page).await?;
        let output_str = serde_json::to_string(&output)?;
        Ok(output_str)
    }

    /// Executes a [`ToolAction`] directly on a [`seleniumbase_rs::BaseCase`] session.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::LangChainError`] if the underlying browser action fails.
    pub async fn execute_base_case(
        &self,
        action: ToolAction,
        sb: &mut seleniumbase_rs::BaseCase,
    ) -> Result<ToolOutput> {
        match action {
            ToolAction::Navigate { url } => {
                sb.open(&url).await?;
                Ok(ToolOutput::success(format!("Navigated to {url}")))
            }
            ToolAction::Click { selector } => {
                sb.click(selector.as_str()).await?;
                Ok(ToolOutput::success(format!(
                    "Successfully clicked element '{selector}'"
                )))
            }
            ToolAction::TypeText { selector, text } => {
                sb.type_text(selector.as_str(), &text).await?;
                Ok(ToolOutput::success(format!(
                    "Successfully typed text into element '{selector}'"
                )))
            }
            ToolAction::ExtractMarkdown { selector: _ } => {
                let html = sb.page_source().await?;
                let md = html_to_markdown(&html);
                Ok(ToolOutput::success(md))
            }
        }
    }
}
