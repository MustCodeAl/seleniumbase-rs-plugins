//! `Configurable`, `Plugin`, and `Task` integration for [`LangChainPlugin`].

use seleniumbase_rs_plugin::{
    Capability, Category, Configurable, Metadata, OptionSpec, OptionType, PageHandle, Plugin,
    PluginError, Result as PluginResult, Task, TaskContext, async_trait, config::options,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    ImageHandling, LangChainError, LinkHandling, MetadataExtraction, SeleniumBaseLoader,
    SeleniumBaseTool, ToolInput,
};

/// Configuration for [`LangChainPlugin`] (`[plugins.langchain]` or `--plugin langchain`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct LangChainConfig {
    /// Default URLs to load when running the document loader task.
    pub urls: Vec<String>,
    /// Optional CSS selector to scope extracted content.
    pub selector: Option<String>,
    /// Strip hyperlinks from extracted Markdown output.
    pub strip_links: bool,
    /// Strip images from extracted Markdown output.
    pub strip_images: bool,
    /// Optional maximum character limit for extracted Markdown.
    pub max_characters: Option<usize>,
    /// Extract HTML metadata (`<title>`, `<meta name="description">`, etc.).
    pub extract_metadata: bool,
    /// Custom agent tool name (defaults to `"seleniumbase"`).
    pub tool_name: Option<String>,
    /// Custom agent tool description.
    pub tool_description: Option<String>,
}

impl Default for LangChainConfig {
    fn default() -> Self {
        Self {
            urls: Vec::new(),
            selector: None,
            strip_links: false,
            strip_images: false,
            max_characters: None,
            extract_metadata: true,
            tool_name: None,
            tool_description: None,
        }
    }
}

/// Plugin implementation of the LangChain integration for `seleniumbase-rs`.
#[derive(Debug, Clone, Default)]
pub struct LangChainPlugin {
    loader: SeleniumBaseLoader,
    tool: SeleniumBaseTool,
}

impl LangChainPlugin {
    /// Creates a new [`LangChainPlugin`] with default loader and tool settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`LangChainPlugin`] from [`LangChainConfig`].
    #[must_use]
    pub fn from_config(config: LangChainConfig) -> Self {
        let mut loader = SeleniumBaseLoader::from_urls(config.urls)
            .strip_links(LinkHandling::from(config.strip_links))
            .strip_images(ImageHandling::from(config.strip_images))
            .max_characters(config.max_characters)
            .extract_metadata(MetadataExtraction::from(config.extract_metadata));
        if let Some(selector) = config.selector {
            loader = loader.selector(selector);
        }

        let mut tool = SeleniumBaseTool::new();
        if let Some(name) = config.tool_name {
            tool = tool.with_name(name);
        }
        if let Some(description) = config.tool_description {
            tool = tool.with_description(description);
        }

        Self { loader, tool }
    }

    /// Returns a reference to the configured [`SeleniumBaseLoader`].
    #[must_use]
    pub fn loader(&self) -> &SeleniumBaseLoader {
        &self.loader
    }

    /// Returns a reference to the configured [`SeleniumBaseTool`].
    #[must_use]
    pub fn tool(&self) -> &SeleniumBaseTool {
        &self.tool
    }
}

impl Configurable for LangChainPlugin {
    const NAME: &'static str = "langchain";

    fn describe() -> Metadata {
        Metadata::new(Category::Core)
            .version(env!("CARGO_PKG_VERSION"))
            .summary("LangChain integration: document loader and agent tool-calling interface")
            .capabilities([
                Capability::Task,
                Capability::PageEvaluate,
                Capability::PageNavigate,
            ])
            .options([
                OptionSpec::new("urls", OptionType::StringList)
                    .default_value("[]")
                    .description("Default URLs to load as LangChain documents"),
                OptionSpec::new("selector", OptionType::String)
                    .description("Optional CSS selector scoping document extraction"),
                OptionSpec::new("strip_links", OptionType::Bool)
                    .default_value("false")
                    .description("Strip hyperlinks from extracted Markdown"),
                OptionSpec::new("strip_images", OptionType::Bool)
                    .default_value("false")
                    .description("Strip images from extracted Markdown"),
                OptionSpec::new("max_characters", OptionType::Integer)
                    .description("Optional maximum character limit for extracted Markdown"),
                OptionSpec::new("extract_metadata", OptionType::Bool)
                    .default_value("true")
                    .description("Extract page title, description, and head metadata"),
                OptionSpec::new("tool_name", OptionType::String)
                    .default_value("seleniumbase")
                    .description("Tool name exposed in function-calling schemas"),
                OptionSpec::new("tool_description", OptionType::String)
                    .description("Custom tool description for LLM function-calling schemas"),
            ])
    }

    fn configure(value: &Value) -> PluginResult<Self> {
        let config: LangChainConfig = options(Self::NAME, value)?;
        Ok(Self::from_config(config))
    }
}

#[async_trait]
impl Plugin for LangChainPlugin {
    fn name(&self) -> &str {
        Self::NAME
    }

    fn metadata(&self) -> Metadata {
        Self::describe()
    }

    fn task(&self) -> Option<&dyn Task> {
        Some(self)
    }
}

#[async_trait]
impl Task for LangChainPlugin {
    async fn run(&self, cx: &TaskContext<'_>) -> PluginResult<Value> {
        let page = cx.browser().new_page(None).await?;
        let outcome = self.dispatch_input(cx.input(), page.as_ref()).await;
        if let Err(close_err) = page.close().await {
            tracing::warn!(error = %close_err, "langchain: failed to close task page");
        }
        let result = outcome?;
        cx.sink().record(&result)?;
        Ok(result)
    }
}

impl LangChainPlugin {
    async fn dispatch_input(&self, input: &Value, page: &dyn PageHandle) -> PluginResult<Value> {
        if input.is_null() {
            let docs = self.loader.load(page).await.map_err(map_langchain_error)?;
            return serde_json::to_value(json!({ "documents": docs }))
                .map_err(PluginError::from_source);
        }

        let action_name = input
            .get("action")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase);

        match action_name.as_deref() {
            Some("load_page") => {
                let doc = self
                    .loader
                    .load_page(page)
                    .await
                    .map_err(map_langchain_error)?;
                serde_json::to_value(doc).map_err(PluginError::from_source)
            }
            Some("load") => {
                let docs = self.loader.load(page).await.map_err(map_langchain_error)?;
                Ok(json!({ "documents": docs }))
            }
            Some("load_url") => {
                let url = input
                    .get("url")
                    .and_then(Value::as_str)
                    .filter(|u| !u.trim().is_empty())
                    .ok_or_else(|| {
                        PluginError::Config(
                            "langchain: `url` is required for `load_url`".to_owned(),
                        )
                    })?;
                let doc = self
                    .loader
                    .load_url(page, url)
                    .await
                    .map_err(map_langchain_error)?;
                serde_json::to_value(doc).map_err(PluginError::from_source)
            }
            _ => {
                let tool_input: ToolInput = serde_json::from_value(input.clone())
                    .map_err(|err| PluginError::config_source(Self::NAME, err))?;
                let output = self
                    .tool
                    .execute_input(tool_input, page)
                    .await
                    .map_err(map_langchain_error)?;
                Ok(output.to_json_value())
            }
        }
    }
}

fn map_langchain_error(err: LangChainError) -> PluginError {
    match err {
        LangChainError::InvalidInput(_) => PluginError::config_source(LangChainPlugin::NAME, err),
        other => PluginError::with_source(LangChainPlugin::NAME, other),
    }
}
