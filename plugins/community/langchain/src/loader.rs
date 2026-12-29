//! LangChain document loader for web pages using seleniumbase-rs.

use crate::document::{Document, DocumentMetadata};
use crate::error::{LangChainError, Result};
pub use seleniumbase_rs_plugin_extractor::html::{ImageHandling, LinkHandling};
use seleniumbase_rs_plugin_extractor::html::{
    MarkdownOptions, PageMetadata, html_to_markdown_with,
};

/// Whether [`SeleniumBaseLoader`] parses `<head>` metadata (`<title>`, meta descriptions,
/// and `OpenGraph` tags).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MetadataExtraction {
    /// Extract `<head>` metadata into [`DocumentMetadata`].
    #[default]
    Extract,
    /// Skip `<head>` metadata parsing and populate only the document URL and source.
    Skip,
}

impl MetadataExtraction {
    /// Returns `true` when metadata extraction is enabled.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Extract)
    }
}

impl From<bool> for MetadataExtraction {
    fn from(extract: bool) -> Self {
        if extract { Self::Extract } else { Self::Skip }
    }
}

#[cfg(feature = "plugin")]
use seleniumbase_rs_plugin::PageHandle;

/// A LangChain-compatible document loader that extracts clean Markdown
/// and rich page metadata from web pages.
///
/// Uses [`seleniumbase_rs_plugin_extractor::html::html_to_markdown`] for token-efficient content
/// conversion and [`seleniumbase_rs_plugin_extractor::html::PageMetadata`] for structured head tags.
///
/// # Examples
///
/// ```
/// use seleniumbase_rs_plugin_langchain::SeleniumBaseLoader;
///
/// let html = r#"
///     <!doctype html>
///     <html>
///     <head>
///         <title>Rust Web Scraping</title>
///         <meta name="description" content="High performance web extraction.">
///     </head>
///     <body>
///         <article>
///             <h1>Rust Automation</h1>
///             <p>Fast, reliable, and type-safe.</p>
///         </article>
///     </body>
///     </html>
/// "#;
///
/// let loader = SeleniumBaseLoader::new();
/// let doc = loader.load_html(html, "https://example.com/rust");
///
/// assert!(doc.page_content.contains("# Rust Automation"));
/// assert_eq!(doc.metadata.url, "https://example.com/rust");
/// assert_eq!(doc.metadata.title.as_deref(), Some("Rust Web Scraping"));
/// assert_eq!(
///     doc.metadata.description.as_deref(),
///     Some("High performance web extraction.")
/// );
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeleniumBaseLoader {
    /// URLs configured to load.
    urls: Vec<String>,
    /// Optional CSS selector to scope extraction to a specific sub-tree.
    selector: Option<String>,
    /// How hyperlinks are rendered in Markdown output.
    link_handling: LinkHandling,
    /// How images are rendered in Markdown output.
    image_handling: ImageHandling,
    /// Optional maximum character limit for extracted markdown.
    max_characters: Option<usize>,
    /// Whether to extract head metadata (title, description, `OpenGraph`).
    metadata_extraction: MetadataExtraction,
}

impl SeleniumBaseLoader {
    /// Creates a new `SeleniumBaseLoader` with default settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a `SeleniumBaseLoader` configured for a single URL.
    #[must_use]
    pub fn from_url(url: impl Into<String>) -> Self {
        Self {
            urls: vec![url.into()],
            ..Self::default()
        }
    }

    /// Creates a `SeleniumBaseLoader` configured for multiple URLs.
    #[must_use]
    pub fn from_urls(urls: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            urls: urls.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// Returns the list of configured target URLs.
    #[must_use]
    pub fn urls(&self) -> &[String] {
        &self.urls
    }

    /// Scopes content extraction to the elements matching `selector`.
    #[must_use]
    pub fn selector(mut self, selector: impl Into<String>) -> Self {
        self.selector = Some(selector.into());
        self
    }

    /// Configures how hyperlinks are handled in the extracted Markdown.
    ///
    /// Accepts [`LinkHandling`] or a `bool` (`true` maps to [`LinkHandling::Strip`]).
    #[must_use]
    pub fn strip_links(mut self, links: impl Into<LinkHandling>) -> Self {
        self.link_handling = links.into();
        self
    }

    /// Configures how images are handled in the extracted Markdown.
    ///
    /// Accepts [`ImageHandling`] or a `bool` (`true` maps to [`ImageHandling::Strip`]).
    #[must_use]
    pub fn strip_images(mut self, images: impl Into<ImageHandling>) -> Self {
        self.image_handling = images.into();
        self
    }

    /// Sets a maximum character limit for the extracted Markdown content.
    #[must_use]
    pub fn max_characters(mut self, max: Option<usize>) -> Self {
        self.max_characters = max;
        self
    }

    /// Configures whether to extract page metadata (title, description, etc.).
    ///
    /// Accepts [`MetadataExtraction`] or a `bool` (`true` maps to [`MetadataExtraction::Extract`]).
    #[must_use]
    pub fn extract_metadata(mut self, metadata: impl Into<MetadataExtraction>) -> Self {
        self.metadata_extraction = metadata.into();
        self
    }

    /// Loads a web document directly from an HTML string and URL (synchronous/offline).
    ///
    /// # Examples
    ///
    /// ```
    /// use seleniumbase_rs_plugin_langchain::SeleniumBaseLoader;
    ///
    /// let loader = SeleniumBaseLoader::new();
    /// let doc = loader.load_html("<h1>Hello</h1>", "https://example.com");
    /// assert!(doc.page_content.contains("# Hello"));
    /// assert_eq!(doc.metadata.url, "https://example.com");
    /// ```
    #[must_use]
    pub fn load_html(&self, html: &str, url: &str) -> Document {
        let markdown_options = MarkdownOptions::new()
            .strip_links(self.link_handling)
            .strip_images(self.image_handling)
            .max_characters(self.max_characters);

        let page_content = html_to_markdown_with(html, &markdown_options);

        let metadata = if self.metadata_extraction.is_enabled() {
            let meta = PageMetadata::from_html(html);
            DocumentMetadata::from_owned_page_metadata(url, meta)
        } else {
            DocumentMetadata::new(url)
        };

        Document::new(page_content, metadata)
    }

    /// Loads the currently opened page from a [`PageHandle`] into a [`Document`].
    ///
    /// # Errors
    ///
    /// Returns [`LangChainError`] if retrieving the URL or DOM HTML from the page fails.
    #[cfg(feature = "plugin")]
    pub async fn load_page(&self, page: &dyn PageHandle) -> Result<Document> {
        let url = page
            .url()
            .await
            .map_err(|source| LangChainError::PageAction {
                context: "failed to get page url".to_owned(),
                source,
            })?;

        let script = if let Some(sel) = &self.selector {
            let sel_escaped = serde_json::to_string(sel)?;
            format!(
                r"(() => {{
                    const el = document.querySelector({sel_escaped});
                    return el ? el.outerHTML : document.documentElement.outerHTML;
                }})()"
            )
        } else {
            "document.documentElement.outerHTML".to_string()
        };

        let html_val =
            page.evaluate(&script)
                .await
                .map_err(|source| LangChainError::PageAction {
                    context: "failed to evaluate html extraction".to_owned(),
                    source,
                })?;

        let html = match html_val {
            serde_json::Value::String(text) => text,
            other => other.to_string(),
        };

        Ok(self.load_html(&html, &url))
    }

    /// Navigates the page to `url` and loads it into a [`Document`].
    ///
    /// # Errors
    ///
    /// Returns [`LangChainError`] if navigation or page extraction fails.
    #[cfg(feature = "plugin")]
    pub async fn load_url(&self, page: &dyn PageHandle, url: &str) -> Result<Document> {
        page.navigate(url)
            .await
            .map_err(|source| LangChainError::PageAction {
                context: format!("failed to navigate to {url}"),
                source,
            })?;

        self.load_page(page).await
    }

    /// Loads all configured URLs or the current page if no URLs were specified.
    ///
    /// # Errors
    ///
    /// Returns [`LangChainError`] if navigation or extraction fails on any page.
    #[cfg(feature = "plugin")]
    pub async fn load(&self, page: &dyn PageHandle) -> Result<Vec<Document>> {
        if self.urls.is_empty() {
            let doc = self.load_page(page).await?;
            Ok(vec![doc])
        } else {
            let mut docs = Vec::with_capacity(self.urls.len());
            for url in &self.urls {
                let doc = self.load_url(page, url).await?;
                docs.push(doc);
            }
            Ok(docs)
        }
    }

    /// Loads the current page in a [`seleniumbase_rs::BaseCase`] session.
    ///
    /// # Errors
    ///
    /// Returns [`LangChainError`] if reading the current URL or page source fails.
    pub async fn load_base_case(&self, sb: &mut seleniumbase_rs::BaseCase) -> Result<Document> {
        let url = sb.current_url().await?;
        let html = sb.page_source().await?;
        Ok(self.load_html(&html, &url))
    }

    /// Navigates a [`seleniumbase_rs::BaseCase`] session to `url` and loads the document.
    ///
    /// # Errors
    ///
    /// Returns [`LangChainError`] if opening the URL or reading page source fails.
    pub async fn load_url_base_case(
        &self,
        sb: &mut seleniumbase_rs::BaseCase,
        url: &str,
    ) -> Result<Document> {
        sb.open(url).await?;
        self.load_base_case(sb).await
    }
}
