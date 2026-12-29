//! Pure offline HTML extraction helpers (Markdown, metadata, JSON-LD, tables, forms).

pub mod form;
pub mod json_ld;
pub mod markdown;
pub mod metadata;
pub mod table;

pub use form::FormData;
pub use json_ld::{extract_json_ld, extract_json_ld_raw};
pub use markdown::{
    ImageHandling, LinkHandling, MarkdownOptions, html_to_markdown, html_to_markdown_with,
};
pub use metadata::PageMetadata;
pub use table::{TableData, extract_tables};

#[inline]
pub(crate) fn element_text(element: &scraper::ElementRef<'_>) -> String {
    let mut text = String::new();
    for chunk in element.text() {
        text.push_str(chunk);
    }
    text.trim().to_string()
}
