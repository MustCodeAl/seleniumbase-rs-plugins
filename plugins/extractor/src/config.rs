//! Configuration and limit validation for [`Extractor`](crate::Extractor).

use seleniumbase_rs_plugin::{PluginError, Result};
use serde::{Deserialize, Serialize};

/// What the extractor reads and how much of it.
///
/// ```
/// use seleniumbase_rs_plugin_extractor::ExtractorConfig;
///
/// let config = ExtractorConfig { min_repeats: 5, ..ExtractorConfig::default() };
/// assert_eq!(config.max_nodes, 20_000);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExtractorConfig {
    /// How many sibling elements of one shape make a list of cards (2 to 1000).
    pub min_repeats: u32,
    /// The most nodes the page script walks (100 to 1,000,000); past it the
    /// result says `truncated`.
    pub max_nodes: u32,
    /// The most fields in a schema (1 to 256).
    pub max_fields: usize,
    /// The most records per page (1 to 100,000).
    pub max_records: usize,
    /// The most characters of page text returned (at most 10,000,000).
    pub max_text_chars: usize,
    /// The most links returned (at most 100,000).
    pub max_links: usize,
    /// When `true`, saves each page's extracted JSON record as an artifact under
    /// `extractor/page-NNNN.json` (requires [`Capability::ArtifactsWrite`](seleniumbase_rs_plugin::Capability::ArtifactsWrite)).
    pub auto_save: bool,
}

const DEFAULT_MIN_REPEATS: u32 = 3;
const DEFAULT_MAX_NODES: u32 = 20_000;
const DEFAULT_MAX_FIELDS: usize = 64;
const DEFAULT_MAX_RECORDS: usize = 1_000;
const DEFAULT_MAX_TEXT_CHARS: usize = 100_000;
const DEFAULT_MAX_LINKS: usize = 1_000;

const MIN_REPEATS_MIN: u32 = 2;
const MIN_REPEATS_MAX: u32 = 1_000;
const MAX_NODES_MIN: u32 = 100;
const MAX_NODES_MAX: u32 = 1_000_000;
const MAX_FIELDS_LIMIT: usize = 256;
const MAX_RECORDS_LIMIT: usize = 100_000;
const MAX_TEXT_CHARS_LIMIT: usize = 10_000_000;
const MAX_LINKS_LIMIT: usize = 100_000;

impl Default for ExtractorConfig {
    fn default() -> Self {
        Self {
            min_repeats: DEFAULT_MIN_REPEATS,
            max_nodes: DEFAULT_MAX_NODES,
            max_fields: DEFAULT_MAX_FIELDS,
            max_records: DEFAULT_MAX_RECORDS,
            max_text_chars: DEFAULT_MAX_TEXT_CHARS,
            max_links: DEFAULT_MAX_LINKS,
            auto_save: false,
        }
    }
}

impl ExtractorConfig {
    pub(crate) fn check(&self) -> Result<()> {
        let range = |option: &str, ok: bool, range: &str| {
            if ok {
                Ok(())
            } else {
                Err(PluginError::Config(format!(
                    "extractor: `{option}` must be {range}"
                )))
            }
        };
        range(
            "min_repeats",
            (MIN_REPEATS_MIN..=MIN_REPEATS_MAX).contains(&self.min_repeats),
            "2 to 1000",
        )?;
        range(
            "max_nodes",
            (MAX_NODES_MIN..=MAX_NODES_MAX).contains(&self.max_nodes),
            "100 to 1000000",
        )?;
        range(
            "max_fields",
            (1..=MAX_FIELDS_LIMIT).contains(&self.max_fields),
            "1 to 256",
        )?;
        range(
            "max_records",
            (1..=MAX_RECORDS_LIMIT).contains(&self.max_records),
            "1 to 100000",
        )?;
        range(
            "max_text_chars",
            self.max_text_chars <= MAX_TEXT_CHARS_LIMIT,
            "at most 10000000",
        )?;
        range(
            "max_links",
            self.max_links <= MAX_LINKS_LIMIT,
            "at most 100000",
        )
    }
}
