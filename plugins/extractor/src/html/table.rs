//! HTML Table extraction into structured data and typed records.

use scraper::{Html, Selector as ScraperSelector};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use std::sync::LazyLock;

use crate::error::ExtractError;

use super::element_text;

static TABLE_SEL: LazyLock<Option<ScraperSelector>> =
    LazyLock::new(|| ScraperSelector::parse("table").ok());

fn contains_table_tag(html: &str) -> bool {
    html.as_bytes()
        .windows(6)
        .any(|window| window.eq_ignore_ascii_case(b"<table"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CellKind {
    Header,
    Data,
}

fn direct_rows(container: scraper::ElementRef<'_>) -> Vec<scraper::ElementRef<'_>> {
    container
        .child_elements()
        .filter(|child| child.value().name().eq_ignore_ascii_case("tr"))
        .collect()
}

fn direct_cells(row: scraper::ElementRef<'_>) -> Vec<(CellKind, String)> {
    row.child_elements()
        .filter_map(|child| {
            let name = child.value().name();
            if name.eq_ignore_ascii_case("th") {
                Some((CellKind::Header, element_text(&child)))
            } else if name.eq_ignore_ascii_case("td") {
                Some((CellKind::Data, element_text(&child)))
            } else {
                None
            }
        })
        .collect()
}

/// Structured HTML table data.
///
/// Provides table headers, rows of string cells, and mapping into typed records.
///
/// # Examples
///
/// ```
/// use seleniumbase_rs_plugin_extractor::html::TableData;
/// use serde::Deserialize;
///
/// #[derive(Debug, PartialEq, Deserialize)]
/// struct ServerStatus {
///     host: String,
///     status: String,
///     latency_ms: String,
/// }
///
/// let html = r#"
///     <table id="status-table">
///         <thead>
///             <tr><th>host</th><th>status</th><th>latency_ms</th></tr>
///         </thead>
///         <tbody>
///             <tr><td>node-1</td><td>online</td><td>12</td></tr>
///             <tr><td>node-2</td><td>offline</td><td>0</td></tr>
///         </tbody>
///     </table>
/// "#;
///
/// let table = TableData::from_html(html)?;
/// assert_eq!(table.headers(), &["host", "status", "latency_ms"]);
/// assert_eq!(table.rows().len(), 2);
///
/// let records: Vec<ServerStatus> = table.to_records()?;
/// assert_eq!(records[0].host, "node-1");
/// assert_eq!(records[1].status, "offline");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TableData {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
}

impl TableData {
    /// Creates a new `TableData` from headers and rows.
    #[must_use]
    pub fn new(headers: Vec<String>, rows: Vec<Vec<String>>) -> Self {
        Self { headers, rows }
    }

    /// Extracted column headers.
    #[must_use]
    pub fn headers(&self) -> &[String] {
        &self.headers
    }

    /// Extracted table row data.
    #[must_use]
    pub fn rows(&self) -> &[Vec<String>] {
        &self.rows
    }

    /// Consumes this table and returns `(headers, rows)` without cloning.
    #[must_use]
    pub fn into_parts(self) -> (Vec<String>, Vec<Vec<String>>) {
        (self.headers, self.rows)
    }

    /// Number of rows in the table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Returns `true` if the table has no data rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    fn from_element(table_elem: scraper::ElementRef<'_>) -> Self {
        let mut thead_rows = Vec::new();
        let mut body_rows = Vec::new();
        for child in table_elem.child_elements() {
            let tag = child.value().name();
            if tag.eq_ignore_ascii_case("thead") {
                thead_rows.extend(direct_rows(child));
            } else if tag.eq_ignore_ascii_case("tbody") || tag.eq_ignore_ascii_case("tfoot") {
                body_rows.extend(direct_rows(child));
            } else if tag.eq_ignore_ascii_case("tr") {
                body_rows.push(child);
            }
        }

        let mut headers = Vec::new();
        let mut data_rows_start = 0;
        if let Some(header_row) = thead_rows
            .into_iter()
            .map(direct_cells)
            .find(|cells| !cells.is_empty())
        {
            headers = header_row.into_iter().map(|(_, text)| text).collect();
        } else if let Some(first) = body_rows.first() {
            let first_cells = direct_cells(*first);
            if !first_cells.is_empty()
                && first_cells
                    .iter()
                    .all(|(kind, _)| *kind == CellKind::Header)
            {
                headers = first_cells.into_iter().map(|(_, text)| text).collect();
                data_rows_start = 1;
            }
        }

        let mut rows = Vec::new();
        for tr in body_rows.into_iter().skip(data_rows_start) {
            let row: Vec<String> = direct_cells(tr).into_iter().map(|(_, text)| text).collect();
            if !row.is_empty() {
                rows.push(row);
            }
        }

        Self { headers, rows }
    }

    /// Parses the first `<table>` in an HTML fragment into [`TableData`].
    ///
    /// # Errors
    ///
    /// Returns [`ExtractError::InvalidInput`] if no `<table>` element is present.
    pub fn from_html(html_text: &str) -> Result<Self, ExtractError> {
        let Some(table_sel) = TABLE_SEL.as_ref() else {
            return Err(ExtractError::InvalidInput(
                "invalid built-in <table> selector".to_string(),
            ));
        };
        let fragment = Html::parse_fragment(html_text);

        let Some(table_elem) = fragment.select(table_sel).next() else {
            return Err(ExtractError::InvalidInput(
                "no <table> element found in provided HTML".to_string(),
            ));
        };

        Ok(Self::from_element(table_elem))
    }

    /// Extracts every non-empty `<table>` from `html_text` in a single document pass.
    #[must_use]
    pub fn all_from_html(html_text: &str) -> Vec<Self> {
        if !contains_table_tag(html_text) {
            return Vec::new();
        }
        let Some(table_sel) = TABLE_SEL.as_ref() else {
            return Vec::new();
        };
        let document = Html::parse_document(html_text);
        let mut tables = Vec::new();
        for table_elem in document.select(table_sel) {
            let parsed = Self::from_element(table_elem);
            if !parsed.headers.is_empty() || !parsed.rows.is_empty() {
                tables.push(parsed);
            }
        }
        tables
    }

    /// Converts table rows into typed records `T` matching column headers.
    ///
    /// # Errors
    ///
    /// Returns [`ExtractError::Json`] if JSON mapping or deserialization fails.
    pub fn to_records<T: DeserializeOwned>(&self) -> Result<Vec<T>, ExtractError> {
        let mut records = Vec::with_capacity(self.rows.len());

        for row in &self.rows {
            let mut map = Map::with_capacity(self.headers.len());
            for (idx, header) in self.headers.iter().enumerate() {
                if let Some(cell) = row.get(idx) {
                    map.insert(header.clone(), Value::String(cell.clone()));
                }
            }
            let obj = Value::Object(map);
            let item = serde_json::from_value::<T>(obj)?;
            records.push(item);
        }

        Ok(records)
    }
}

/// Extracts every non-empty `<table>` element from an HTML document in a single parse pass.
#[must_use]
pub fn extract_tables(html_text: &str) -> Vec<TableData> {
    TableData::all_from_html(html_text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Deserialize)]
    struct ScoreRow {
        name: String,
        score: String,
    }

    #[test]
    fn parses_table_and_deserializes() {
        let html = r#"
            <table class="leaderboard">
                <thead>
                    <tr><th>name</th><th>score</th></tr>
                </thead>
                <tbody>
                    <tr><td>Alice</td><td>100</td></tr>
                    <tr><td>Bob</td><td>95</td></tr>
                </tbody>
            </table>
        "#;

        let table = TableData::from_html(html).expect("TableData::from_html should succeed");
        assert_eq!(table.headers(), &["name", "score"]);
        assert_eq!(table.len(), 2);
        assert!(!table.is_empty());
        assert_eq!(table.rows()[0], vec!["Alice", "100"]);
        assert_eq!(table.rows()[1], vec!["Bob", "95"]);

        let records: Vec<ScoreRow> = table.to_records().expect("to records should succeed");
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].name, "Alice");
        assert_eq!(records[0].score, "100");
        assert_eq!(records[1].name, "Bob");
        assert_eq!(records[1].score, "95");
    }

    #[test]
    fn row_header_th_cells_stay_aligned_with_columns() {
        #[derive(Debug, PartialEq, Deserialize)]
        struct MetricRow {
            metric: String,
            value: String,
        }

        let html = r#"
            <table>
                <thead>
                    <tr><th>metric</th><th>value</th></tr>
                </thead>
                <tbody>
                    <tr><th scope="row">CPU</th><td>42%</td></tr>
                    <tr><th scope="row">MEM</th><td>64%</td></tr>
                </tbody>
            </table>
        "#;

        let table = TableData::from_html(html).expect("TableData::from_html should succeed");
        assert_eq!(table.headers(), &["metric", "value"]);
        assert_eq!(table.rows(), &[vec!["CPU", "42%"], vec!["MEM", "64%"]]);
        let records: Vec<MetricRow> = table.to_records().expect("to records should succeed");
        assert_eq!(
            records,
            vec![
                MetricRow {
                    metric: "CPU".to_owned(),
                    value: "42%".to_owned(),
                },
                MetricRow {
                    metric: "MEM".to_owned(),
                    value: "64%".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn nested_table_does_not_corrupt_outer_headers_or_rows() {
        let html = r#"
            <table id="outer">
                <thead>
                    <tr><th>item</th><th>details</th></tr>
                </thead>
                <tbody>
                    <tr>
                        <td>Widget</td>
                        <td>
                            <table id="inner">
                                <thead><tr><th>attr</th><th>val</th></tr></thead>
                                <tbody><tr><td>color</td><td>blue</td></tr></tbody>
                            </table>
                        </td>
                    </tr>
                </tbody>
            </table>
        "#;

        let table = TableData::from_html(html).expect("TableData::from_html should succeed");
        assert_eq!(table.headers(), &["item", "details"]);
        assert_eq!(table.len(), 1);
        assert_eq!(table.rows()[0].len(), 2);
        assert_eq!(table.rows()[0][0], "Widget");
        assert!(table.rows()[0][1].contains("blue"));
    }

    #[test]
    fn header_row_without_thead_uses_first_all_th_row() {
        let html = "
            <table>
                <tr><th>name</th><th>score</th></tr>
                <tr><td>Ada</td><td>99</td></tr>
            </table>
        ";
        let table = TableData::from_html(html).expect("TableData::from_html should succeed");
        assert_eq!(table.headers(), &["name", "score"]);
        assert_eq!(table.rows(), &[vec!["Ada", "99"]]);
    }

    #[test]
    fn extract_tables_parses_multiple_tables_and_skips_empty_ones() {
        assert!(
            extract_tables("<p>no tables here</p>").is_empty(),
            "expected no tables from paragraph HTML"
        );

        let html = "
            <html><body>
                <table></table>
                <table>
                    <thead><tr><th>Service</th><th>Status</th></tr></thead>
                    <tbody><tr><td>CDP</td><td>Online</td></tr></tbody>
                </table>
                <table>
                    <tr><th>Key</th><th>Val</th></tr>
                    <tr><td>k1</td><td>v1</td></tr>
                </table>
            </body></html>
        ";
        let tables = extract_tables(html);
        assert_eq!(tables.len(), 2);
        assert_eq!(tables[0].headers(), &["Service", "Status"]);
        assert_eq!(tables[0].rows(), &[vec!["CDP", "Online"]]);
        let (headers, rows) = tables[1].clone().into_parts();
        assert_eq!(headers, vec!["Key", "Val"]);
        assert_eq!(rows, vec![vec!["k1", "v1"]]);
    }
}
