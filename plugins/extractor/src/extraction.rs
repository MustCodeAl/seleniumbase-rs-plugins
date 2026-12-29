//! Turning raw page records into typed [`Extraction`] rows and [`Problem`] reports.

use serde::Serialize;
use serde_json::{Map, Value};

use crate::schema::Schema;
use crate::values::convert;

/// The most problems an [`Extraction`] lists; the rest are counted.
pub const MAX_PROBLEMS: usize = 200;

/// Something wrong with one value, or with the extraction as a whole.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Problem {
    /// The index of the record; `0` for a problem of the whole extraction.
    pub record: usize,
    /// The field; empty for a problem of the whole extraction.
    pub field: String,
    /// What is wrong.
    pub problem: String,
}

/// The records of a page, typed, and what was wrong with them. A missing
/// required field or a value that does not fit its type is a [`Problem`]; the
/// value is `null` and the extraction goes on.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Extraction {
    /// One object per record.
    pub records: Vec<Value>,
    /// What was wrong, at most [`MAX_PROBLEMS`] of it.
    pub problems: Vec<Problem>,
    /// How many more problems there were.
    pub more_problems: usize,
}

impl Extraction {
    pub(crate) fn note(&mut self, record: usize, field: &str, problem: impl Into<String>) {
        if self.problems.len() < MAX_PROBLEMS {
            self.problems.push(Problem {
                record,
                field: field.to_owned(),
                problem: problem.into(),
            });
        } else {
            self.more_problems += 1;
        }
    }
}

/// The text of a raw cell, whitespace collapsed; empty for no value.
fn text_of(cell: &Value) -> String {
    let raw = match cell {
        Value::String(text) => text.clone(),
        Value::Number(num) => num.to_string(),
        Value::Bool(flag) => flag.to_string(),
        _ => String::new(),
    };
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Types the raw records the page gave: `raw` is a list of objects with one
/// text (or list of texts) per field, as the page script reads them.
///
/// ```
/// use seleniumbase_rs_plugin_extractor::{extract_values, Schema};
///
/// let schema: Schema = serde_json::from_value(serde_json::json!({
///     "source": "selectors",
///     "fields": [{ "name": "price", "selector": ".p", "type": "money", "required": true }],
/// }))?;
/// let found = extract_values(&schema, &serde_json::json!([{ "price": "$19.99" }, { "price": null }]));
/// assert_eq!(found.records[0]["price"]["amount"], 19.99);
/// assert_eq!(found.problems[0].problem, "missing required field");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[must_use]
pub fn extract_values(schema: &Schema, raw: &Value) -> Extraction {
    let mut out = Extraction::default();
    let Some(rows) = raw.as_array() else {
        out.note(0, "", "the page gave no list of records");
        return out;
    };
    for (index, row) in rows.iter().enumerate() {
        let mut record = Map::new();
        for field in &schema.fields {
            let cell = row.get(&field.name).unwrap_or(&Value::Null);
            let value = if field.all {
                let items: Vec<&Value> = match cell {
                    Value::Array(list) => list.iter().collect(),
                    Value::Null => Vec::new(),
                    other => vec![other],
                };
                let mut typed = Vec::new();
                for item in items {
                    let text = text_of(item);
                    if text.is_empty() {
                        continue;
                    }
                    match convert(field.kind, &text) {
                        Ok(value) => typed.push(value),
                        Err(why) => out.note(index, &field.name, why),
                    }
                }
                if typed.is_empty() && field.required {
                    out.note(index, &field.name, "missing required field");
                }
                Value::Array(typed)
            } else {
                let text = text_of(cell);
                if text.is_empty() {
                    if field.required {
                        out.note(index, &field.name, "missing required field");
                    }
                    Value::Null
                } else {
                    convert(field.kind, &text).unwrap_or_else(|why| {
                        out.note(index, &field.name, why);
                        Value::Null
                    })
                }
            };
            record.insert(field.name.clone(), value);
        }
        out.records.push(Value::Object(record));
    }
    out
}
