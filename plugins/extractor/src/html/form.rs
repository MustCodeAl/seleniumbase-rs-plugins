//! Strongly typed automated HTML form filling.
//!
//! Provides [`FormData`] to serialize typed Rust structs into field-name key-value pairs,
//! and helpers to inspect or fill form fields in a web page.

use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

use crate::error::ExtractError;

/// Serialized form field values ready to be dispatched to form inputs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FormData {
    fields: BTreeMap<String, String>,
}

impl FormData {
    /// Creates an empty `FormData`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Serializes any serde-compatible struct into a `FormData` map.
    ///
    /// Top-level struct field names become form input names, and values are converted to strings.
    ///
    /// # Errors
    ///
    /// Returns [`ExtractError::Json`] if JSON serialization fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use seleniumbase_rs_plugin_extractor::html::FormData;
    /// use serde::Serialize;
    ///
    /// #[derive(Serialize)]
    /// struct LoginForm<'a> {
    ///     username: &'a str,
    ///     remember_me: bool,
    /// }
    ///
    /// let form = LoginForm { username: "admin", remember_me: true };
    /// let data = FormData::from_serializable(&form).expect("valid form");
    /// assert_eq!(data.get("username"), Some("admin"));
    /// assert_eq!(data.get("remember_me"), Some("true"));
    /// ```
    pub fn from_serializable<T: Serialize>(value: &T) -> Result<Self, ExtractError> {
        let json_val = serde_json::to_value(value)?;
        let mut fields = BTreeMap::new();

        if let Value::Object(map) = json_val {
            for (key, val) in map {
                let str_val = match val {
                    Value::String(text) => text,
                    Value::Bool(flag) => flag.to_string(),
                    Value::Number(num) => num.to_string(),
                    Value::Null => String::new(),
                    other => other.to_string(),
                };
                fields.insert(key, str_val);
            }
        }

        Ok(Self { fields })
    }

    /// Inserts or replaces a field value.
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.fields.insert(key.into(), value.into());
    }

    /// Returns a reference to a field's value if present.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(String::as_str)
    }

    /// Returns an iterator over all form fields and values.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.fields.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// Returns the number of fields in the form data.
    #[must_use]
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// Returns `true` if there are no fields.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize)]
    struct ContactForm {
        email: String,
        age: u32,
        subscribe: bool,
    }

    #[test]
    fn serializes_struct_to_form_data() {
        let form = ContactForm {
            email: "test@example.com".to_string(),
            age: 28,
            subscribe: true,
        };

        let data =
            FormData::from_serializable(&form).expect("FormData::from_serializable should succeed");
        assert_eq!(data.get("email"), Some("test@example.com"));
        assert_eq!(data.get("age"), Some("28"));
        assert_eq!(data.get("subscribe"), Some("true"));
        assert_eq!(data.len(), 3);
        assert!(!data.is_empty());

        let mut manual = FormData::new();
        assert!(manual.is_empty());
        manual.insert("k1", "v1");
        manual.insert("k2", "v2");
        assert_eq!(manual.len(), 2);
        let pairs: Vec<(&str, &str)> = manual.iter().collect();
        assert_eq!(pairs, vec![("k1", "v1"), ("k2", "v2")]);

        let mixed: serde_json::Value =
            serde_json::from_str(r#"{"opt":null,"tags":["a","b"],"name":"bob"}"#)
                .expect("valid JSON fixture");
        let mixed_data = FormData::from_serializable(&mixed)
            .expect("FormData::from_serializable should succeed");
        assert_eq!(mixed_data.get("opt"), Some(""));
        assert_eq!(mixed_data.get("tags"), Some("[\"a\",\"b\"]"));
        assert_eq!(mixed_data.get("name"), Some("bob"));
    }
}
