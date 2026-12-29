use std::collections::HashMap;

use crate::types::Cookie;

/// The inspection context supplied to each detection heuristic rule.
pub(crate) struct DetectionContext<'a> {
    pub html_lower: String,
    pub cookies: &'a [Cookie],
    pub headers: &'a HashMap<String, String>,
    pub status_code: Option<u16>,
}

impl<'a> DetectionContext<'a> {
    pub(crate) fn new(
        html: &str,
        cookies: &'a [Cookie],
        headers: &'a HashMap<String, String>,
        status_code: Option<u16>,
    ) -> Self {
        Self {
            html_lower: html.to_ascii_lowercase(),
            cookies,
            headers,
            status_code,
        }
    }
}
