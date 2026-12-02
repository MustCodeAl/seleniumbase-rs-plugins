use std::collections::HashMap;

use crate::types::Cookie;

/// The inspection context supplied to each detection heuristic rule.
#[allow(
    dead_code,
    reason = "retained for URL-based heuristics and raw casing access"
)]
pub(crate) struct DetectionContext<'a> {
    pub html: &'a str,
    pub html_lower: String,
    pub cookies: &'a [Cookie],
    pub headers: &'a HashMap<String, String>,
    pub status_code: Option<u16>,
    pub url: Option<&'a str>,
}

impl<'a> DetectionContext<'a> {
    pub fn new(
        html: &'a str,
        cookies: &'a [Cookie],
        headers: &'a HashMap<String, String>,
        status_code: Option<u16>,
        url: Option<&'a str>,
    ) -> Self {
        Self {
            html,
            html_lower: html.to_ascii_lowercase(),
            cookies,
            headers,
            status_code,
            url,
        }
    }
}
