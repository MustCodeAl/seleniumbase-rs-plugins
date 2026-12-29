//! Single-pass zero-allocation challenge detection engine over HTTP responses.
//!
//! A response is classified as a challenge only when it carries a definitive
//! interstitial marker or challenge header (see [`super::markers`]). Passive vendor
//! headers, embedded CAPTCHA widgets, or bare `HTTP 403` statuses are recorded as
//! evidence while returning [`ChallengeKind::Clear`] (or `None` from [`detect_response`]).

use std::collections::VecDeque;
use std::sync::LazyLock;

use super::markers::{BODY_MARKERS, HEADER_HINTS, HEADER_MARKERS, WIDGET_MARKERS};
pub use super::types::{ChallengeKind, ProtectionVendor, WidgetKind};

const _: () = assert!(
    BODY_MARKERS.len() <= 64,
    "BODY_MARKERS must fit in a u64 bitmask"
);
const _: () = assert!(
    WIDGET_MARKERS.len() <= 32,
    "WIDGET_MARKERS must fit in a u32 bitmask"
);

/// Maximum number of body bytes scanned per response.
///
/// Caps scan work on oversized responses and ignores markers buried past 1 MiB.
pub const MAX_SCAN_BYTES: usize = 1024 * 1024;

const RATE_LIMITED_STATUS: u16 = 429;

/// Single-pass ASCII case-insensitive Aho-Corasick DFA over every body and widget pattern.
struct BodyMatcher {
    classes: [u8; 256],
    stride: usize,
    transitions: Vec<usize>,
    marker_outputs: Vec<u64>,
    widget_outputs: Vec<u32>,
}

struct TrieNode {
    goto: Vec<Option<usize>>,
    fail: usize,
    marker_out: u64,
    widget_out: u32,
}

impl TrieNode {
    fn new(stride: usize) -> Self {
        Self {
            goto: vec![None; stride],
            fail: 0,
            marker_out: 0,
            widget_out: 0,
        }
    }
}

impl BodyMatcher {
    fn compile() -> Self {
        let (classes, stride) = Self::build_alphabet();
        let mut nodes = vec![TrieNode::new(stride)];

        for (idx, marker) in BODY_MARKERS.iter().enumerate() {
            let end = Self::insert_pattern(&mut nodes, &classes, stride, marker.text.as_bytes());
            nodes[end].marker_out |= 1u64 << idx;
        }
        for (widget_idx, widget) in WIDGET_MARKERS.iter().enumerate() {
            let bit = 1u32 << widget_idx;
            for pattern in widget.patterns {
                let end = Self::insert_pattern(&mut nodes, &classes, stride, pattern.as_bytes());
                nodes[end].widget_out |= bit;
            }
        }

        let transitions = Self::build_transitions(&mut nodes, stride);
        let marker_outputs = nodes.iter().map(|node| node.marker_out).collect();
        let widget_outputs = nodes.iter().map(|node| node.widget_out).collect();
        Self {
            classes,
            stride,
            transitions,
            marker_outputs,
            widget_outputs,
        }
    }

    fn build_alphabet() -> ([u8; 256], usize) {
        let mut classes = [0u8; 256];
        let mut next_class: u8 = 1;
        let mut register_bytes = |bytes: &[u8]| {
            for &byte in bytes {
                let lower = byte.to_ascii_lowercase();
                if classes[usize::from(lower)] == 0 {
                    let cls = next_class;
                    classes[usize::from(lower)] = cls;
                    classes[usize::from(lower.to_ascii_uppercase())] = cls;
                    next_class = next_class.saturating_add(1);
                }
            }
        };

        for marker in BODY_MARKERS {
            register_bytes(marker.text.as_bytes());
        }
        for widget in WIDGET_MARKERS {
            for pattern in widget.patterns {
                register_bytes(pattern.as_bytes());
            }
        }
        (classes, usize::from(next_class))
    }

    fn build_transitions(nodes: &mut [TrieNode], stride: usize) -> Vec<usize> {
        let mut transitions = vec![0usize; nodes.len() * stride];
        let mut queue = VecDeque::new();
        for (cls, target) in transitions.iter_mut().enumerate().take(stride) {
            if let Some(child) = nodes[0].goto[cls] {
                *target = child;
                nodes[child].fail = 0;
                queue.push_back(child);
            }
        }

        while let Some(u) = queue.pop_front() {
            let fail_u = nodes[u].fail;
            nodes[u].marker_out |= nodes[fail_u].marker_out;
            nodes[u].widget_out |= nodes[fail_u].widget_out;
            let row = u * stride;
            let fail_row = fail_u * stride;
            for cls in 0..stride {
                if let Some(v) = nodes[u].goto[cls] {
                    transitions[row + cls] = v;
                    nodes[v].fail = transitions[fail_row + cls];
                    queue.push_back(v);
                } else {
                    transitions[row + cls] = transitions[fail_row + cls];
                }
            }
        }
        transitions
    }

    fn insert_pattern(
        nodes: &mut Vec<TrieNode>,
        classes: &[u8; 256],
        stride: usize,
        pattern: &[u8],
    ) -> usize {
        let mut state = 0usize;
        for &byte in pattern {
            let cls = usize::from(classes[usize::from(byte)]);
            if let Some(next) = nodes[state].goto[cls] {
                state = next;
            } else {
                let next = nodes.len();
                nodes.push(TrieNode::new(stride));
                nodes[state].goto[cls] = Some(next);
                state = next;
            }
        }
        state
    }

    /// Scans `body` in a single pass with zero allocations and returns `(marker_hits, widget_hits)`.
    fn scan(&self, body: &[u8]) -> (u64, u32) {
        let mut state = 0usize;
        let mut marker_hits = 0u64;
        let mut widget_hits = 0u32;
        for &byte in body {
            let cls = usize::from(self.classes[usize::from(byte)]);
            state = self.transitions[state * self.stride + cls];
            marker_hits |= self.marker_outputs[state];
            widget_hits |= self.widget_outputs[state];
        }
        (marker_hits, widget_hits)
    }
}

static BODY_MATCHER: LazyLock<BodyMatcher> = LazyLock::new(BodyMatcher::compile);

/// Evidence collected while inspecting an HTTP response.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChallengeEvidence {
    /// Vendor behind the verdict, or the fronting vendor from passive headers when clear.
    pub vendor: Option<ProtectionVendor>,
    /// Matched body markers, challenge headers, and passive vendor header hints in table order.
    pub markers: Vec<&'static str>,
    /// Embedded CAPTCHA widget observed on the page, whether or not a challenge triggered.
    pub widget: Option<WidgetKind>,
}

/// A challenge-detection verdict paired with the supporting [`ChallengeEvidence`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChallengeDetection {
    /// What the response asks of the client.
    pub kind: ChallengeKind,
    /// Evidence supporting the verdict.
    pub evidence: ChallengeEvidence,
}

/// Borrowed HTTP response fields read by the zero-allocation challenge scanner.
#[derive(Clone, Copy, Debug)]
pub struct ResponseView<'a> {
    /// Requested URL (retained for future URL-based markers without breaking callers).
    pub url: &'a str,
    /// HTTP status code.
    pub status: u16,
    /// Response headers as `(name, value)` pairs; names are matched case-insensitively.
    pub headers: &'a [(String, String)],
    /// Response body text.
    pub body: &'a str,
}

impl<'a> ResponseView<'a> {
    /// Constructs a [`ResponseView`] from borrowed response metadata and body text.
    #[must_use]
    pub const fn new(
        url: &'a str,
        status: u16,
        headers: &'a [(String, String)],
        body: &'a str,
    ) -> Self {
        Self {
            url,
            status,
            headers,
            body,
        }
    }
}

#[derive(Clone, Copy)]
struct Finding {
    kind: ChallengeKind,
    vendor: ProtectionVendor,
}

/// Classifies `view` and returns the full [`ChallengeDetection`] including passive evidence.
///
/// Body scanning inspects at most [`MAX_SCAN_BYTES`] bytes in one allocation-free
/// ASCII case-insensitive DFA pass. A passive vendor header, embedded CAPTCHA widget,
/// or bare `HTTP 403` without an active marker yields [`ChallengeKind::Clear`] with
/// evidence attached. `HTTP 429` without a vendor marker yields
/// [`ChallengeKind::RateLimited`].
#[must_use]
pub fn detect(view: &ResponseView<'_>) -> ChallengeDetection {
    let body = scan_window(view.body).as_bytes();
    let (marker_hits, widget_hits) = BODY_MATCHER.scan(body);
    let widget = WIDGET_MARKERS
        .iter()
        .enumerate()
        .find(|(idx, _)| (widget_hits & (1u32 << idx)) != 0)
        .map(|(_, entry)| entry.widget);
    let mut evidence = ChallengeEvidence {
        widget,
        ..ChallengeEvidence::default()
    };
    let mut strongest: Option<Finding> = None;

    for (idx, marker) in BODY_MARKERS.iter().enumerate() {
        if (marker_hits & (1u64 << idx)) != 0 && marker.gate.allows(view.status) {
            evidence.markers.push(marker.text);
            strongest = Some(stronger(strongest, marker.kind, marker.vendor));
        }
    }
    for marker in HEADER_MARKERS {
        let value = marker.value;
        if header_values(view.headers, marker.name)
            .any(|header| header.trim().eq_ignore_ascii_case(value))
        {
            evidence.markers.push(marker.label);
            strongest = Some(stronger(strongest, marker.kind, marker.vendor));
        }
    }
    let mut hinted = None;
    for hint in HEADER_HINTS {
        let seen = header_values(view.headers, hint.name).any(|header| {
            hint.contains.is_empty()
                || contains_ascii_ignore_case(header.as_bytes(), hint.contains.as_bytes())
        });
        if seen {
            evidence.markers.push(hint.label);
            hinted.get_or_insert(hint.vendor);
        }
    }

    let kind = if let Some(found) = strongest {
        evidence.vendor = Some(found.vendor);
        match found.kind {
            ChallengeKind::JsChallenge | ChallengeKind::Blocked if evidence.widget.is_some() => {
                ChallengeKind::Interactive
            }
            kind => kind,
        }
    } else {
        evidence.vendor = hinted;
        if view.status == RATE_LIMITED_STATUS {
            ChallengeKind::RateLimited {
                retry_after_secs: retry_after(view.headers),
            }
        } else {
            ChallengeKind::Clear
        }
    };
    ChallengeDetection { kind, evidence }
}

/// Detects an active bot-protection challenge or rate limit in `view`.
///
/// Returns `Some(detection)` when the response verdict is anything other than
/// [`ChallengeKind::Clear`], and `None` for normal pages even when passive vendor
/// headers or embedded CAPTCHA widgets are present.
#[must_use]
pub fn detect_response(view: &ResponseView<'_>) -> Option<ChallengeDetection> {
    let detection = detect(view);
    detection.kind.is_challenge().then_some(detection)
}

/// Scans a slice of responses and returns every active challenge or rate-limit detection in order.
#[must_use]
pub fn detect_all_responses(responses: &[ResponseView<'_>]) -> Vec<ChallengeDetection> {
    responses.iter().filter_map(detect_response).collect()
}

/// Returns the cookie name proving that `vendor`'s challenge was passed, if known.
#[must_use]
pub const fn clearance_cookie(vendor: ProtectionVendor) -> Option<&'static str> {
    vendor.clearance_cookie()
}

/// Returns `true` if `haystack` contains `needle` under zero-allocation ASCII
/// case-insensitive matching.
#[must_use]
pub fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    let Some((&first, rest)) = needle.split_first() else {
        return true;
    };
    let Some(last_start) = haystack.len().checked_sub(needle.len()) else {
        return false;
    };
    let first_lower = first.to_ascii_lowercase();
    let first_upper = first.to_ascii_uppercase();
    for (offset, &byte) in haystack[..=last_start].iter().enumerate() {
        if (byte == first_lower || byte == first_upper)
            && haystack[offset + 1..offset + needle.len()].eq_ignore_ascii_case(rest)
        {
            return true;
        }
    }
    false
}

fn scan_window(body: &str) -> &str {
    let mut end = body.len().min(MAX_SCAN_BYTES);
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    &body[..end]
}

fn header_values<'a>(
    headers: &'a [(String, String)],
    name: &'a str,
) -> impl Iterator<Item = &'a str> {
    headers
        .iter()
        .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn retry_after(headers: &[(String, String)]) -> Option<u64> {
    let value = header_values(headers, "retry-after").next()?.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn stronger(so_far: Option<Finding>, kind: ChallengeKind, vendor: ProtectionVendor) -> Finding {
    match so_far {
        Some(current) if current.kind.strength() >= kind.strength() => current,
        _ => Finding { kind, vendor },
    }
}
