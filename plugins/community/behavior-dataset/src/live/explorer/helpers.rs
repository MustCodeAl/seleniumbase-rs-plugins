//! Pure helper functions for live-site target selection, URL scoping, and scenario inference.

use seleniumbase_rs::sb_cdp::human::humanize::Rng;
use seleniumbase_rs_plugin::PageHandle;

use crate::dataset::DEFAULT_TYPING_SAMPLES;
pub(super) use crate::features::usize_to_f64;
use crate::persona::PersonaKind;
use crate::scenario::ScenarioKind;

use super::super::discovery::DISCOVER_SITE_ELEMENTS_JS;
use super::super::types::{DiscoveredElement, ElementRole, SiteActionStep};

const MAX_DISCOVERY_HINT_CHARS: usize = 200;

pub(super) async fn resolve_page_url(page: &dyn PageHandle, fallback: Option<&str>) -> String {
    match page.url().await {
        Ok(url) if !url.trim().is_empty() && url != "about:blank" => url,
        _ => fallback.unwrap_or("about:blank").to_owned(),
    }
}

pub(super) fn discovery_expression(url_hint: &str) -> String {
    let safe_hint: String = url_hint
        .chars()
        .filter(|ch| *ch != '\n' && *ch != '\r' && *ch != '*')
        .take(MAX_DISCOVERY_HINT_CHARS)
        .collect();
    format!("/* __sbrs_discover_site_elements__ url={safe_hint} */\n{DISCOVER_SITE_ELEMENTS_JS}")
}

fn pick_slice<T>(items: &[T], draw: u64) -> Option<&T> {
    let len_u64 = u64::try_from(items.len()).ok().filter(|bound| *bound > 0)?;
    let idx = usize::try_from(draw % len_u64).unwrap_or(0);
    items.get(idx)
}

pub(super) fn pick_persona_kind(personas: &[PersonaKind], seed: u64) -> PersonaKind {
    let pool = if personas.is_empty() {
        &PersonaKind::ALL[..]
    } else {
        personas
    };
    pick_slice(pool, seed)
        .copied()
        .unwrap_or(PersonaKind::ALL[0])
}

pub(super) fn pick_element<'a>(
    elements: &'a [DiscoveredElement],
    role: ElementRole,
    rng: &mut Rng,
) -> Option<&'a DiscoveredElement> {
    let matching: Vec<&DiscoveredElement> = elements.iter().filter(|el| el.role == role).collect();
    pick_slice(&matching, rng.next_u64()).copied()
}

pub(super) fn pick_typing_phrase(samples: &[String], rng: &mut Rng) -> String {
    let non_empty: Vec<&str> = samples
        .iter()
        .map(String::as_str)
        .filter(|sample| !sample.trim().is_empty())
        .collect();
    pick_slice(&non_empty, rng.next_u64())
        .copied()
        .unwrap_or_else(|| *rng.pick(&DEFAULT_TYPING_SAMPLES))
        .to_owned()
}

pub(super) fn record_selector(selectors: &mut Vec<String>, selector: &str) {
    if !selectors.iter().any(|existing| existing == selector) {
        selectors.push(selector.to_owned());
    }
}

pub(super) fn infer_journey_scenario(steps: &[SiteActionStep]) -> ScenarioKind {
    let has_type = steps.iter().any(|step| step.action_kind == "type");
    let has_scroll = steps.iter().any(|step| step.action_kind == "scroll");
    let has_nav_or_click = steps
        .iter()
        .any(|step| step.action_kind == "navigate" || step.action_kind == "click");

    if has_type && (has_scroll || has_nav_or_click) {
        ScenarioKind::SearchAndBrowse
    } else if has_type {
        ScenarioKind::FormEntry
    } else if has_scroll {
        ScenarioKind::ArticleReadingScroll
    } else {
        ScenarioKind::TargetApproachClick
    }
}

pub(super) fn url_origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && scheme_lower != "https" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host)
        .to_ascii_lowercase();
    if host_port.is_empty() {
        return None;
    }
    Some(format!("{scheme_lower}://{host_port}"))
}
