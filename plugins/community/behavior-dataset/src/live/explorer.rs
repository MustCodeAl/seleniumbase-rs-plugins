//! Multi-step live-site exploration planner and journey telemetry compiler.

#[cfg(feature = "plugin")]
use seleniumbase_rs::sb_cdp::human::humanize::Rng;
#[cfg(feature = "plugin")]
use seleniumbase_rs_plugin::{Engine, PageHandle, PluginError, Result as PluginResult};
use serde_json::Value;

use crate::dataset::DatasetConfig;
#[cfg(feature = "plugin")]
use crate::dataset::{DEFAULT_TYPING_SAMPLES, build_live_sample};
use crate::error::Result;
#[cfg(feature = "plugin")]
use crate::event::TimelineBuilder;
#[cfg(feature = "plugin")]
use crate::persona::{PersonaKind, PersonaProfile};
#[cfg(feature = "plugin")]
use crate::scenario::{PointerAction, ScenarioKind, ScenarioOutput};

#[cfg(feature = "plugin")]
use super::discovery::DISCOVER_SITE_ELEMENTS_JS;
use super::discovery::parse_page_discovery;
#[cfg(feature = "plugin")]
use super::dispatch::{dispatch_pointer_approach, dispatch_scroll_burst, dispatch_typing_sequence};
use super::types::DiscoveredElement;
#[cfg(feature = "plugin")]
use super::types::{ElementRole, SiteActionStep, SiteExplorationReport, SiteVisitSummary};

/// Planner and executor that drives realistic, non-destructive multi-step user journeys
/// across live pages while recording kinematic [`DatasetSample`](crate::DatasetSample) telemetry.
#[derive(Debug, Clone)]
pub struct SiteExplorer {
    config: DatasetConfig,
}

impl SiteExplorer {
    /// Creates a validated [`SiteExplorer`] from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`DatasetError::InvalidConfig`](crate::DatasetError::InvalidConfig) if `config` fails validation.
    pub fn new(config: DatasetConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Configuration governing step limits, origin scope, and input dispatch.
    #[must_use]
    pub const fn config(&self) -> &DatasetConfig {
        &self.config
    }

    /// Parses raw JSON returned by [`DISCOVER_SITE_ELEMENTS_JS`], applying defense-in-depth
    /// safety filtering to exclude password, file, payment, and destructive controls.
    #[must_use]
    pub fn parse_discovery(fallback_url: &str, value: &Value) -> Vec<DiscoveredElement> {
        parse_page_discovery(fallback_url, value).elements
    }

    /// Inspects `page`, plans a seeded multi-step persona journey across up to
    /// `config.max_pages` pages and `config.max_steps` steps, dispatches live inputs
    /// when enabled, and compiles a [`SiteExplorationReport`].
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if page evaluation, navigation, or capability checks fail.
    #[cfg(feature = "plugin")]
    pub async fn explore_page(&self, page: &dyn PageHandle) -> PluginResult<SiteExplorationReport> {
        let seed = self.config.base_seed;
        let persona_kind = if self.config.personas.is_empty() {
            let idx = usize::try_from(seed % (PersonaKind::ALL.len() as u64)).unwrap_or(0);
            PersonaKind::ALL[idx]
        } else {
            let idx = usize::try_from(seed % (self.config.personas.len() as u64)).unwrap_or(0);
            self.config.personas[idx]
        };

        let profile = PersonaProfile::sample(persona_kind, seed);
        let mut humanizer = profile
            .humanizer()
            .map_err(|e| PluginError::config_source("behavior-dataset", e))?;
        let mut rng = Rng::new(seed ^ 0xA5A5_5A5A_F0F0_0F0F);

        let max_steps = self.config.max_steps.max(1);
        let max_pages = self.config.max_pages.max(1);

        let mut timeline = TimelineBuilder::new();
        let mut target_widths: Vec<f64> = Vec::new();
        let mut expected_texts: Vec<String> = Vec::new();
        let mut visited_urls: Vec<String> = Vec::new();
        let mut visits: Vec<SiteVisitSummary> = Vec::new();
        let mut steps: Vec<SiteActionStep> = Vec::new();
        let mut action_path: Vec<String> = Vec::new();
        let mut target_selectors: Vec<String> = Vec::new();

        let mut cdp_supported = page.engine() == Engine::Cdp;
        let mut cdp_input_dispatched = false;
        let mut anchored = false;

        let initial_url = resolve_page_url(page, self.config.url.as_deref()).await;
        let start_origin = url_origin(&initial_url);

        for _page_idx in 0..max_pages {
            if steps.len() >= max_steps {
                break;
            }

            let current_hint =
                resolve_page_url(page, visited_urls.last().map(String::as_str)).await;
            let eval_expr = discovery_expression(&current_hint);
            let raw_dom = page.evaluate(&eval_expr).await?;
            let discovery = parse_page_discovery(&current_hint, &raw_dom);
            let page_url = discovery.url.clone();

            if !visited_urls.iter().any(|u| u == &page_url) {
                visited_urls.push(page_url.clone());
            }

            if !anchored {
                let start_pt =
                    humanizer.resting_point(discovery.viewport_width, discovery.viewport_height);
                timeline.anchor_at(start_pt);
                anchored = true;
            }

            let mut page_actions = 0usize;
            let mut navigated_next: Option<String> = None;

            // 1. Word-count-proportional reading pause on a visible readable block.
            if steps.len() < max_steps
                && let Some(readable) =
                    pick_element(&discovery.elements, ElementRole::ReadableBlock, &mut rng)
            {
                let (ev_before, t_before) = (timeline.event_count(), timeline.timestamp_ms());
                #[allow(clippy::cast_precision_loss)]
                let words = (readable.word_count.max(6) as f64).min(120.0);
                let wpm = profile.reading_wpm.max(45.0);
                let dwell_ms =
                    ((words / wpm) * 60_000.0 * rng.range(0.75, 1.25)).clamp(240.0, 4200.0);
                timeline.push_pause(dwell_ms);

                record_selector(&mut target_selectors, &readable.selector);
                action_path.push(format!("read:{}", readable.selector));
                steps.push(SiteActionStep {
                    step_index: steps.len(),
                    page_url: page_url.clone(),
                    action_kind: "read".to_owned(),
                    target_selector: Some(readable.selector.clone()),
                    target_role: Some(ElementRole::ReadableBlock),
                    typed_text: None,
                    scroll_dy: None,
                    navigated_to: None,
                    used_cdp_input: false,
                    event_count: timeline.event_count().saturating_sub(ev_before),
                    duration_ms: timeline.timestamp_ms() - t_before,
                });
                page_actions += 1;
            }

            // 2. Hover inspection over an interactive control, button, or link.
            if steps.len() < max_steps
                && let Some(hover_el) = discovery.elements.iter().find(|el| {
                    matches!(
                        el.role,
                        ElementRole::InteractiveControl | ElementRole::Button | ElementRole::Link
                    )
                })
            {
                let (ev_before, t_before) = (timeline.event_count(), timeline.timestamp_ms());
                let used_cdp = dispatch_pointer_approach(
                    page,
                    &mut humanizer,
                    &profile,
                    &mut rng,
                    &mut timeline,
                    &mut target_widths,
                    hover_el,
                    PointerAction::HoverOnly,
                    self.config.dispatch_live_inputs,
                    &mut cdp_supported,
                )
                .await?;
                cdp_input_dispatched |= used_cdp;
                timeline.push_pause(rng.range(90.0, 260.0) * profile.dwell_scale);

                record_selector(&mut target_selectors, &hover_el.selector);
                action_path.push(format!("hover:{}", hover_el.selector));
                steps.push(SiteActionStep {
                    step_index: steps.len(),
                    page_url: page_url.clone(),
                    action_kind: "hover".to_owned(),
                    target_selector: Some(hover_el.selector.clone()),
                    target_role: Some(hover_el.role),
                    typed_text: None,
                    scroll_dy: None,
                    navigated_to: None,
                    used_cdp_input: used_cdp,
                    event_count: timeline.event_count().saturating_sub(ev_before),
                    duration_ms: timeline.timestamp_ms() - t_before,
                });
                page_actions += 1;
            }

            // 3. Focus and type a benign phrase into a discovered text/search input.
            if steps.len() < max_steps
                && let Some(input_el) =
                    pick_element(&discovery.elements, ElementRole::TextInput, &mut rng)
            {
                let (ev_before, t_before) = (timeline.event_count(), timeline.timestamp_ms());
                let click_cdp = dispatch_pointer_approach(
                    page,
                    &mut humanizer,
                    &profile,
                    &mut rng,
                    &mut timeline,
                    &mut target_widths,
                    input_el,
                    PointerAction::Click,
                    self.config.dispatch_live_inputs,
                    &mut cdp_supported,
                )
                .await?;

                let phrase = pick_typing_phrase(&self.config.typing_samples, &mut rng);
                expected_texts.push(phrase.clone());
                let type_cdp = dispatch_typing_sequence(
                    page,
                    &mut humanizer,
                    &profile,
                    &mut rng,
                    &mut timeline,
                    &input_el.selector,
                    &phrase,
                    self.config.dispatch_live_inputs,
                    &mut cdp_supported,
                )
                .await?;
                let used_cdp = click_cdp || type_cdp;
                cdp_input_dispatched |= used_cdp;

                record_selector(&mut target_selectors, &input_el.selector);
                action_path.push(format!("type:{}", input_el.selector));
                steps.push(SiteActionStep {
                    step_index: steps.len(),
                    page_url: page_url.clone(),
                    action_kind: "type".to_owned(),
                    target_selector: Some(input_el.selector.clone()),
                    target_role: Some(ElementRole::TextInput),
                    typed_text: Some(phrase),
                    scroll_dy: None,
                    navigated_to: None,
                    used_cdp_input: used_cdp,
                    event_count: timeline.event_count().saturating_sub(ev_before),
                    duration_ms: timeline.timestamp_ms() - t_before,
                });
                page_actions += 1;
            }

            // 4. Smooth scroll burst when scrollable content exists beyond the viewport.
            if steps.len() < max_steps && discovery.scroll_height > discovery.viewport_height + 24.0
            {
                let (ev_before, t_before) = (timeline.event_count(), timeline.timestamp_ms());
                let max_scrollable =
                    (discovery.scroll_height - discovery.viewport_height).min(720.0);
                let dy = rng.range(160.0, max_scrollable.max(180.0));
                let used_cdp = dispatch_scroll_burst(
                    page,
                    &mut humanizer,
                    &profile,
                    &mut timeline,
                    dy,
                    self.config.dispatch_live_inputs,
                    &mut cdp_supported,
                )
                .await?;
                cdp_input_dispatched |= used_cdp;

                action_path.push(format!("scroll:{dy:.0}"));
                steps.push(SiteActionStep {
                    step_index: steps.len(),
                    page_url: page_url.clone(),
                    action_kind: "scroll".to_owned(),
                    target_selector: None,
                    target_role: None,
                    typed_text: None,
                    scroll_dy: Some(dy),
                    navigated_to: None,
                    used_cdp_input: used_cdp,
                    event_count: timeline.event_count().saturating_sub(ev_before),
                    duration_ms: timeline.timestamp_ms() - t_before,
                });
                page_actions += 1;
            }

            // 5. Click a non-destructive UI button or interactive control if steps remain.
            if steps.len() < max_steps
                && let Some(btn_el) = discovery.elements.iter().find(|el| {
                    matches!(
                        el.role,
                        ElementRole::Button | ElementRole::InteractiveControl
                    )
                })
            {
                let (ev_before, t_before) = (timeline.event_count(), timeline.timestamp_ms());
                let used_cdp = dispatch_pointer_approach(
                    page,
                    &mut humanizer,
                    &profile,
                    &mut rng,
                    &mut timeline,
                    &mut target_widths,
                    btn_el,
                    PointerAction::Click,
                    self.config.dispatch_live_inputs,
                    &mut cdp_supported,
                )
                .await?;
                cdp_input_dispatched |= used_cdp;

                record_selector(&mut target_selectors, &btn_el.selector);
                action_path.push(format!("click:{}", btn_el.selector));
                steps.push(SiteActionStep {
                    step_index: steps.len(),
                    page_url: page_url.clone(),
                    action_kind: "click".to_owned(),
                    target_selector: Some(btn_el.selector.clone()),
                    target_role: Some(btn_el.role),
                    typed_text: None,
                    scroll_dy: None,
                    navigated_to: None,
                    used_cdp_input: used_cdp,
                    event_count: timeline.event_count().saturating_sub(ev_before),
                    duration_ms: timeline.timestamp_ms() - t_before,
                });
                page_actions += 1;
            }

            // 6. Follow an unvisited link if page and step budgets allow.
            if steps.len() < max_steps && visits.len() + 1 < max_pages {
                let candidate_link = discovery.elements.iter().find(|el| {
                    if el.role != ElementRole::Link {
                        return false;
                    }
                    let Some(href) = el.href.as_deref() else {
                        return false;
                    };
                    if visited_urls.iter().any(|visited| visited == href) {
                        return false;
                    }
                    if self.config.same_origin_only {
                        let same_by_origin = match (&start_origin, url_origin(href)) {
                            (Some(a), Some(b)) => *a == b,
                            _ => el.same_origin,
                        };
                        return el.same_origin && same_by_origin;
                    }
                    true
                });

                if let Some(link_el) = candidate_link
                    && let Some(href) = link_el.href.clone()
                {
                    let (ev_before, t_before) = (timeline.event_count(), timeline.timestamp_ms());
                    let used_cdp = dispatch_pointer_approach(
                        page,
                        &mut humanizer,
                        &profile,
                        &mut rng,
                        &mut timeline,
                        &mut target_widths,
                        link_el,
                        PointerAction::Click,
                        self.config.dispatch_live_inputs,
                        &mut cdp_supported,
                    )
                    .await?;
                    cdp_input_dispatched |= used_cdp;

                    page.navigate(&href).await?;
                    timeline.push_pause(rng.range(180.0, 480.0) * profile.reaction_scale);

                    record_selector(&mut target_selectors, &link_el.selector);
                    action_path.push(format!("navigate:{href}"));
                    steps.push(SiteActionStep {
                        step_index: steps.len(),
                        page_url: page_url.clone(),
                        action_kind: "navigate".to_owned(),
                        target_selector: Some(link_el.selector.clone()),
                        target_role: Some(ElementRole::Link),
                        typed_text: None,
                        scroll_dy: None,
                        navigated_to: Some(href.clone()),
                        used_cdp_input: used_cdp,
                        event_count: timeline.event_count().saturating_sub(ev_before),
                        duration_ms: timeline.timestamp_ms() - t_before,
                    });
                    page_actions += 1;
                    navigated_next = Some(href);
                }
            }

            visits.push(SiteVisitSummary {
                url: page_url,
                title: discovery.title,
                viewport_width: discovery.viewport_width,
                viewport_height: discovery.viewport_height,
                scroll_height: discovery.scroll_height,
                discovered_elements: discovery.elements.len(),
                actions_taken: page_actions,
            });

            if navigated_next.is_none() {
                break;
            }
        }

        let start_url = visited_urls.first().cloned().unwrap_or(initial_url);
        let scenario = infer_journey_scenario(&steps);
        let total_duration_ms = timeline.timestamp_ms();
        let output = ScenarioOutput {
            events: timeline.finish(),
            stroke_target_widths: target_widths,
            expected_texts,
            total_duration_ms,
        };

        let sample = build_live_sample(
            format!("live_{seed:08x}_human"),
            profile,
            scenario,
            seed,
            output,
            Some(start_url.clone()),
            action_path.clone(),
            target_selectors.clone(),
        );

        Ok(SiteExplorationReport {
            seed,
            persona: persona_kind,
            start_url,
            visited_urls,
            visits,
            steps,
            action_path,
            target_selectors,
            cdp_input_dispatched,
            sample,
        })
    }
}

#[cfg(feature = "plugin")]
async fn resolve_page_url(page: &dyn PageHandle, fallback: Option<&str>) -> String {
    match page.url().await {
        Ok(url) if !url.trim().is_empty() && url != "about:blank" => url,
        _ => fallback.unwrap_or("about:blank").to_owned(),
    }
}

#[cfg(feature = "plugin")]
fn discovery_expression(url_hint: &str) -> String {
    let safe_hint: String = url_hint
        .chars()
        .filter(|ch| *ch != '\n' && *ch != '\r' && *ch != '*')
        .take(200)
        .collect();
    format!("/* __sbrs_discover_site_elements__ url={safe_hint} */\n{DISCOVER_SITE_ELEMENTS_JS}")
}

#[cfg(feature = "plugin")]
fn pick_element<'a>(
    elements: &'a [DiscoveredElement],
    role: ElementRole,
    rng: &mut Rng,
) -> Option<&'a DiscoveredElement> {
    let matching: Vec<&DiscoveredElement> = elements.iter().filter(|e| e.role == role).collect();
    if matching.is_empty() {
        None
    } else {
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let idx = (rng.range(0.0, matching.len() as f64) as usize).min(matching.len() - 1);
        Some(matching[idx])
    }
}

#[cfg(feature = "plugin")]
fn pick_typing_phrase(samples: &[String], rng: &mut Rng) -> String {
    let non_empty: Vec<&str> = samples
        .iter()
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .collect();
    if non_empty.is_empty() {
        (*rng.pick(&DEFAULT_TYPING_SAMPLES)).to_owned()
    } else {
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let idx = (rng.range(0.0, non_empty.len() as f64) as usize).min(non_empty.len() - 1);
        non_empty[idx].to_owned()
    }
}

#[cfg(feature = "plugin")]
fn record_selector(selectors: &mut Vec<String>, selector: &str) {
    if !selectors.iter().any(|existing| existing == selector) {
        selectors.push(selector.to_owned());
    }
}

#[cfg(feature = "plugin")]
fn infer_journey_scenario(steps: &[SiteActionStep]) -> ScenarioKind {
    let has_type = steps.iter().any(|s| s.action_kind == "type");
    let has_scroll = steps.iter().any(|s| s.action_kind == "scroll");
    let has_nav_or_click = steps
        .iter()
        .any(|s| s.action_kind == "navigate" || s.action_kind == "click");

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

#[cfg(feature = "plugin")]
fn url_origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && scheme_lower != "https" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, h)| h)
        .to_ascii_lowercase();
    if host_port.is_empty() {
        return None;
    }
    Some(format!("{scheme_lower}://{host_port}"))
}
