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
use super::types::{
    ElementRole, ParsedPageDiscovery, SiteActionStep, SiteExplorationReport, SiteVisitSummary,
};

#[cfg(feature = "plugin")]
const EXPLORER_RNG_XOR_SALT: u64 = 0xA5A5_5A5A_F0F0_0F0F;
#[cfg(feature = "plugin")]
const MIN_READING_WORDS: usize = 6;
#[cfg(feature = "plugin")]
const MAX_READING_WORDS: f64 = 120.0;
#[cfg(feature = "plugin")]
const MIN_READING_WPM: f64 = 45.0;
#[cfg(feature = "plugin")]
const MS_PER_MINUTE: f64 = 60_000.0;
#[cfg(feature = "plugin")]
const READING_JITTER_MIN: f64 = 0.75;
#[cfg(feature = "plugin")]
const READING_JITTER_MAX: f64 = 1.25;
#[cfg(feature = "plugin")]
const READING_DWELL_MIN_MS: f64 = 240.0;
#[cfg(feature = "plugin")]
const READING_DWELL_MAX_MS: f64 = 4_200.0;
#[cfg(feature = "plugin")]
const HOVER_DWELL_MIN_MS: f64 = 90.0;
#[cfg(feature = "plugin")]
const HOVER_DWELL_MAX_MS: f64 = 260.0;
#[cfg(feature = "plugin")]
const MIN_SCROLL_OVERFLOW_PX: f64 = 24.0;
#[cfg(feature = "plugin")]
const MAX_SCROLL_BURST_PX: f64 = 720.0;
#[cfg(feature = "plugin")]
const MIN_SCROLL_BURST_PX: f64 = 160.0;
#[cfg(feature = "plugin")]
const MIN_SCROLL_UPPER_BOUND_PX: f64 = 180.0;
#[cfg(feature = "plugin")]
const POST_NAV_PAUSE_MIN_MS: f64 = 180.0;
#[cfg(feature = "plugin")]
const POST_NAV_PAUSE_MAX_MS: f64 = 480.0;
#[cfg(feature = "plugin")]
const MAX_DISCOVERY_HINT_CHARS: usize = 200;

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
        let humanizer = profile
            .humanizer()
            .map_err(|err| PluginError::config_source("behavior-dataset", err))?;

        let mut session = ExplorationSession {
            config: &self.config,
            profile,
            humanizer,
            rng: Rng::new(seed ^ EXPLORER_RNG_XOR_SALT),
            max_steps: self.config.max_steps.max(1),
            max_pages: self.config.max_pages.max(1),
            timeline: TimelineBuilder::new(),
            target_widths: Vec::new(),
            expected_texts: Vec::new(),
            visited_urls: Vec::new(),
            visits: Vec::new(),
            steps: Vec::new(),
            action_path: Vec::new(),
            target_selectors: Vec::new(),
            cdp_supported: page.engine() == Engine::Cdp,
            cdp_input_dispatched: false,
            anchored: false,
        };

        let initial_url = resolve_page_url(page, self.config.url.as_deref()).await;
        let start_origin = url_origin(&initial_url);

        for _page_idx in 0..session.max_pages {
            if session.steps.len() >= session.max_steps {
                break;
            }

            let current_hint =
                resolve_page_url(page, session.visited_urls.last().map(String::as_str)).await;
            let eval_expr = discovery_expression(&current_hint);
            let raw_dom = page.evaluate(&eval_expr).await?;
            let discovery = parse_page_discovery(&current_hint, &raw_dom);
            let page_url = discovery.url.clone();

            if !session.visited_urls.iter().any(|url| url == &page_url) {
                session.visited_urls.push(page_url.clone());
            }

            if !session.anchored {
                let start_pt = session
                    .humanizer
                    .resting_point(discovery.viewport_width, discovery.viewport_height);
                session.timeline.anchor_at(start_pt);
                session.anchored = true;
            }

            let mut page_actions = 0usize;
            page_actions += session.perform_reading_pause(&discovery, &page_url);
            page_actions += session
                .perform_hover_inspection(page, &discovery, &page_url)
                .await?;
            page_actions += session
                .perform_text_input(page, &discovery, &page_url)
                .await?;
            page_actions += session
                .perform_scroll_burst(page, &discovery, &page_url)
                .await?;
            page_actions += session
                .perform_button_click(page, &discovery, &page_url)
                .await?;
            let navigated_next = session
                .perform_link_navigation(page, &discovery, &page_url, start_origin.as_deref())
                .await?;
            if navigated_next.is_some() {
                page_actions += 1;
            }

            session.visits.push(SiteVisitSummary {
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

        let start_url = session.visited_urls.first().cloned().unwrap_or(initial_url);
        let scenario = infer_journey_scenario(&session.steps);
        let total_duration_ms = session.timeline.timestamp_ms();
        let output = ScenarioOutput {
            events: session.timeline.finish(),
            stroke_target_widths: session.target_widths,
            expected_texts: session.expected_texts,
            total_duration_ms,
        };

        let sample = build_live_sample(
            format!("live_{seed:08x}_human"),
            session.profile,
            scenario,
            seed,
            output,
            Some(start_url.clone()),
            session.action_path.clone(),
            session.target_selectors.clone(),
        );

        Ok(SiteExplorationReport {
            seed,
            persona: persona_kind,
            start_url,
            visited_urls: session.visited_urls,
            visits: session.visits,
            steps: session.steps,
            action_path: session.action_path,
            target_selectors: session.target_selectors,
            cdp_input_dispatched: session.cdp_input_dispatched,
            sample,
        })
    }
}

#[cfg(feature = "plugin")]
struct ExplorationSession<'a> {
    config: &'a DatasetConfig,
    profile: PersonaProfile,
    humanizer: seleniumbase_rs::sb_cdp::human::Humanizer,
    rng: Rng,
    max_steps: usize,
    max_pages: usize,
    timeline: TimelineBuilder,
    target_widths: Vec<f64>,
    expected_texts: Vec<String>,
    visited_urls: Vec<String>,
    visits: Vec<SiteVisitSummary>,
    steps: Vec<SiteActionStep>,
    action_path: Vec<String>,
    target_selectors: Vec<String>,
    cdp_supported: bool,
    cdp_input_dispatched: bool,
    anchored: bool,
}

#[cfg(feature = "plugin")]
impl ExplorationSession<'_> {
    fn perform_reading_pause(&mut self, discovery: &ParsedPageDiscovery, page_url: &str) -> usize {
        if self.steps.len() >= self.max_steps {
            return 0;
        }
        let Some(readable) = pick_element(
            &discovery.elements,
            ElementRole::ReadableBlock,
            &mut self.rng,
        ) else {
            return 0;
        };

        let (ev_before, t_before) = (self.timeline.event_count(), self.timeline.timestamp_ms());
        #[allow(clippy::cast_precision_loss)]
        let words = (readable.word_count.max(MIN_READING_WORDS) as f64).min(MAX_READING_WORDS);
        let wpm = self.profile.reading_wpm.max(MIN_READING_WPM);
        let dwell_ms = ((words / wpm)
            * MS_PER_MINUTE
            * self.rng.range(READING_JITTER_MIN, READING_JITTER_MAX))
        .clamp(READING_DWELL_MIN_MS, READING_DWELL_MAX_MS);
        self.timeline.push_pause(dwell_ms);

        record_selector(&mut self.target_selectors, &readable.selector);
        self.action_path.push(format!("read:{}", readable.selector));
        self.steps.push(SiteActionStep {
            step_index: self.steps.len(),
            page_url: page_url.to_owned(),
            action_kind: "read".to_owned(),
            target_selector: Some(readable.selector.clone()),
            target_role: Some(ElementRole::ReadableBlock),
            typed_text: None,
            scroll_dy: None,
            navigated_to: None,
            used_cdp_input: false,
            event_count: self.timeline.event_count().saturating_sub(ev_before),
            duration_ms: self.timeline.timestamp_ms() - t_before,
        });
        1
    }

    async fn perform_hover_inspection(
        &mut self,
        page: &dyn PageHandle,
        discovery: &ParsedPageDiscovery,
        page_url: &str,
    ) -> PluginResult<usize> {
        if self.steps.len() >= self.max_steps {
            return Ok(0);
        }
        let Some(hover_el) = discovery.elements.iter().find(|el| {
            matches!(
                el.role,
                ElementRole::InteractiveControl | ElementRole::Button | ElementRole::Link
            )
        }) else {
            return Ok(0);
        };

        let (ev_before, t_before) = (self.timeline.event_count(), self.timeline.timestamp_ms());
        let used_cdp = dispatch_pointer_approach(
            page,
            &mut self.humanizer,
            &self.profile,
            &mut self.rng,
            &mut self.timeline,
            &mut self.target_widths,
            hover_el,
            PointerAction::HoverOnly,
            self.config.dispatch_live_inputs,
            &mut self.cdp_supported,
        )
        .await?;
        self.cdp_input_dispatched |= used_cdp;
        self.timeline.push_pause(
            self.rng.range(HOVER_DWELL_MIN_MS, HOVER_DWELL_MAX_MS) * self.profile.dwell_scale,
        );

        record_selector(&mut self.target_selectors, &hover_el.selector);
        self.action_path
            .push(format!("hover:{}", hover_el.selector));
        self.steps.push(SiteActionStep {
            step_index: self.steps.len(),
            page_url: page_url.to_owned(),
            action_kind: "hover".to_owned(),
            target_selector: Some(hover_el.selector.clone()),
            target_role: Some(hover_el.role),
            typed_text: None,
            scroll_dy: None,
            navigated_to: None,
            used_cdp_input: used_cdp,
            event_count: self.timeline.event_count().saturating_sub(ev_before),
            duration_ms: self.timeline.timestamp_ms() - t_before,
        });
        Ok(1)
    }

    async fn perform_text_input(
        &mut self,
        page: &dyn PageHandle,
        discovery: &ParsedPageDiscovery,
        page_url: &str,
    ) -> PluginResult<usize> {
        if self.steps.len() >= self.max_steps {
            return Ok(0);
        }
        let Some(input_el) =
            pick_element(&discovery.elements, ElementRole::TextInput, &mut self.rng)
        else {
            return Ok(0);
        };

        let (ev_before, t_before) = (self.timeline.event_count(), self.timeline.timestamp_ms());
        let click_cdp = dispatch_pointer_approach(
            page,
            &mut self.humanizer,
            &self.profile,
            &mut self.rng,
            &mut self.timeline,
            &mut self.target_widths,
            input_el,
            PointerAction::Click,
            self.config.dispatch_live_inputs,
            &mut self.cdp_supported,
        )
        .await?;

        let phrase = pick_typing_phrase(&self.config.typing_samples, &mut self.rng);
        self.expected_texts.push(phrase.clone());
        let type_cdp = dispatch_typing_sequence(
            page,
            &mut self.humanizer,
            &self.profile,
            &mut self.rng,
            &mut self.timeline,
            &input_el.selector,
            &phrase,
            self.config.dispatch_live_inputs,
            &mut self.cdp_supported,
        )
        .await?;
        let used_cdp = click_cdp || type_cdp;
        self.cdp_input_dispatched |= used_cdp;

        record_selector(&mut self.target_selectors, &input_el.selector);
        self.action_path.push(format!("type:{}", input_el.selector));
        self.steps.push(SiteActionStep {
            step_index: self.steps.len(),
            page_url: page_url.to_owned(),
            action_kind: "type".to_owned(),
            target_selector: Some(input_el.selector.clone()),
            target_role: Some(ElementRole::TextInput),
            typed_text: Some(phrase),
            scroll_dy: None,
            navigated_to: None,
            used_cdp_input: used_cdp,
            event_count: self.timeline.event_count().saturating_sub(ev_before),
            duration_ms: self.timeline.timestamp_ms() - t_before,
        });
        Ok(1)
    }

    async fn perform_scroll_burst(
        &mut self,
        page: &dyn PageHandle,
        discovery: &ParsedPageDiscovery,
        page_url: &str,
    ) -> PluginResult<usize> {
        if self.steps.len() >= self.max_steps
            || discovery.scroll_height <= discovery.viewport_height + MIN_SCROLL_OVERFLOW_PX
        {
            return Ok(0);
        }

        let (ev_before, t_before) = (self.timeline.event_count(), self.timeline.timestamp_ms());
        let max_scrollable =
            (discovery.scroll_height - discovery.viewport_height).min(MAX_SCROLL_BURST_PX);
        let dy = self.rng.range(
            MIN_SCROLL_BURST_PX,
            max_scrollable.max(MIN_SCROLL_UPPER_BOUND_PX),
        );
        let used_cdp = dispatch_scroll_burst(
            page,
            &mut self.humanizer,
            &self.profile,
            &mut self.timeline,
            dy,
            self.config.dispatch_live_inputs,
            &mut self.cdp_supported,
        )
        .await?;
        self.cdp_input_dispatched |= used_cdp;

        self.action_path.push(format!("scroll:{dy:.0}"));
        self.steps.push(SiteActionStep {
            step_index: self.steps.len(),
            page_url: page_url.to_owned(),
            action_kind: "scroll".to_owned(),
            target_selector: None,
            target_role: None,
            typed_text: None,
            scroll_dy: Some(dy),
            navigated_to: None,
            used_cdp_input: used_cdp,
            event_count: self.timeline.event_count().saturating_sub(ev_before),
            duration_ms: self.timeline.timestamp_ms() - t_before,
        });
        Ok(1)
    }

    async fn perform_button_click(
        &mut self,
        page: &dyn PageHandle,
        discovery: &ParsedPageDiscovery,
        page_url: &str,
    ) -> PluginResult<usize> {
        if self.steps.len() >= self.max_steps {
            return Ok(0);
        }
        let Some(btn_el) = discovery.elements.iter().find(|el| {
            matches!(
                el.role,
                ElementRole::Button | ElementRole::InteractiveControl
            )
        }) else {
            return Ok(0);
        };

        let (ev_before, t_before) = (self.timeline.event_count(), self.timeline.timestamp_ms());
        let used_cdp = dispatch_pointer_approach(
            page,
            &mut self.humanizer,
            &self.profile,
            &mut self.rng,
            &mut self.timeline,
            &mut self.target_widths,
            btn_el,
            PointerAction::Click,
            self.config.dispatch_live_inputs,
            &mut self.cdp_supported,
        )
        .await?;
        self.cdp_input_dispatched |= used_cdp;

        record_selector(&mut self.target_selectors, &btn_el.selector);
        self.action_path.push(format!("click:{}", btn_el.selector));
        self.steps.push(SiteActionStep {
            step_index: self.steps.len(),
            page_url: page_url.to_owned(),
            action_kind: "click".to_owned(),
            target_selector: Some(btn_el.selector.clone()),
            target_role: Some(btn_el.role),
            typed_text: None,
            scroll_dy: None,
            navigated_to: None,
            used_cdp_input: used_cdp,
            event_count: self.timeline.event_count().saturating_sub(ev_before),
            duration_ms: self.timeline.timestamp_ms() - t_before,
        });
        Ok(1)
    }

    async fn perform_link_navigation(
        &mut self,
        page: &dyn PageHandle,
        discovery: &ParsedPageDiscovery,
        page_url: &str,
        start_origin: Option<&str>,
    ) -> PluginResult<Option<String>> {
        if self.steps.len() >= self.max_steps || self.visits.len() + 1 >= self.max_pages {
            return Ok(None);
        }

        let candidate_link = discovery.elements.iter().find(|el| {
            if el.role != ElementRole::Link {
                return false;
            }
            let Some(href) = el.href.as_deref() else {
                return false;
            };
            if self.visited_urls.iter().any(|visited| visited == href) {
                return false;
            }
            if self.config.same_origin_only {
                let same_by_origin = match (start_origin, url_origin(href)) {
                    (Some(origin_a), Some(origin_b)) => origin_a == origin_b,
                    _ => el.same_origin,
                };
                return el.same_origin && same_by_origin;
            }
            true
        });

        let Some(link_el) = candidate_link else {
            return Ok(None);
        };
        let Some(href) = link_el.href.clone() else {
            return Ok(None);
        };

        let (ev_before, t_before) = (self.timeline.event_count(), self.timeline.timestamp_ms());
        let used_cdp = dispatch_pointer_approach(
            page,
            &mut self.humanizer,
            &self.profile,
            &mut self.rng,
            &mut self.timeline,
            &mut self.target_widths,
            link_el,
            PointerAction::Click,
            self.config.dispatch_live_inputs,
            &mut self.cdp_supported,
        )
        .await?;
        self.cdp_input_dispatched |= used_cdp;

        page.navigate(&href).await?;
        self.timeline.push_pause(
            self.rng.range(POST_NAV_PAUSE_MIN_MS, POST_NAV_PAUSE_MAX_MS)
                * self.profile.reaction_scale,
        );

        record_selector(&mut self.target_selectors, &link_el.selector);
        self.action_path.push(format!("navigate:{href}"));
        self.steps.push(SiteActionStep {
            step_index: self.steps.len(),
            page_url: page_url.to_owned(),
            action_kind: "navigate".to_owned(),
            target_selector: Some(link_el.selector.clone()),
            target_role: Some(ElementRole::Link),
            typed_text: None,
            scroll_dy: None,
            navigated_to: Some(href.clone()),
            used_cdp_input: used_cdp,
            event_count: self.timeline.event_count().saturating_sub(ev_before),
            duration_ms: self.timeline.timestamp_ms() - t_before,
        });
        Ok(Some(href))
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
        .take(MAX_DISCOVERY_HINT_CHARS)
        .collect();
    format!("/* __sbrs_discover_site_elements__ url={safe_hint} */\n{DISCOVER_SITE_ELEMENTS_JS}")
}

#[cfg(feature = "plugin")]
fn pick_element<'a>(
    elements: &'a [DiscoveredElement],
    role: ElementRole,
    rng: &mut Rng,
) -> Option<&'a DiscoveredElement> {
    let matching: Vec<&DiscoveredElement> = elements.iter().filter(|el| el.role == role).collect();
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
        .filter(|sample| !sample.trim().is_empty())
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
        .map_or(authority, |(_, host)| host)
        .to_ascii_lowercase();
    if host_port.is_empty() {
        return None;
    }
    Some(format!("{scheme_lower}://{host_port}"))
}
