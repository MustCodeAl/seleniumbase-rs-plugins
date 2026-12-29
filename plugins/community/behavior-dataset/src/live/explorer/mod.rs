//! Multi-step live-site exploration planner and journey telemetry compiler.

#[cfg(feature = "plugin")]
mod helpers;
#[cfg(feature = "plugin")]
mod steps;

#[cfg(feature = "plugin")]
use seleniumbase_rs_plugin::{PageHandle, PluginError, Result as PluginResult};
use serde_json::Value;

use crate::dataset::DatasetConfig;
#[cfg(feature = "plugin")]
use crate::dataset::{LiveSampleInput, build_live_sample};
use crate::error::Result;
#[cfg(feature = "plugin")]
use crate::persona::{PersonaKind, PersonaProfile};
#[cfg(feature = "plugin")]
use crate::scenario::{PointerAction, ScenarioOutput};

use super::discovery::parse_page_discovery;
#[cfg(feature = "plugin")]
use super::dispatch::{DispatchContext, dispatch_pointer_approach};
use super::types::DiscoveredElement;
#[cfg(feature = "plugin")]
use super::types::{
    ElementRole, ParsedPageDiscovery, SiteActionStep, SiteExplorationReport, SiteVisitSummary,
};

#[cfg(feature = "plugin")]
use helpers::{
    discovery_expression, infer_journey_scenario, pick_persona_kind, record_selector,
    resolve_page_url, url_origin,
};
#[cfg(feature = "plugin")]
use steps::ExplorationSession;

#[cfg(feature = "plugin")]
const POST_NAV_PAUSE_MIN_MS: f64 = 180.0;
#[cfg(feature = "plugin")]
const POST_NAV_PAUSE_MAX_MS: f64 = 480.0;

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

    /// Parses raw JSON returned by [`DISCOVER_SITE_ELEMENTS_JS`](super::DISCOVER_SITE_ELEMENTS_JS),
    /// applying defense-in-depth safety filtering to exclude password, file, payment, and
    /// destructive controls.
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
        let persona_kind = pick_persona_kind(&self.config.personas, seed);
        let profile = PersonaProfile::sample(persona_kind, seed);
        let humanizer = profile
            .humanizer()
            .map_err(|err| PluginError::config_source("behavior-dataset", err))?;

        let mut session = ExplorationSession::new(&self.config, profile, humanizer, seed, page);
        let initial_url = resolve_page_url(page, self.config.url.as_deref()).await;
        let start_origin = url_origin(&initial_url);

        explore_pages(&mut session, page, start_origin.as_deref()).await?;

        Ok(into_report(session, seed, persona_kind, initial_url))
    }
}

#[cfg(feature = "plugin")]
async fn explore_pages(
    session: &mut ExplorationSession<'_>,
    page: &dyn PageHandle,
    start_origin: Option<&str>,
) -> PluginResult<()> {
    for _page_idx in 0..session.max_pages {
        if session.steps.len() >= session.max_steps {
            break;
        }
        if !explore_single_page(session, page, start_origin).await? {
            break;
        }
    }
    Ok(())
}

#[cfg(feature = "plugin")]
async fn explore_single_page(
    session: &mut ExplorationSession<'_>,
    page: &dyn PageHandle,
    start_origin: Option<&str>,
) -> PluginResult<bool> {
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
    let navigated_next =
        perform_link_navigation(session, page, &discovery, &page_url, start_origin).await?;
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

    Ok(navigated_next.is_some())
}

#[cfg(feature = "plugin")]
async fn perform_link_navigation(
    session: &mut ExplorationSession<'_>,
    page: &dyn PageHandle,
    discovery: &ParsedPageDiscovery,
    page_url: &str,
    start_origin: Option<&str>,
) -> PluginResult<Option<String>> {
    if session.steps.len() >= session.max_steps || session.visits.len() + 1 >= session.max_pages {
        return Ok(None);
    }

    let candidate_link = discovery.elements.iter().find(|el| {
        if el.role != ElementRole::Link {
            return false;
        }
        let Some(href) = el.href.as_deref() else {
            return false;
        };
        if session.visited_urls.iter().any(|visited| visited == href) {
            return false;
        }
        if session.config.same_origin_only {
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
    let Some(href) = link_el.href.as_deref() else {
        return Ok(None);
    };

    let (ev_before, t_before) = (
        session.timeline.event_count(),
        session.timeline.timestamp_ms(),
    );
    let mode = session.dispatch_mode();
    let mut dispatch_ctx = DispatchContext {
        page,
        humanizer: &mut session.humanizer,
        profile: &session.profile,
        rng: &mut session.rng,
        timeline: &mut session.timeline,
        mode,
        cdp_supported: &mut session.cdp_supported,
    };
    let used_cdp = dispatch_pointer_approach(
        &mut dispatch_ctx,
        &mut session.target_widths,
        link_el,
        PointerAction::Click,
    )
    .await?;
    session.cdp_input_dispatched |= used_cdp;

    page.navigate(href).await?;
    session.timeline.push_pause(
        session
            .rng
            .range(POST_NAV_PAUSE_MIN_MS, POST_NAV_PAUSE_MAX_MS)
            * session.profile.reaction_scale,
    );

    record_selector(&mut session.target_selectors, &link_el.selector);
    session.action_path.push(format!("navigate:{href}"));
    session.steps.push(SiteActionStep {
        step_index: session.steps.len(),
        page_url: page_url.to_owned(),
        action_kind: "navigate".to_owned(),
        target_selector: Some(link_el.selector.clone()),
        target_role: Some(ElementRole::Link),
        typed_text: None,
        scroll_dy: None,
        navigated_to: Some(href.to_owned()),
        used_cdp_input: used_cdp,
        event_count: session.timeline.event_count().saturating_sub(ev_before),
        duration_ms: session.timeline.timestamp_ms() - t_before,
    });
    Ok(Some(href.to_owned()))
}

#[cfg(feature = "plugin")]
fn into_report(
    session: ExplorationSession<'_>,
    seed: u64,
    persona_kind: PersonaKind,
    initial_url: String,
) -> SiteExplorationReport {
    let start_url = session.visited_urls.first().cloned().unwrap_or(initial_url);
    let scenario = infer_journey_scenario(&session.steps);
    let total_duration_ms = session.timeline.timestamp_ms();
    let output = ScenarioOutput {
        events: session.timeline.finish(),
        stroke_target_widths: session.target_widths,
        expected_texts: session.expected_texts,
        total_duration_ms,
    };

    let sample = build_live_sample(LiveSampleInput {
        sample_id: format!("live_{seed:08x}_human"),
        profile: session.profile,
        scenario,
        seed,
        output,
        page_url: Some(start_url.clone()),
        action_path: session.action_path.clone(),
        target_selectors: session.target_selectors.clone(),
    });

    SiteExplorationReport {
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
    }
}
