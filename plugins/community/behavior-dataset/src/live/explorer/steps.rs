//! Stateful session container and per-action step performers for live-site exploration.

use seleniumbase_rs::sb_cdp::human::Humanizer;
use seleniumbase_rs::sb_cdp::human::humanize::Rng;
use seleniumbase_rs_plugin::{Engine, PageHandle, Result as PluginResult};

use crate::dataset::DatasetConfig;
use crate::event::TimelineBuilder;
use crate::persona::PersonaProfile;
use crate::scenario::{MS_PER_MINUTE, PointerAction};

use super::super::dispatch::{
    DispatchContext, LiveDispatchMode, dispatch_pointer_approach, dispatch_scroll_burst,
    dispatch_typing_sequence,
};
use super::super::types::{ElementRole, ParsedPageDiscovery, SiteActionStep, SiteVisitSummary};
use super::helpers::{pick_element, pick_typing_phrase, record_selector, usize_to_f64};

const EXPLORER_RNG_XOR_SALT: u64 = 0xA5A5_5A5A_F0F0_0F0F;
const MIN_READING_WORDS: usize = 6;
const MAX_READING_WORDS: f64 = 120.0;
const MIN_READING_WPM: f64 = 45.0;
const READING_JITTER_MIN: f64 = 0.75;
const READING_JITTER_MAX: f64 = 1.25;
const READING_DWELL_MIN_MS: f64 = 240.0;
const READING_DWELL_MAX_MS: f64 = 4_200.0;
const HOVER_DWELL_MIN_MS: f64 = 90.0;
const HOVER_DWELL_MAX_MS: f64 = 260.0;
const MIN_SCROLL_OVERFLOW_PX: f64 = 24.0;
const MAX_SCROLL_BURST_PX: f64 = 720.0;
const MIN_SCROLL_BURST_PX: f64 = 160.0;
const MIN_SCROLL_UPPER_BOUND_PX: f64 = 180.0;

pub(super) struct ExplorationSession<'a> {
    pub(super) config: &'a DatasetConfig,
    pub(super) profile: PersonaProfile,
    pub(super) humanizer: Humanizer,
    pub(super) rng: Rng,
    pub(super) max_steps: usize,
    pub(super) max_pages: usize,
    pub(super) timeline: TimelineBuilder,
    pub(super) target_widths: Vec<f64>,
    pub(super) expected_texts: Vec<String>,
    pub(super) visited_urls: Vec<String>,
    pub(super) visits: Vec<SiteVisitSummary>,
    pub(super) steps: Vec<SiteActionStep>,
    pub(super) action_path: Vec<String>,
    pub(super) target_selectors: Vec<String>,
    pub(super) cdp_supported: bool,
    pub(super) cdp_input_dispatched: bool,
    pub(super) anchored: bool,
}

impl<'a> ExplorationSession<'a> {
    pub(super) fn new(
        config: &'a DatasetConfig,
        profile: PersonaProfile,
        humanizer: Humanizer,
        seed: u64,
        page: &dyn PageHandle,
    ) -> Self {
        Self {
            config,
            profile,
            humanizer,
            rng: Rng::new(seed ^ EXPLORER_RNG_XOR_SALT),
            max_steps: config.max_steps.max(1),
            max_pages: config.max_pages.max(1),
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
        }
    }

    pub(super) const fn dispatch_mode(&self) -> LiveDispatchMode {
        if self.config.dispatch_live_inputs {
            LiveDispatchMode::DispatchToPage
        } else {
            LiveDispatchMode::RecordOnly
        }
    }

    pub(super) fn perform_reading_pause(
        &mut self,
        discovery: &ParsedPageDiscovery,
        page_url: &str,
    ) -> usize {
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
        let words = usize_to_f64(readable.word_count.max(MIN_READING_WORDS)).min(MAX_READING_WORDS);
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

    pub(super) async fn perform_hover_inspection(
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
        let mode = self.dispatch_mode();
        let mut dispatch_ctx = DispatchContext {
            page,
            humanizer: &mut self.humanizer,
            profile: &self.profile,
            rng: &mut self.rng,
            timeline: &mut self.timeline,
            mode,
            cdp_supported: &mut self.cdp_supported,
        };
        let used_cdp = dispatch_pointer_approach(
            &mut dispatch_ctx,
            &mut self.target_widths,
            hover_el,
            PointerAction::HoverOnly,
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

    pub(super) async fn perform_text_input(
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
        let phrase = pick_typing_phrase(&self.config.typing_samples, &mut self.rng);
        self.expected_texts.push(phrase.clone());
        let mode = self.dispatch_mode();
        let mut dispatch_ctx = DispatchContext {
            page,
            humanizer: &mut self.humanizer,
            profile: &self.profile,
            rng: &mut self.rng,
            timeline: &mut self.timeline,
            mode,
            cdp_supported: &mut self.cdp_supported,
        };
        let click_cdp = dispatch_pointer_approach(
            &mut dispatch_ctx,
            &mut self.target_widths,
            input_el,
            PointerAction::Click,
        )
        .await?;
        let type_cdp =
            dispatch_typing_sequence(&mut dispatch_ctx, &input_el.selector, &phrase).await?;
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

    pub(super) async fn perform_scroll_burst(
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
        let mode = self.dispatch_mode();
        let mut dispatch_ctx = DispatchContext {
            page,
            humanizer: &mut self.humanizer,
            profile: &self.profile,
            rng: &mut self.rng,
            timeline: &mut self.timeline,
            mode,
            cdp_supported: &mut self.cdp_supported,
        };
        let used_cdp = dispatch_scroll_burst(&mut dispatch_ctx, dy).await?;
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

    pub(super) async fn perform_button_click(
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
        let mode = self.dispatch_mode();
        let mut dispatch_ctx = DispatchContext {
            page,
            humanizer: &mut self.humanizer,
            profile: &self.profile,
            rng: &mut self.rng,
            timeline: &mut self.timeline,
            mode,
            cdp_supported: &mut self.cdp_supported,
        };
        let used_cdp = dispatch_pointer_approach(
            &mut dispatch_ctx,
            &mut self.target_widths,
            btn_el,
            PointerAction::Click,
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
}
