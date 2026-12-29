//! Pointer, keyboard, and scroll dispatch helpers for live browser exploration.

use seleniumbase_rs::sb_cdp::Point;
use seleniumbase_rs::sb_cdp::human::behavior::{Humanizer, KeyAction};
use seleniumbase_rs::sb_cdp::human::humanize::Rng;
use seleniumbase_rs_plugin::{PageHandle, PluginError, Result as PluginResult};
use serde_json::json;

use crate::event::{MIN_TARGET_WIDTH_PX, MS_PER_SECOND, TimelineBuilder};
use crate::persona::PersonaProfile;
use crate::scenario::PointerAction;

use super::types::DiscoveredElement;

const CLICK_SETTLE_MIN_MS: f64 = 8.0;
const CLICK_SETTLE_MAX_MS: f64 = 35.0;
const KEY_DWELL_MEAN_MS: f64 = 80.0;
const KEY_DWELL_STDDEV_MS: f64 = 20.0;
const KEY_DWELL_MIN_MS: f64 = 28.0;
const KEY_DWELL_MAX_MS: f64 = 175.0;
const VK_BACKSPACE: u32 = 8;
const MIN_SCROLL_PACE: f64 = 0.2;
const FALLBACK_CURSOR_X: f64 = 400.0;
const FALLBACK_CURSOR_Y: f64 = 320.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LiveDispatchMode {
    RecordOnly,
    DispatchToPage,
}

impl LiveDispatchMode {
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "converts the config boolean into the semantic LiveDispatchMode enum"
    )]
    pub(crate) const fn from_enabled(enabled: bool) -> Self {
        if enabled {
            Self::DispatchToPage
        } else {
            Self::RecordOnly
        }
    }

    const fn is_live(self) -> bool {
        matches!(self, Self::DispatchToPage)
    }
}

pub(crate) struct DispatchContext<'a> {
    pub(crate) page: &'a dyn PageHandle,
    pub(crate) humanizer: &'a mut Humanizer,
    pub(crate) profile: &'a PersonaProfile,
    pub(crate) rng: &'a mut Rng,
    pub(crate) timeline: &'a mut TimelineBuilder,
    pub(crate) mode: LiveDispatchMode,
    pub(crate) cdp_supported: &'a mut bool,
}

pub(crate) async fn dispatch_pointer_approach(
    ctx: &mut DispatchContext<'_>,
    target_widths: &mut Vec<f64>,
    element: &DiscoveredElement,
    action: PointerAction,
) -> PluginResult<bool> {
    let rect = element.rect();
    let from = ctx
        .timeline
        .cursor()
        .unwrap_or_else(|| Point::new(rect.x, rect.y));
    let to = ctx.humanizer.target_point(rect);
    let path = ctx.humanizer.mouse_path(from, to, rect.width);

    let mut used_cdp = false;
    for step in &path {
        ctx.timeline
            .push_move(step.at, step.wait.as_secs_f64() * MS_PER_SECOND);
        if ctx.mode.is_live() && *ctx.cdp_supported {
            match ctx
                .page
                .send(
                    "Input.dispatchMouseEvent",
                    json!({
                        "type": "mouseMoved",
                        "x": step.at.x,
                        "y": step.at.y,
                    }),
                )
                .await
            {
                Ok(_) => used_cdp = true,
                Err(PluginError::NotSupported(_)) => {
                    *ctx.cdp_supported = false;
                }
                Err(err) => return Err(err),
            }
        }
    }

    target_widths.push(rect.width.max(MIN_TARGET_WIDTH_PX));

    if action == PointerAction::Click {
        let settle_ms =
            ctx.rng.range(CLICK_SETTLE_MIN_MS, CLICK_SETTLE_MAX_MS) * ctx.profile.dwell_scale;
        let dwell_ms =
            ctx.humanizer.click_dwell().as_secs_f64() * MS_PER_SECOND * ctx.profile.dwell_scale;
        ctx.timeline.push_click(to, settle_ms, dwell_ms);

        if ctx.mode.is_live() {
            if *ctx.cdp_supported {
                for event_type in ["mousePressed", "mouseReleased"] {
                    match ctx
                        .page
                        .send(
                            "Input.dispatchMouseEvent",
                            json!({
                                "type": event_type,
                                "x": to.x,
                                "y": to.y,
                                "button": "left",
                                "clickCount": 1,
                            }),
                        )
                        .await
                    {
                        Ok(_) => used_cdp = true,
                        Err(PluginError::NotSupported(_)) => {
                            *ctx.cdp_supported = false;
                            break;
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
            if !*ctx.cdp_supported {
                let sel_json = serde_json::to_string(&element.selector)
                    .unwrap_or_else(|_| "\"body\"".to_owned());
                let fallback_js = format!(
                    "(() => {{ const el = document.querySelector({sel_json}); if (el) {{ if (typeof el.focus === 'function') el.focus(); if (typeof el.click === 'function') el.click(); }} return true; }})()"
                );
                drop(ctx.page.evaluate(&fallback_js).await?);
            }
        }
    } else {
        ctx.timeline.reset_stroke();
        if ctx.mode.is_live() && !*ctx.cdp_supported {
            let sel_json =
                serde_json::to_string(&element.selector).unwrap_or_else(|_| "\"body\"".to_owned());
            let fallback_js = format!(
                "(() => {{ const el = document.querySelector({sel_json}); if (el) el.dispatchEvent(new MouseEvent('mouseover', {{ bubbles: true }})); return true; }})()"
            );
            drop(ctx.page.evaluate(&fallback_js).await?);
        }
    }

    Ok(used_cdp)
}

pub(crate) async fn dispatch_typing_sequence(
    ctx: &mut DispatchContext<'_>,
    selector: &str,
    phrase: &str,
) -> PluginResult<bool> {
    let reaction_ms =
        ctx.humanizer.reaction().as_secs_f64() * MS_PER_SECOND * ctx.profile.reaction_scale;
    ctx.timeline.push_pause(reaction_ms);

    let mut used_cdp = false;
    for keystroke in ctx.humanizer.typing_plan(phrase) {
        let wait_ms = keystroke.wait.as_secs_f64() * MS_PER_SECOND;
        let dwell_ms = ctx
            .rng
            .gaussian(KEY_DWELL_MEAN_MS, KEY_DWELL_STDDEV_MS)
            .clamp(KEY_DWELL_MIN_MS, KEY_DWELL_MAX_MS)
            * ctx.profile.dwell_scale;
        let (label, key_params) = match keystroke.action {
            KeyAction::Type(ch) => {
                let text = ch.to_string();
                (
                    text.clone(),
                    Some((
                        json!({ "type": "keyDown", "key": text, "text": text }),
                        json!({ "type": "keyUp", "key": text }),
                    )),
                )
            }
            KeyAction::Backspace => (
                "Backspace".to_owned(),
                Some((
                    json!({
                        "type": "keyDown",
                        "key": "Backspace",
                        "code": "Backspace",
                        "windowsVirtualKeyCode": VK_BACKSPACE,
                        "nativeVirtualKeyCode": VK_BACKSPACE,
                    }),
                    json!({
                        "type": "keyUp",
                        "key": "Backspace",
                        "code": "Backspace",
                        "windowsVirtualKeyCode": VK_BACKSPACE,
                        "nativeVirtualKeyCode": VK_BACKSPACE,
                    }),
                )),
            ),
            _ => (String::new(), None),
        };

        if label.is_empty() {
            continue;
        }
        ctx.timeline.push_key(label, wait_ms, dwell_ms);

        if ctx.mode.is_live()
            && *ctx.cdp_supported
            && let Some((down, up)) = key_params
        {
            for payload in [down, up] {
                match ctx.page.send("Input.dispatchKeyEvent", payload).await {
                    Ok(_) => used_cdp = true,
                    Err(PluginError::NotSupported(_)) => {
                        *ctx.cdp_supported = false;
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }

    if ctx.mode.is_live() && !*ctx.cdp_supported {
        let sel_json = serde_json::to_string(selector).unwrap_or_else(|_| "\"input\"".to_owned());
        let val_json = serde_json::to_string(phrase).unwrap_or_else(|_| "\"\"".to_owned());
        let fallback_js = format!(
            "(() => {{ const el = document.querySelector({sel_json}); if (el && 'value' in el) {{ el.value = {val_json}; el.dispatchEvent(new Event('input', {{ bubbles: true }})); }} return true; }})()"
        );
        drop(ctx.page.evaluate(&fallback_js).await?);
    }

    Ok(used_cdp)
}

pub(crate) async fn dispatch_scroll_burst(
    ctx: &mut DispatchContext<'_>,
    dy: f64,
) -> PluginResult<bool> {
    let scroll_speed = ctx.profile.scroll_pace.max(MIN_SCROLL_PACE);
    let cursor = ctx
        .timeline
        .cursor()
        .unwrap_or_else(|| Point::new(FALLBACK_CURSOR_X, FALLBACK_CURSOR_Y));
    let mut used_cdp = false;

    for notch in ctx.humanizer.scroll_plan(dy) {
        let wait_ms = notch.wait.as_secs_f64() * MS_PER_SECOND / scroll_speed;
        ctx.timeline.push_scroll(notch.dy, wait_ms);

        if ctx.mode.is_live() && *ctx.cdp_supported {
            match ctx
                .page
                .send(
                    "Input.dispatchMouseEvent",
                    json!({
                        "type": "mouseWheel",
                        "x": cursor.x,
                        "y": cursor.y,
                        "deltaX": 0.0,
                        "deltaY": notch.dy,
                    }),
                )
                .await
            {
                Ok(_) => used_cdp = true,
                Err(PluginError::NotSupported(_)) => {
                    *ctx.cdp_supported = false;
                }
                Err(err) => return Err(err),
            }
        }
    }

    if ctx.mode.is_live() && !*ctx.cdp_supported {
        let fallback_js = format!("(() => {{ window.scrollBy(0, {dy:.2}); return true; }})()");
        drop(ctx.page.evaluate(&fallback_js).await?);
    }

    Ok(used_cdp)
}
