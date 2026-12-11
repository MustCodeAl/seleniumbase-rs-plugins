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

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_pointer_approach(
    page: &dyn PageHandle,
    humanizer: &mut Humanizer,
    profile: &PersonaProfile,
    rng: &mut Rng,
    timeline: &mut TimelineBuilder,
    target_widths: &mut Vec<f64>,
    element: &DiscoveredElement,
    action: PointerAction,
    dispatch_live: bool,
    cdp_supported: &mut bool,
) -> PluginResult<bool> {
    let rect = element.rect();
    let from = timeline
        .cursor()
        .unwrap_or_else(|| Point::new(rect.x, rect.y));
    let to = humanizer.target_point(rect);
    let path = humanizer.mouse_path(from, to, rect.width);

    let mut used_cdp = false;
    for step in &path {
        timeline.push_move(step.at, step.wait.as_secs_f64() * MS_PER_SECOND);
        if dispatch_live && *cdp_supported {
            match page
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
                    *cdp_supported = false;
                }
                Err(err) => return Err(err),
            }
        }
    }

    target_widths.push(rect.width.max(MIN_TARGET_WIDTH_PX));

    if action == PointerAction::Click {
        let settle_ms = rng.range(CLICK_SETTLE_MIN_MS, CLICK_SETTLE_MAX_MS) * profile.dwell_scale;
        let dwell_ms = humanizer.click_dwell().as_secs_f64() * MS_PER_SECOND * profile.dwell_scale;
        timeline.push_click(to, settle_ms, dwell_ms);

        if dispatch_live {
            if *cdp_supported {
                for event_type in ["mousePressed", "mouseReleased"] {
                    match page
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
                            *cdp_supported = false;
                            break;
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
            if !*cdp_supported {
                let sel_json = serde_json::to_string(&element.selector)
                    .unwrap_or_else(|_| "\"body\"".to_owned());
                let fallback_js = format!(
                    "(() => {{ const el = document.querySelector({sel_json}); if (el) {{ if (typeof el.focus === 'function') el.focus(); if (typeof el.click === 'function') el.click(); }} return true; }})()"
                );
                let _ = page.evaluate(&fallback_js).await?;
            }
        }
    } else {
        timeline.reset_stroke();
        if dispatch_live && !*cdp_supported {
            let sel_json =
                serde_json::to_string(&element.selector).unwrap_or_else(|_| "\"body\"".to_owned());
            let fallback_js = format!(
                "(() => {{ const el = document.querySelector({sel_json}); if (el) el.dispatchEvent(new MouseEvent('mouseover', {{ bubbles: true }})); return true; }})()"
            );
            let _ = page.evaluate(&fallback_js).await?;
        }
    }

    Ok(used_cdp)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_typing_sequence(
    page: &dyn PageHandle,
    humanizer: &mut Humanizer,
    profile: &PersonaProfile,
    rng: &mut Rng,
    timeline: &mut TimelineBuilder,
    selector: &str,
    phrase: &str,
    dispatch_live: bool,
    cdp_supported: &mut bool,
) -> PluginResult<bool> {
    let reaction_ms = humanizer.reaction().as_secs_f64() * MS_PER_SECOND * profile.reaction_scale;
    timeline.push_pause(reaction_ms);

    let mut used_cdp = false;
    for keystroke in humanizer.typing_plan(phrase) {
        let wait_ms = keystroke.wait.as_secs_f64() * MS_PER_SECOND;
        let dwell_ms = rng
            .gaussian(KEY_DWELL_MEAN_MS, KEY_DWELL_STDDEV_MS)
            .clamp(KEY_DWELL_MIN_MS, KEY_DWELL_MAX_MS)
            * profile.dwell_scale;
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
        timeline.push_key(label, wait_ms, dwell_ms);

        if dispatch_live
            && *cdp_supported
            && let Some((down, up)) = key_params
        {
            for payload in [down, up] {
                match page.send("Input.dispatchKeyEvent", payload).await {
                    Ok(_) => used_cdp = true,
                    Err(PluginError::NotSupported(_)) => {
                        *cdp_supported = false;
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }

    if dispatch_live && !*cdp_supported {
        let sel_json = serde_json::to_string(selector).unwrap_or_else(|_| "\"input\"".to_owned());
        let val_json = serde_json::to_string(phrase).unwrap_or_else(|_| "\"\"".to_owned());
        let fallback_js = format!(
            "(() => {{ const el = document.querySelector({sel_json}); if (el && 'value' in el) {{ el.value = {val_json}; el.dispatchEvent(new Event('input', {{ bubbles: true }})); }} return true; }})()"
        );
        let _ = page.evaluate(&fallback_js).await?;
    }

    Ok(used_cdp)
}

pub(crate) async fn dispatch_scroll_burst(
    page: &dyn PageHandle,
    humanizer: &mut Humanizer,
    profile: &PersonaProfile,
    timeline: &mut TimelineBuilder,
    dy: f64,
    dispatch_live: bool,
    cdp_supported: &mut bool,
) -> PluginResult<bool> {
    let pace = profile.scroll_pace.max(MIN_SCROLL_PACE);
    let cursor = timeline
        .cursor()
        .unwrap_or_else(|| Point::new(FALLBACK_CURSOR_X, FALLBACK_CURSOR_Y));
    let mut used_cdp = false;

    for notch in humanizer.scroll_plan(dy) {
        let wait_ms = notch.wait.as_secs_f64() * MS_PER_SECOND / pace;
        timeline.push_scroll(notch.dy, wait_ms);

        if dispatch_live && *cdp_supported {
            match page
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
                    *cdp_supported = false;
                }
                Err(err) => return Err(err),
            }
        }
    }

    if dispatch_live && !*cdp_supported {
        let fallback_js = format!("(() => {{ window.scrollBy(0, {dy:.2}); return true; }})()");
        let _ = page.evaluate(&fallback_js).await?;
    }

    Ok(used_cdp)
}
