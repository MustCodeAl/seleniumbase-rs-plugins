//! Navigate-mode fetching: page navigation, DOM synchronization, scripted
//! interaction steps, and post-navigation enrichments (selectors, Markdown, screenshot).

use seleniumbase_rs_plugin::{PageHandle, Result};
use serde_json::{Value, json};

use crate::job::{Job, check_url};

const SYNTHETIC_STATUS_OK: u16 = 200;

/// Fetches by navigating the page, waiting for dynamic DOM hydration / selector,
/// scrolling, and capturing the rendered outer HTML and optional screenshot.
pub(crate) async fn fetch_navigate(
    page: &dyn PageHandle,
    job: &Job,
    max_body_bytes: usize,
) -> Result<Value> {
    check_url(&job.url)?;
    page.navigate(&job.url).await?;
    run_navigate_steps(page, job).await?;

    let html_val = page.evaluate("document.documentElement.outerHTML").await?;
    let html_str = html_val.as_str().unwrap_or_default();

    let max = job
        .max_bytes
        .map_or(max_body_bytes, |m| m.min(max_body_bytes));
    let truncated = html_str.len() > max;
    let text = if truncated {
        &html_str[..html_str.floor_char_boundary(max)]
    } else {
        html_str
    };

    let mut out = serde_json::Map::new();
    out.insert("url".to_owned(), json!(job.url));
    out.insert("status".to_owned(), json!(SYNTHETIC_STATUS_OK));
    out.insert("mime".to_owned(), json!("text/html"));
    out.insert("text".to_owned(), json!(text));
    out.insert("truncated".to_owned(), json!(truncated));

    append_navigate_enrichments(page, job, &mut out).await;
    Ok(Value::Object(out))
}

fn js_string_literal(value: &str) -> Result<String> {
    serde_json::to_string(value).map_err(|err| {
        seleniumbase_rs_plugin::PluginError::with_source("fetcher: encode JS string", err)
    })
}

async fn run_navigate_steps(page: &dyn PageHandle, job: &Job) -> Result<()> {
    if let Some(selector) = &job.wait_for {
        let sel_lit = js_string_literal(selector)?;
        let wait_script = format!(
            r#"(async () => {{
                const sel = {sel_lit};
                const isXpath = sel.startsWith("//") || sel.startsWith("(//");
                const start = Date.now();
                while (Date.now() - start < 10000) {{
                    const el = isXpath
                        ? document.evaluate(sel, document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null).singleNodeValue
                        : document.querySelector(sel);
                    if (el) return true;
                    await new Promise(r => setTimeout(r, 50));
                }}
                throw new Error("fetcher: timed out waiting for selector: " + sel);
            }})()"#
        );
        page.evaluate(&wait_script).await?;
    }

    if let Some(wait_ms) = job.wait_ms {
        let delay_script = format!("(new Promise(r => setTimeout(r, {wait_ms})))");
        page.evaluate(&delay_script).await?;
    }

    if let Some(actions) = &job.actions {
        for action in actions {
            run_navigate_action(page, action).await?;
        }
    }

    if job.scroll_y == Some(true) {
        let scroll_script = "(async () => {
            window.scrollTo(0, document.body.scrollHeight);
            await new Promise(r => setTimeout(r, 200));
        })()";
        if page.evaluate(scroll_script).await.is_err() {
            // Best-effort scroll before capturing HTML.
        }
    }

    Ok(())
}

async fn run_navigate_action(page: &dyn PageHandle, action: &Value) -> Result<()> {
    if let Some(click_sel) = action.get("click").and_then(Value::as_str) {
        let sel_lit = js_string_literal(click_sel)?;
        let click_js = format!(
            r#"(async () => {{
                const sel = {sel_lit};
                const el = document.querySelector(sel);
                if (!el) throw new Error("fetcher: element not found to click: " + sel);
                el.click();
            }})()"#
        );
        page.evaluate(&click_js).await?;
    } else if let Some(fill) = action.get("fill") {
        if let (Some(sel), Some(val)) = (
            fill.get("selector").and_then(Value::as_str),
            fill.get("value").and_then(Value::as_str),
        ) {
            let sel_lit = js_string_literal(sel)?;
            let val_lit = js_string_literal(val)?;
            let fill_js = format!(
                r#"(async () => {{
                    const sel = {sel_lit};
                    const el = document.querySelector(sel);
                    if (!el) throw new Error("fetcher: element not found to fill: " + sel);
                    el.value = {val_lit};
                    el.dispatchEvent(new Event("input", {{ bubbles: true }}));
                    el.dispatchEvent(new Event("change", {{ bubbles: true }}));
                }})()"#
            );
            page.evaluate(&fill_js).await?;
        }
    } else if let Some(wait_sel) = action.get("wait_for").and_then(Value::as_str) {
        let sel_lit = js_string_literal(wait_sel)?;
        let wait_js = format!(
            r#"(async () => {{
                const sel = {sel_lit};
                const start = Date.now();
                while (Date.now() - start < 10000) {{
                    if (document.querySelector(sel)) return true;
                    await new Promise(r => setTimeout(r, 50));
                }}
                throw new Error("fetcher: timed out waiting for selector: " + sel);
            }})()"#
        );
        page.evaluate(&wait_js).await?;
    } else if let Some(scroll_px) = action.get("scroll_y").and_then(Value::as_i64) {
        let scroll_js = format!("window.scrollBy(0, {scroll_px})");
        if page.evaluate(&scroll_js).await.is_err() {
            // Best-effort scroll step while fetching.
        }
    } else if let Some(wait_ms) = action.get("wait").and_then(Value::as_u64) {
        let delay_js = format!("(new Promise(r => setTimeout(r, {wait_ms})))");
        if page.evaluate(&delay_js).await.is_err() {
            // Best-effort delay step while fetching.
        }
    }
    Ok(())
}

async fn append_navigate_enrichments(
    page: &dyn PageHandle,
    job: &Job,
    out: &mut serde_json::Map<String, Value>,
) {
    if let Some(extract_map) = &job.extract {
        let req_json = serde_json::to_string(extract_map).unwrap_or_else(|_| "{}".to_owned());
        let extract_script = format!(
            r#"((selectors) => {{
                const res = {{}};
                for (const [key, sel] of Object.entries(selectors)) {{
                    try {{
                        const el = document.querySelector(sel);
                        res[key] = el ? (el.innerText || el.textContent || "").trim() : null;
                    }} catch (_) {{
                        res[key] = null;
                    }}
                }}
                return res;
            }})({req_json})"#
        );
        if let Ok(extracted) = page.evaluate(&extract_script).await {
            out.insert("extracted".to_owned(), extracted);
        }
    }

    if job.markdown == Some(true) {
        let md_script = r#"(async () => {
            const container = document.querySelector("article, main, #content, [role='main']") || document.body;
            const clone = container.cloneNode(true);
            const drop = clone.querySelectorAll("script, style, noscript, nav, footer, header, aside, [aria-hidden='true']");
            drop.forEach(n => n.remove());
            function nodeToMd(node) {
                if (!node) return "";
                if (node.nodeType === 3) return node.textContent.replace(/\s+/g, " ");
                if (node.nodeType !== 1) return "";
                const tag = node.tagName.toLowerCase();
                let kids = "";
                for (const c of node.childNodes) kids += nodeToMd(c);
                kids = kids.trim();
                if (!kids) return "";
                if (tag === "h1") return "\n# " + kids + "\n";
                if (tag === "h2") return "\n## " + kids + "\n";
                if (tag === "h3") return "\n### " + kids + "\n";
                if (tag === "h4" || tag === "h5" || tag === "h6") return "\n#### " + kids + "\n";
                if (tag === "p") return "\n\n" + kids + "\n\n";
                if (tag === "li") return "\n- " + kids;
                if (tag === "blockquote") return "\n> " + kids + "\n";
                if (tag === "code") return "`" + kids + "`";
                if (tag === "pre") return "\n```\n" + kids + "\n```\n";
                if (tag === "a" && node.href) return "[" + kids + "](" + node.href + ")";
                if (tag === "strong" || tag === "b") return "**" + kids + "**";
                if (tag === "em" || tag === "i") return "*" + kids + "*";
                return kids;
            }
            return nodeToMd(clone).replace(/\n{3,}/g, "\n\n").trim();
        })()"#;
        if let Ok(md) = page.evaluate(md_script).await {
            out.insert("markdown".to_owned(), md);
        }
    }

    if job.screenshot == Some(true)
        && let Ok(shot) = page
            .send("Page.captureScreenshot", json!({ "format": "png" }))
            .await
        && let Some(data) = shot.get("data").and_then(Value::as_str)
    {
        out.insert("screenshot".to_owned(), json!(data));
    }
}
