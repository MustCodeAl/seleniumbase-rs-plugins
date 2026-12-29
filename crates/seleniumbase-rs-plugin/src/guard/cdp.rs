//! Chrome DevTools Protocol capability requirements and host-owned commands.

/// What a protocol command needs, and which commands the host keeps for itself.
pub mod cdp_policy {
    use serde_json::Value;

    use crate::capability::{Capability, HostScope, PathScope, RawKind, known_bidi_domain};

    /// The Chrome DevTools Protocol domains a plugin may use through
    /// `cdp:<Domain>`. A method of any other domain is unknown and needs
    /// `raw:cdp`.
    const DOMAINS: &[&str] = &[
        "Accessibility",
        "Animation",
        "Audits",
        "Autofill",
        "BackgroundService",
        "BluetoothEmulation",
        "Browser",
        "CSS",
        "CacheStorage",
        "Cast",
        "Console",
        "DOM",
        "DOMDebugger",
        "DOMSnapshot",
        "DOMStorage",
        "Debugger",
        "DeviceAccess",
        "DeviceOrientation",
        "Emulation",
        "EventBreakpoints",
        "Extensions",
        "FedCm",
        "Fetch",
        "FileSystem",
        "HeadlessExperimental",
        "HeapProfiler",
        "IO",
        "IndexedDB",
        "Input",
        "Inspector",
        "LayerTree",
        "Log",
        "Media",
        "Memory",
        "Network",
        "Overlay",
        "PWA",
        "Page",
        "Performance",
        "PerformanceTimeline",
        "Preload",
        "Profiler",
        "Runtime",
        "Schema",
        "Security",
        "ServiceWorker",
        "Storage",
        "SystemInfo",
        "Target",
        "Tethering",
        "Tracing",
        "WebAudio",
        "WebAuthn",
    ];

    /// The capabilities the command `method` with `params` needs, all of them.
    ///
    /// A few commands have their own rule:
    ///
    /// | Method | Needs |
    /// |---|---|
    /// | `Network.getAllCookies`, `Network.getCookies`, `Storage.getCookies` | `cookies.read` |
    /// | `Network.setCookie`, `Network.setCookies`, `Network.deleteCookies`, `Storage.setCookies` | `cookies.write` |
    /// | `Network.clearBrowserCookies`, `Network.clearBrowserCache`, `Storage.clearCookies`, `Storage.clearDataForOrigin`, `Storage.clearDataForStorageKey` | `storage.clear` |
    /// | `Network.getResponseBody` (and the interception variants) | `net.bodies` |
    /// | `Runtime.evaluate`, `Runtime.callFunctionOn`, `Runtime.compileScript`, `Runtime.runScript` | `page.evaluate` |
    /// | `Page.addScriptToEvaluateOnNewDocument`, `Page.addScriptToEvaluateOnLoad` | `page.script:*` |
    /// | `Page.navigate` | `page.navigate` |
    /// | `Target.createBrowserContext` | `contexts`, and `launch.proxy` when it carries `proxyServer` |
    /// | `Target.disposeBrowserContext` | `contexts` |
    /// | `Browser.setDownloadBehavior` | `host.fs.write:run-output` |
    ///
    /// Every other method of a known CDP domain needs `cdp:<Domain>`, and
    /// lowercase WebDriver BiDi methods (`session.*`, `emulation.*`,
    /// `browsingContext.*`, `script.*`, `network.*`, `storage.*`, etc.) need
    /// `bidi:<module>`. A method of an unknown domain, or without a domain,
    /// needs `raw:cdp`. The commands of [`host_owned`] are not covered here:
    /// no capability allows them.
    ///
    /// ```
    /// use seleniumbase_rs_plugin::{cdp_policy, Capability};
    /// use serde_json::json;
    ///
    /// assert_eq!(
    ///     cdp_policy::required("Network.getCookies", &json!({})),
    ///     [Capability::CookiesRead]
    /// );
    /// assert_eq!(
    ///     cdp_policy::required("DOM.getDocument", &json!({})),
    ///     [Capability::Cdp("DOM".into())]
    /// );
    /// ```
    #[must_use]
    pub fn required(method: &str, params: &Value) -> Vec<Capability> {
        use Capability as C;
        match method {
            "Network.getAllCookies" | "Network.getCookies" | "Storage.getCookies" => {
                vec![C::CookiesRead]
            }
            "Network.setCookie"
            | "Network.setCookies"
            | "Network.deleteCookies"
            | "Storage.setCookies" => vec![C::CookiesWrite],
            "Network.clearBrowserCookies"
            | "Network.clearBrowserCache"
            | "Storage.clearCookies"
            | "Storage.clearDataForOrigin"
            | "Storage.clearDataForStorageKey" => vec![C::StorageClear],
            "Network.getResponseBody"
            | "Network.getResponseBodyForInterception"
            | "Network.takeResponseBodyForInterceptionAsStream" => vec![C::NetBodies],
            "Runtime.evaluate"
            | "Runtime.callFunctionOn"
            | "Runtime.compileScript"
            | "Runtime.runScript" => vec![C::PageEvaluate],
            "Page.addScriptToEvaluateOnNewDocument" | "Page.addScriptToEvaluateOnLoad" => {
                vec![C::PageScript(HostScope::Everywhere)]
            }
            "Page.navigate" => vec![C::PageNavigate],
            "Target.createBrowserContext" => {
                let mut needs = vec![C::Contexts];
                if carries_proxy(params) {
                    needs.push(C::LaunchProxy);
                }
                needs
            }
            "Target.disposeBrowserContext" => vec![C::Contexts],
            "Browser.setDownloadBehavior" => vec![C::HostFsWrite(PathScope::RunOutput)],
            _ => match method.split_once('.') {
                Some((domain, name)) if !name.is_empty() => {
                    if let Some(known) = DOMAINS.iter().find(|known| **known == domain) {
                        vec![C::Cdp((*known).into())]
                    } else if let Some(bidi) = known_bidi_domain(domain) {
                        vec![C::Bidi(bidi)]
                    } else {
                        vec![C::Raw(RawKind::Cdp)]
                    }
                }
                _ => vec![C::Raw(RawKind::Cdp)],
            },
        }
    }

    /// Why the host refuses `method` for every plugin, whatever it holds, or
    /// `None` when a plugin may send it.
    ///
    /// The host owns `Fetch.*` (one router serves every plugin),
    /// `Target.setAutoAttach` (it decides which targets are attached) and the
    /// commands that close or crash the browser.
    ///
    /// ```
    /// use seleniumbase_rs_plugin::cdp_policy;
    ///
    /// assert!(cdp_policy::host_owned("Fetch.enable").is_some());
    /// assert!(cdp_policy::host_owned("Browser.close").is_some());
    /// assert!(cdp_policy::host_owned("Network.enable").is_none());
    /// ```
    #[must_use]
    pub fn host_owned(method: &str) -> Option<&'static str> {
        let (domain, name) = method.split_once('.')?;
        let is = |domain_name: &str, command: &str| {
            domain.eq_ignore_ascii_case(domain_name) && name.eq_ignore_ascii_case(command)
        };
        if domain.eq_ignore_ascii_case("Fetch") {
            Some("the host owns request interception; declare `network()` and use `on_request`")
        } else if is("Target", "setAutoAttach") {
            Some("the host decides which targets are attached")
        } else if is("Browser", "close")
            || is("Browser", "crash")
            || is("Browser", "crashGpuProcess")
        {
            Some("a plugin may not close or crash the browser")
        } else if domain == "session" && name == "end" {
            Some("a plugin may not end the host browser session")
        } else {
            None
        }
    }

    /// Whether `method` belongs to a known WebDriver BiDi module.
    #[must_use]
    pub fn is_bidi_method(method: &str) -> bool {
        method
            .split_once('.')
            .is_some_and(|(domain, name)| !name.is_empty() && known_bidi_domain(domain).is_some())
    }

    /// Whether `params` of `Target.createBrowserContext` name a proxy.
    pub(crate) fn carries_proxy(params: &Value) -> bool {
        params
            .get("proxyServer")
            .and_then(Value::as_str)
            .is_some_and(|proxy| !proxy.is_empty())
    }
}
