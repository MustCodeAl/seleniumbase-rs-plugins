//! [`Plugin`] and [`Task`] hook implementations for [`BrowserSession`].

use std::sync::Arc;

use seleniumbase_rs_plugin::{
    BrowserFamily, BrowserHandle, ContextSettings, Engine, LaunchSettings, Metadata, NavOutcome,
    NetworkInterest, PageHandle, Plugin, PluginError, Requirements, Result, Task, TaskContext,
    async_trait,
};
use serde_json::{Value, json};

use crate::config::TargetBrowser;
use crate::io::{JoinAll, spawn_blocking_io};
use crate::{flow, identity, interactive, metadata, session};

use super::{BrowserSession, MAX_CDP_OVERRIDES, NAME, ProxyTarget};

#[async_trait]
impl Task for BrowserSession {
    async fn run(&self, cx: &TaskContext<'_>) -> Result<Value> {
        let browser = cx.plugins().guarded_browser(NAME, cx.browser())?;
        if self.config.interactive {
            let Some(ref store) = self.store else {
                return Err(PluginError::other(
                    "browser: `interactive` requires `session`",
                ));
            };
            let url = interactive::start_url(cx.input())?;
            let store_check = store.clone();
            spawn_blocking_io(move || store_check.check_writable()).await?;
            let page = browser.new_page(url).await?;
            cx.prompt()
                .wait(self.config.pause_message_or_default(), &*page)
                .await
                .map_err(|error| {
                    PluginError::with_source(
                        "browser: `interactive` needs a person at the keyboard",
                        error,
                    )
                })?;
            if let Ok(current) = page.url().await {
                self.record_tab(&current);
            }
            if let Some((origin, st)) = flow::snapshot_page_storage(&*page).await? {
                self.record_storage(origin, st);
            }
            let summary = self.save_container(&browser).await?;
            let out = serde_json::to_value(&summary)
                .map_err(|e| PluginError::with_source("browser", e))?;
            cx.sink().record(&out)?;
            return Ok(out);
        }

        let (extracted, visited_urls, captured_storage, save_flag) =
            flow::execute(&browser, cx.input()).await?;
        for url in visited_urls {
            self.record_tab(&url);
        }
        for (origin, st) in captured_storage {
            self.record_storage(origin, st);
        }
        let saved = if (save_flag || self.config.save_on_close) && self.store.is_some() {
            Some(self.save_container(&browser).await?)
        } else {
            None
        };
        let out = json!({
            "session": self.config.session,
            "extracted": extracted,
            "saved": saved,
        });
        cx.sink().record(&out)?;
        Ok(out)
    }
}

#[async_trait]
impl Plugin for BrowserSession {
    fn name(&self) -> &str {
        NAME
    }

    fn requirements(&self) -> Requirements {
        let mut needs = Requirements::empty();
        if self.config.interactive {
            needs = needs | Requirements::HEADFUL | Requirements::CHROMIUM_ONLY;
        }
        #[cfg(feature = "crx")]
        if self.config.has_extensions() {
            needs = needs | Requirements::CHROMIUM_ONLY | Requirements::LAUNCH_ONLY;
        }
        needs
    }

    fn metadata(&self) -> Metadata {
        let referrers = if self.effective_referrer_interest().is_empty() {
            metadata::ReferrerInterception::Inactive
        } else {
            metadata::ReferrerInterception::Active
        };
        metadata::instance_metadata(&self.config, self.store.as_ref(), referrers)
    }

    fn task(&self) -> Option<&dyn Task> {
        if self.config.browser.is_chromium() {
            Some(self)
        } else {
            None
        }
    }

    fn network(&self) -> NetworkInterest {
        self.effective_referrer_interest()
    }

    fn per_launch(&self) -> Option<Arc<dyn Plugin>> {
        let resolved = self.live().identity.clone();
        Some(Arc::new(Self::from_identity(
            self.config.clone(),
            self.store.clone(),
            Arc::clone(&self.proxy_cursor),
            resolved,
        )))
    }

    async fn before_launch(&self, launch: &mut LaunchSettings) -> Result<()> {
        #[cfg(feature = "crx")]
        if let Some(ref crx_cfg) = self.config.crx {
            self.crx_state
                .prepare_before_launch(crx_cfg, launch)
                .await?;
        }

        let loaded = match &self.store {
            Some(store) => self.load_store_async(store).await?,
            None => None,
        };
        let mut resolved =
            identity::merge_identity(&self.config, loaded.as_ref().map(|s| &s.identity));

        match self.config.browser {
            TargetBrowser::Chromium => {
                if let Some(ref dir) = resolved.user_data_dir {
                    launch.set_user_data_dir(dir.clone());
                }
                if let Some(ref locale) = resolved.locale {
                    let arg = format!("--lang={locale}");
                    if !launch.args.contains(&arg) {
                        launch.args.push(arg);
                    }
                }
                if launch.proxy.is_none()
                    && let Some((idx, proxy_url)) = self.next_proxy(ProxyTarget::Browser)
                {
                    launch.proxy = Some(proxy_url);
                    resolved.proxy_index = Some(idx);
                }
            }
            TargetBrowser::Firefox => {
                if let Some(ref dir) = resolved.user_data_dir {
                    launch.set_user_data_dir(dir.clone());
                }
                if let Some(ref locale) = resolved.locale {
                    launch.firefox_pref("intl.accept_languages", json!(locale));
                    launch.firefox_pref("intl.locale.requested", json!(locale));
                }
                if let Some([lat, lon]) = resolved.geolocation {
                    launch.firefox_pref("geo.enabled", json!(true));
                    let provider_payload = json!({
                        "location": { "lat": lat, "lng": lon },
                        "accuracy": 100.0
                    });
                    launch.firefox_pref(
                        "geo.provider.network.url",
                        json!(format!("data:application/json,{provider_payload}")),
                    );
                }
                if let Some(ref ua) = resolved.user_agent {
                    launch.firefox_pref("general.useragent.override", json!(ua));
                }
                if launch.proxy.is_none()
                    && let Some((idx, proxy_url)) = self.next_proxy(ProxyTarget::Browser)
                {
                    launch.proxy = Some(proxy_url);
                    resolved.proxy_index = Some(idx);
                }
            }
            TargetBrowser::Safari => {}
        }

        let mut live = self.live();
        live.identity = resolved;
        if let Some(snapshot) = loaded {
            live.storage_init_script = snapshot.storage_init_script();
            live.storage = snapshot.storage;
            live.tabs = snapshot.tabs;
        }
        Ok(())
    }

    async fn before_context(&self, settings: &mut ContextSettings) -> Result<()> {
        if settings.proxy.is_none()
            && let Some((_, proxy_url)) = self.next_proxy(ProxyTarget::Context)
        {
            settings.proxy = Some(proxy_url);
        }
        Ok(())
    }

    async fn on_browser(&self, browser: &dyn BrowserHandle) -> Result<()> {
        self.live().browser_family = Some(browser.family());
        if self.config.save_on_close && browser.engine() != Engine::Cdp {
            return Err(PluginError::other(
                "browser: `save_on_close` requires the pure CDP engine (`before_close` hook)",
            ));
        }

        #[cfg(feature = "crx")]
        if let Some(ref crx_cfg) = self.config.crx {
            self.crx_state.wait_on_browser(crx_cfg, browser).await?;
        }

        let Some(ref store) = self.store else {
            return Ok(());
        };
        if let Some(snapshot) = self.load_store_async(store).await? {
            let _restored = session::restore_cookies(browser, &snapshot.cookies).await?;
            let tabs_to_open = if self.config.restore_tabs {
                snapshot.tabs.clone()
            } else {
                Vec::new()
            };
            {
                let mut live = self.live();
                live.storage_init_script = snapshot.storage_init_script();
                live.storage = snapshot.storage;
                live.tabs = snapshot.tabs;
                live.identity = identity::merge_identity(&self.config, Some(&snapshot.identity));
            }
            for url in tabs_to_open {
                if browser.new_page(Some(&url)).await.is_err() {
                    // Best-effort tab restore: keep restoring remaining tabs if one fails to open.
                }
            }
        }
        Ok(())
    }

    async fn on_page_created(&self, page: &dyn PageHandle) -> Result<()> {
        let (script, resolved, browser_family) = {
            let live = self.live();
            (
                live.storage_init_script.clone(),
                live.identity.clone(),
                live.browser_family,
            )
        };
        if let Some(src) = script {
            page.add_init_script(&src).await?;
        }
        let is_chromium = self.config.browser.is_chromium()
            && browser_family.is_none_or(|family| family == BrowserFamily::Chromium);
        if page.engine() == Engine::Cdp && is_chromium {
            let mut overrides = Vec::with_capacity(MAX_CDP_OVERRIDES);
            if let Some(ref locale) = resolved.locale {
                overrides.push(Some(
                    page.send("Emulation.setLocaleOverride", json!({ "locale": locale })),
                ));
            }
            if let Some(ref tz) = resolved.timezone {
                overrides.push(Some(
                    page.send("Emulation.setTimezoneOverride", json!({ "timezoneId": tz })),
                ));
            }
            if let Some([lat, lon]) = resolved.geolocation {
                overrides.push(Some(page.send(
                    "Emulation.setGeolocationOverride",
                    json!({ "latitude": lat, "longitude": lon, "accuracy": 100.0 }),
                )));
            }
            if let Some(ref ua) = resolved.user_agent {
                overrides.push(Some(
                    page.send("Network.setUserAgentOverride", json!({ "userAgent": ua })),
                ));
            }
            if let Some(screen) = resolved
                .fingerprint
                .as_ref()
                .and_then(|fp| fp.get("screen"))
                && let (Some(width), Some(height)) = (
                    screen.get("width").and_then(Value::as_u64),
                    screen.get("height").and_then(Value::as_u64),
                )
            {
                let dpr = screen
                    .get("pixel_ratio")
                    .or_else(|| screen.get("deviceScaleFactor"))
                    .and_then(Value::as_f64)
                    .unwrap_or(1.0);
                overrides.push(Some(page.send(
                    "Emulation.setDeviceMetricsOverride",
                    json!({
                        "width": width,
                        "height": height,
                        "deviceScaleFactor": dpr,
                        "mobile": false,
                    }),
                )));
            }
            if !overrides.is_empty() {
                JoinAll { futures: overrides }.await;
            }
        } else if let Some(identity_script) = identity::non_cdp_identity_script(&resolved) {
            page.add_init_script(&identity_script).await?;
        }
        Ok(())
    }

    async fn after_navigate(&self, page: &dyn PageHandle, outcome: &NavOutcome) -> Result<()> {
        self.record_tab(&outcome.url);
        if let Some((origin, st)) = flow::snapshot_page_storage(page).await? {
            self.record_storage(origin, st);
        }
        Ok(())
    }

    async fn before_close(&self, browser: &dyn BrowserHandle) -> Result<()> {
        if self.config.save_on_close && self.store.is_some() {
            drop(self.save_container(browser).await?);
        }
        Ok(())
    }

    async fn on_close(&self) -> Result<()> {
        #[cfg(feature = "crx")]
        self.crx_state.clear();
        Ok(())
    }
}
