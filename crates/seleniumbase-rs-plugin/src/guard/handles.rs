//! Guarded browser, context, and page handle wrappers.

use std::fmt;
use std::ops::Deref;

use async_trait::async_trait;
use serde_json::{Value, json};

use super::cdp::cdp_policy;
use crate::capability::{Capability, CapabilitySet, RawKind};
use crate::error::{PluginError, Result};
use crate::handles::{
    BrowserFamily, BrowserHandle, BrowserId, ContextHandle, ContextId, ContextSettings, Engine,
    ExtensionWorker, LoadedExtension, PageHandle, PageId,
};
use crate::timer::Clock;

/// Where in the hooks a handle was handed out, for the re-entrancy rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    /// A hook in which navigating and opening things is allowed.
    Free,
    /// `before_navigate`: a navigation here would run it again.
    BeforeNavigate,
    /// A page or context hook (named): opening a tab or context here would
    /// run the hooks of the tab or context again.
    Hook(&'static str),
}

impl Scope {
    fn hook(self) -> &'static str {
        match self {
            Self::Free => "a hook",
            Self::BeforeNavigate => "before_navigate",
            Self::Hook(name) => name,
        }
    }
}

/// What a guarded `send` does with a command.
enum Vet {
    /// Send it as it is.
    Forward,
    /// Block these URL patterns through `block_urls` instead.
    BlockUrls(Vec<String>),
}

/// A handle's owner and the rules that apply to it.
#[derive(Clone)]
pub(crate) struct GuardPolicy<'a> {
    pub(crate) plugin: &'a str,
    pub(crate) grants: &'a CapabilitySet,
    pub(crate) clock: Option<Clock>,
    pub(crate) context_proxy_seal_owner: Option<&'a str>,
}

#[derive(Clone)]
struct Rules<'a> {
    policy: GuardPolicy<'a>,
    scope: Scope,
}

impl<'a> Rules<'a> {
    fn plugin(&self) -> &'a str {
        self.policy.plugin
    }

    /// The rules for a handle this plugin made through another one: opening
    /// things from it is not the hook's business any more.
    fn free(self) -> Self {
        Self {
            scope: Scope::Free,
            ..self
        }
    }

    fn denied(&self, what: impl fmt::Display, reason: &str) -> PluginError {
        crate::error::denied(self.plugin(), what, reason)
    }

    /// Whether the plugin may use `method`: the host does not keep it, and the
    /// plugin holds what [`cdp_policy::required`] says (or `raw:cdp` for CDP).
    fn check_command(&self, method: &str, params: &Value) -> Result<()> {
        if let Some(reason) = cdp_policy::host_owned(method) {
            return Err(self.denied(method, reason));
        }
        let grants = self.policy.grants;
        if !cdp_policy::is_bidi_method(method) && grants.covers(&Capability::Raw(RawKind::Cdp)) {
            return Ok(());
        }
        for needed in cdp_policy::required(method, params) {
            if !grants.covers(&needed) {
                return Err(self.denied(&needed, &format!("`{method}` needs it")));
            }
        }
        Ok(())
    }

    fn refuse_navigate(&self, operation: &'static str) -> Result<()> {
        if self.scope == Scope::BeforeNavigate {
            return Err(self.reentrant(operation));
        }
        Ok(())
    }

    fn refuse_spawn(&self, operation: &'static str) -> Result<()> {
        if self.scope == Scope::Free {
            Ok(())
        } else {
            Err(self.reentrant(operation))
        }
    }

    fn reentrant(&self, operation: &'static str) -> PluginError {
        PluginError::Reentrant {
            plugin: self.plugin().to_owned(),
            operation,
            hook: self.scope.hook(),
        }
    }

    /// A raw context proxy while another plugin has sealed the proxy of new
    /// contexts: the hooks that enforce the seal would not run for it.
    fn check_context_proxy_seal(&self) -> Result<()> {
        match self.policy.context_proxy_seal_owner {
            Some(owner) => Err(PluginError::Sealed {
                field: "context.proxy",
                a: owner.to_owned(),
                b: self.plugin().to_owned(),
            }),
            None => Ok(()),
        }
    }

    /// Decides what a raw command becomes.
    fn vet_send(&self, method: &str, params: &Value) -> Result<Vet> {
        self.check_command(method, params)?;
        if method == "Target.createBrowserContext" && cdp_policy::carries_proxy(params) {
            self.check_context_proxy_seal()?;
        }
        if method == "Page.navigate" {
            self.refuse_navigate("Page.navigate")?;
        }
        if method == "browsingContext.navigate" {
            self.refuse_navigate("browsingContext.navigate")?;
        }
        if method == "Network.setBlockedURLs" {
            return Ok(Vet::BlockUrls(self.blocked_urls(params)?));
        }
        Ok(Vet::Forward)
    }

    fn blocked_urls(&self, params: &Value) -> Result<Vec<String>> {
        let urls = params
            .get("urls")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                PluginError::other(format!(
                    "plugin `{}`: `Network.setBlockedURLs` needs a `urls` array of strings",
                    self.plugin()
                ))
            })?;
        urls.iter()
            .map(|url| {
                url.as_str().map(str::to_owned).ok_or_else(|| {
                    PluginError::other(format!(
                        "plugin `{}`: `Network.setBlockedURLs` needs a `urls` array of strings",
                        self.plugin()
                    ))
                })
            })
            .collect()
    }

    /// Blocking URLs is interception: the plugin needs `net.intercept` or the
    /// `Network` domain.
    fn check_block_urls(&self) -> Result<()> {
        let grants = self.policy.grants;
        if grants.covers(&Capability::NetIntercept)
            || grants.covers(&Capability::Cdp("Network".into()))
        {
            Ok(())
        } else {
            Err(self.denied(
                Capability::NetIntercept,
                "`block_urls` needs it, or `cdp:Network`",
            ))
        }
    }
}

/// A handle or a borrowed one.
enum Held<'a, H: ?Sized> {
    Borrowed(&'a H),
    Owned(Box<H>),
}

impl<H: ?Sized> Deref for Held<'_, H> {
    type Target = H;

    fn deref(&self) -> &H {
        match self {
            Self::Borrowed(handle) => handle,
            Self::Owned(handle) => handle,
        }
    }
}

/// A handle as one plugin sees it: the host's [`BrowserHandle`],
/// [`PageHandle`] or [`ContextHandle`] behind three rules: a command needs the capabilities [`cdp_policy::required`] names, the commands of [`cdp_policy::host_owned`] are refused, and a handle may not start the hook it is in again ([`PluginError::Reentrant`]).
///
///
/// [`PluginSet`](crate::PluginSet) makes one for each plugin and each hook; a plugin never holds
/// the host's own handle. The handles it opens through a guarded handle are
/// guarded too. A host that calls a plugin outside the hooks, such as a task,
/// makes the guarded handle with [`PluginSet::guarded_browser`](crate::PluginSet::guarded_browser),
/// [`PluginSet::guarded_page`](crate::PluginSet::guarded_page) or [`PluginSet::guarded_context`](crate::PluginSet::guarded_context).
pub struct Guarded<'a, H: ?Sized + 'a> {
    inner: Held<'a, H>,
    rules: Rules<'a>,
}

impl<H: ?Sized> fmt::Debug for Guarded<'_, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Guarded")
            .field("plugin", &self.rules.plugin())
            .field("scope", &self.rules.scope)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl<H: PageHandle + ?Sized> PageHandle for Guarded<'_, H> {
    fn engine(&self) -> Engine {
        self.inner.engine()
    }

    fn family(&self) -> BrowserFamily {
        self.inner.family()
    }

    async fn send(&self, method: &str, params: Value) -> Result<Value> {
        match self.rules.vet_send(method, &params)? {
            Vet::Forward => self.inner.send(method, params).await,
            Vet::BlockUrls(patterns) => match self.inner.block_urls(&patterns).await {
                // Fall back to direct send because this tab does not track per-plugin block lists.
                Err(PluginError::NotSupported(_)) => self.inner.send(method, params).await,
                other => other.map(|()| json!({})),
            },
        }
    }

    async fn add_init_script(&self, source: &str) -> Result<()> {
        self.rules
            .check_command("Page.addScriptToEvaluateOnNewDocument", &Value::Null)?;
        self.inner.add_init_script(source).await
    }

    async fn evaluate(&self, expression: &str) -> Result<Value> {
        self.rules.check_command("Runtime.evaluate", &Value::Null)?;
        self.inner.evaluate(expression).await
    }

    fn id(&self) -> PageId {
        self.inner.id()
    }

    fn context(&self) -> Option<ContextId> {
        self.inner.context()
    }

    async fn url(&self) -> Result<String> {
        self.inner.url().await
    }

    async fn navigate(&self, url: &str) -> Result<()> {
        self.rules.check_command("Page.navigate", &Value::Null)?;
        self.rules.refuse_navigate("navigate")?;
        self.inner.navigate(url).await
    }

    async fn block_urls(&self, patterns: &[String]) -> Result<()> {
        self.rules.check_block_urls()?;
        self.inner.block_urls(patterns).await
    }

    async fn close(&self) -> Result<()> {
        self.inner.close().await
    }
}

#[async_trait]
impl<H: BrowserHandle + ?Sized> BrowserHandle for Guarded<'_, H> {
    fn engine(&self) -> Engine {
        self.inner.engine()
    }

    fn family(&self) -> BrowserFamily {
        self.inner.family()
    }

    fn id(&self) -> BrowserId {
        self.inner.id()
    }

    fn extensions(&self) -> Vec<LoadedExtension> {
        self.inner.extensions()
    }

    async fn extension_workers(&self) -> Result<Vec<ExtensionWorker>> {
        if !self
            .rules
            .policy
            .grants
            .covers(&Capability::LaunchExtensions)
        {
            return Err(self
                .rules
                .denied(Capability::LaunchExtensions, "`extension_workers` needs it"));
        }
        self.inner.extension_workers().await
    }

    /// The set's clock, or the host handle's own when the set has no timer, and
    /// only for a plugin that holds [`Capability::Clock`].
    fn clock(&self) -> Option<Clock> {
        if !self.rules.policy.grants.covers(&Capability::Clock) {
            return None;
        }
        self.rules
            .policy
            .clock
            .clone()
            .or_else(|| self.inner.clock())
    }

    async fn new_context<'b>(
        &'b self,
        settings: ContextSettings,
    ) -> Result<Box<dyn ContextHandle + 'b>> {
        self.rules.refuse_spawn("new_context")?;
        self.rules.check_command(
            "Target.createBrowserContext",
            &json!({ "proxyServer": settings.proxy }),
        )?;
        let context = self.inner.new_context(settings).await?;
        Ok(Box::new(Guarded {
            inner: Held::Owned(context),
            rules: self.rules.clone().free(),
        }))
    }

    async fn new_page<'b>(&'b self, url: Option<&str>) -> Result<Box<dyn PageHandle + 'b>> {
        open_guarded_page(self.rules.clone(), url, self.inner.new_page(url)).await
    }

    async fn send(&self, method: &str, params: Value) -> Result<Value> {
        match self.rules.vet_send(method, &params)? {
            Vet::Forward => self.inner.send(method, params).await,
            Vet::BlockUrls(_) => Err(self.rules.denied(
                method,
                "a browser-level command cannot block URLs; use a tab's `block_urls`",
            )),
        }
    }
}

#[async_trait]
impl<H: ContextHandle + ?Sized> ContextHandle for Guarded<'_, H> {
    fn id(&self) -> &ContextId {
        self.inner.id()
    }

    async fn new_page<'b>(&'b self, url: Option<&str>) -> Result<Box<dyn PageHandle + 'b>> {
        open_guarded_page(self.rules.clone(), url, self.inner.new_page(url)).await
    }

    async fn dispose(&self) -> Result<()> {
        self.inner.dispose().await
    }
}

impl<'a, H: ?Sized + 'a> Guarded<'a, H> {
    pub(crate) fn wrap(inner: &'a H, policy: GuardPolicy<'a>, scope: Scope) -> Self {
        Self {
            inner: Held::Borrowed(inner),
            rules: Rules { policy, scope },
        }
    }
}

async fn open_guarded_page<'b, F>(
    rules: Rules<'b>,
    url: Option<&str>,
    open: F,
) -> Result<Box<dyn PageHandle + 'b>>
where
    F: std::future::Future<Output = Result<Box<dyn PageHandle + 'b>>>,
{
    rules.refuse_spawn("new_page")?;
    if url.is_some() {
        rules.check_command("Page.navigate", &Value::Null)?;
    }
    let page = open.await?;
    Ok(Box::new(Guarded {
        inner: Held::Owned(page),
        rules: rules.free(),
    }))
}
