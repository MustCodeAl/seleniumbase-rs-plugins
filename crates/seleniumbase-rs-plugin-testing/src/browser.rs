//! Recording fake browser and builder.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};

use seleniumbase_rs_plugin::{
    BrowserFamily, BrowserHandle, Clock, ContextHandle, ContextId, ContextSettings, Engine,
    ExtensionWorker, LoadedExtension, PageHandle, PageId, PluginError, Result, async_trait,
};
use serde_json::Value;

use crate::contexts::{CountedPage, Counts, FakeContext, World};
use crate::page::{Call, Recorder, RecordingPage};

/// The answers of [`BrowserHandle::extension_workers`]: one snapshot for each
/// call, the last one repeating.
#[derive(Debug, Default)]
struct WorkerScript {
    snapshots: Vec<Vec<ExtensionWorker>>,
    next: usize,
}

/// A fake browser that records what a plugin asks of it.
#[derive(Debug)]
pub struct RecordingBrowser {
    engine: Engine,
    family: BrowserFamily,
    recorder: Arc<Recorder>,
    world: Option<Arc<World>>,
    extensions: Vec<LoadedExtension>,
    workers: Mutex<WorkerScript>,
    clock: Option<Clock>,

    made_contexts: Mutex<Vec<FakeContext>>,
    made_pages: Mutex<Vec<RecordingPage>>,
}

impl Default for RecordingBrowser {
    fn default() -> Self {
        Self::new()
    }
}

/// Builds a [`RecordingBrowser`]. [`RecordingBrowser::builder`] starts from
/// [`RecordingBrowser::new`]; [`RecordingBrowser::into_builder`] starts from a
/// browser that already exists. `failing` and `replying` stay on the browser.
#[must_use = "a builder does nothing until `build` is called"]
#[derive(Debug, Default)]
pub struct RecordingBrowserBuilder {
    browser: RecordingBrowser,
}

impl RecordingBrowserBuilder {
    /// Lets plugins open contexts and tabs (`BrowserHandle::new_context` and
    /// `BrowserHandle::new_page`) and counts them.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn contexts(mut self) -> Self {
        self.browser.world = Some(Arc::new(World::default()));
        self
    }

    /// Sets the extensions `BrowserHandle::extensions` reports.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn extensions(mut self, extensions: Vec<LoadedExtension>) -> Self {
        self.browser.extensions = extensions;
        self
    }

    /// Scripts [`BrowserHandle::extension_workers`]: the first call answers
    /// with the first snapshot, the second with the second, and the last one
    /// repeats. Without a script the call answers
    /// [`PluginError::NotSupported`], as a host without the query does.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn workers(mut self, snapshots: Vec<Vec<ExtensionWorker>>) -> Self {
        self.browser.workers = Mutex::new(WorkerScript { snapshots, next: 0 });
        self
    }

    /// Gives the browser a clock, which [`BrowserHandle::clock`] reports. A
    /// browser reached through a plugin set reports the set's clock first.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn clock(mut self, clock: Clock) -> Self {
        self.browser.clock = Some(clock);
        self
    }

    /// Finalizes and returns the configured [`RecordingBrowser`] fake.
    #[must_use]
    pub fn build(self) -> RecordingBrowser {
        self.browser
    }
}

impl RecordingBrowser {
    /// A fake Chromium browser on the pure CDP engine.
    #[must_use]
    pub fn new() -> Self {
        Self::of(Engine::Cdp, BrowserFamily::Chromium)
    }

    /// A fake browser of `family` on `engine`.
    #[must_use]
    pub fn of(engine: Engine, family: BrowserFamily) -> Self {
        Self {
            engine,
            family,
            recorder: Arc::default(),
            world: None,
            extensions: Vec::new(),
            workers: Mutex::default(),
            clock: None,
            made_contexts: Mutex::default(),
            made_pages: Mutex::default(),
        }
    }

    /// A builder that starts from [`new`](Self::new).
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn builder() -> RecordingBrowserBuilder {
        RecordingBrowserBuilder::default()
    }

    /// A builder that starts from this browser.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn into_builder(self) -> RecordingBrowserBuilder {
        RecordingBrowserBuilder { browser: self }
    }

    /// Makes the browser-level command `method` answer with `reply` (otherwise
    /// `null`).
    #[must_use]
    pub fn replying(self, method: &str, reply: Value) -> Self {
        self.recorder.set_reply(method, reply);
        self
    }

    /// Everything the plugins asked for, in order.
    #[must_use]
    pub fn calls(&self) -> Vec<Call> {
        self.recorder.calls()
    }
}

#[async_trait]
impl BrowserHandle for RecordingBrowser {
    fn engine(&self) -> Engine {
        self.engine
    }

    fn family(&self) -> BrowserFamily {
        self.family
    }

    fn extensions(&self) -> Vec<LoadedExtension> {
        self.extensions.clone()
    }

    async fn extension_workers(&self) -> Result<Vec<ExtensionWorker>> {
        self.recorder.record(Call::ExtensionWorkers);
        self.recorder.answer("extension_workers")?;
        let mut script = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(last) = script.snapshots.len().checked_sub(1) else {
            return Err(PluginError::unsupported("extension_workers"));
        };
        let at = script.next.min(last);
        script.next = at + 1;
        Ok(script.snapshots[at].clone())
    }

    fn clock(&self) -> Option<Clock> {
        self.clock.clone()
    }

    async fn new_context<'a>(
        &'a self,
        settings: ContextSettings,
    ) -> Result<Box<dyn ContextHandle + 'a>> {
        Ok(Box::new(self.make_context(settings)?))
    }

    async fn new_page<'a>(&'a self, url: Option<&str>) -> Result<Box<dyn PageHandle + 'a>> {
        self.make_page(url)
    }

    async fn send(&self, method: &str, params: Value) -> Result<Value> {
        self.recorder.record(Call::Send(method.to_owned(), params));
        self.recorder.answer(method)
    }
}

impl RecordingBrowser {
    /// Makes `method` (`"new_context"`, `"new_page"`, `"dispose"`, `"extension_workers"` or a protocol
    /// command) answer with an error.
    #[must_use]
    pub fn failing(self, method: &str) -> Self {
        self.recorder.set_failing(method);
        self
    }

    fn count<T>(&self, read: impl FnOnce(Counts) -> T) -> T {
        let counts = self
            .world
            .as_ref()
            .map_or_else(Counts::default, |world| *world.counts());
        read(counts)
    }

    /// Contexts open now.
    #[must_use]
    pub fn live_contexts(&self) -> usize {
        self.count(|c| c.contexts_live)
    }

    /// The most contexts that were ever open at once.
    #[must_use]
    pub fn max_live_contexts(&self) -> usize {
        self.count(|c| c.contexts_max)
    }

    /// Contexts made in all.
    #[must_use]
    pub fn contexts_made(&self) -> usize {
        self.count(|c| c.contexts_made)
    }

    /// Tabs open now, in contexts or not.
    #[must_use]
    pub fn live_pages(&self) -> usize {
        self.count(|c| c.pages_live)
    }

    /// The most tabs that were ever open at once.
    #[must_use]
    pub fn max_live_pages(&self) -> usize {
        self.count(|c| c.pages_max)
    }

    /// Tabs opened in all.
    #[must_use]
    pub fn pages_made(&self) -> usize {
        self.count(|c| c.pages_made)
    }

    /// The contexts made so far, in order.
    #[must_use]
    pub fn contexts(&self) -> Vec<FakeContext> {
        self.made_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The tabs opened outside any context, in order.
    #[must_use]
    pub fn pages(&self) -> Vec<RecordingPage> {
        self.made_pages
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn make_context(&self, settings: ContextSettings) -> Result<FakeContext> {
        self.recorder.record(Call::NewContext(settings.clone()));
        self.recorder.answer("new_context")?;
        let world = self
            .world
            .as_ref()
            .ok_or_else(|| PluginError::unsupported("new_context"))?;
        let serial = world.open_context();
        let context = FakeContext {
            id: ContextId::new(format!("context-{serial}")),
            settings,
            world: Arc::clone(world),
            recorder: Arc::default(),
            open_pages: Arc::default(),
            disposed: Arc::default(),
            pages: Arc::default(),
        };
        self.made_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(context.clone());
        Ok(context)
    }

    pub(crate) fn make_page(&self, url: Option<&str>) -> Result<Box<dyn PageHandle + '_>> {
        self.recorder.record(Call::NewPage(url.map(str::to_owned)));
        self.recorder.answer("new_page")?;
        let world = self
            .world
            .as_ref()
            .ok_or_else(|| PluginError::unsupported("new_page"))?;
        let serial = world.open_page();
        let page = RecordingPage::builder()
            .id(PageId::new(format!("page-{serial}")))
            .build();
        self.made_pages
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(page.clone());
        Ok(Box::new(CountedPage {
            page,
            world: Arc::clone(world),
            open_pages: None,
            closed: AtomicBool::new(false),
        }))
    }
}
