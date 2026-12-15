//! Fake browser contexts and tabs that count how many of them are alive.
//!
//! [`RecordingBrowserBuilder::contexts`] turns on `new_context` and `new_page`.
//! Contexts and tabs the plugin opens are fakes that write down what happens to
//! them, and the browser counts how many are open at once, so a test can check
//! that a plugin keeps to its concurrency limit and closes what it opens.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use seleniumbase_rs_plugin::{
    ContextHandle, ContextId, ContextSettings, Engine, PageHandle, PageId, Result, async_trait,
};
use serde_json::Value;

use crate::page::{Call, Recorder, RecordingPage};

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Counts {
    pub(crate) contexts_live: usize,
    pub(crate) contexts_max: usize,
    pub(crate) contexts_made: usize,
    pub(crate) pages_live: usize,
    pub(crate) pages_max: usize,
    pub(crate) pages_made: usize,
}

/// What the browser keeps count of.
#[derive(Debug, Default)]
pub(crate) struct World {
    counts: Mutex<Counts>,
}

impl World {
    pub(crate) fn counts(&self) -> MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn open_context(&self) -> usize {
        let mut counts = self.counts();
        counts.contexts_live += 1;
        counts.contexts_made += 1;
        counts.contexts_max = counts.contexts_max.max(counts.contexts_live);
        counts.contexts_made
    }

    pub(crate) fn open_page(&self) -> usize {
        let mut counts = self.counts();
        counts.pages_live += 1;
        counts.pages_made += 1;
        counts.pages_max = counts.pages_max.max(counts.pages_live);
        counts.pages_made
    }

    pub(crate) fn close_pages(&self, count: usize) {
        let mut counts = self.counts();
        counts.pages_live = counts.pages_live.saturating_sub(count);
    }
}

/// A fake browser context. Cloning gives another handle to the same context.
#[derive(Clone, Debug)]
pub struct FakeContext {
    pub(crate) id: ContextId,
    pub(crate) settings: ContextSettings,
    pub(crate) world: Arc<World>,
    pub(crate) recorder: Arc<Recorder>,
    pub(crate) open_pages: Arc<AtomicUsize>,
    pub(crate) disposed: Arc<AtomicBool>,
    pub(crate) pages: Arc<Mutex<Vec<RecordingPage>>>,
}

impl FakeContext {
    /// The settings the context was made with.
    #[must_use]
    pub fn settings(&self) -> &ContextSettings {
        &self.settings
    }

    /// Whether `dispose` was called.
    #[must_use]
    pub fn disposed(&self) -> bool {
        self.disposed.load(Ordering::SeqCst)
    }

    /// The tabs opened in this context, in order.
    #[must_use]
    pub fn pages(&self) -> Vec<RecordingPage> {
        self.pages
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// What was asked of the context itself: [`Call::NewPage`] and
    /// [`Call::Dispose`].
    #[must_use]
    pub fn calls(&self) -> Vec<Call> {
        self.recorder.calls()
    }
}

#[async_trait]
impl ContextHandle for FakeContext {
    fn id(&self) -> &ContextId {
        &self.id
    }

    async fn new_page<'a>(&'a self, url: Option<&str>) -> Result<Box<dyn PageHandle + 'a>> {
        self.recorder.record(Call::NewPage(url.map(str::to_owned)));
        self.recorder.answer("new_page")?;
        let serial = self.world.open_page();
        self.open_pages.fetch_add(1, Ordering::SeqCst);
        let page = RecordingPage::builder()
            .id(PageId::new(format!("{}-page-{serial}", self.id)))
            .build()
            .in_context(self.id.clone());
        self.pages
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(page.clone());
        Ok(Box::new(CountedPage {
            page,
            world: Arc::clone(&self.world),
            open_pages: Some(Arc::clone(&self.open_pages)),
            closed: AtomicBool::new(false),
        }))
    }

    async fn dispose(&self) -> Result<()> {
        self.recorder.record(Call::Dispose);
        self.recorder.answer("dispose")?;
        if !self.disposed.swap(true, Ordering::SeqCst) {
            let mut counts = self.world.counts();
            counts.contexts_live = counts.contexts_live.saturating_sub(1);
            drop(counts);
            self.world
                .close_pages(self.open_pages.swap(0, Ordering::SeqCst));
        }
        Ok(())
    }
}

/// Takes one off `counter` unless it is zero; says whether it did.
fn take_one(counter: &AtomicUsize) -> bool {
    let mut current = counter.load(Ordering::SeqCst);
    while current > 0 {
        match counter.compare_exchange(current, current - 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
    false
}

/// A recording tab that gives its place back to the count when it is closed.
pub(crate) struct CountedPage {
    pub(crate) page: RecordingPage,
    pub(crate) world: Arc<World>,
    pub(crate) open_pages: Option<Arc<AtomicUsize>>,
    pub(crate) closed: AtomicBool,
}

#[async_trait]
impl PageHandle for CountedPage {
    fn engine(&self) -> Engine {
        self.page.engine()
    }

    fn id(&self) -> PageId {
        PageHandle::id(&self.page)
    }

    fn context(&self) -> Option<ContextId> {
        PageHandle::context(&self.page)
    }

    async fn send(&self, method: &str, params: Value) -> Result<Value> {
        self.page.send(method, params).await
    }

    async fn add_init_script(&self, source: &str) -> Result<()> {
        self.page.add_init_script(source).await
    }

    async fn evaluate(&self, expression: &str) -> Result<Value> {
        self.page.evaluate(expression).await
    }

    async fn url(&self) -> Result<String> {
        self.page.url().await
    }

    async fn navigate(&self, url: &str) -> Result<()> {
        self.page.navigate(url).await
    }

    async fn block_urls(&self, patterns: &[String]) -> Result<()> {
        self.page.block_urls(patterns).await
    }

    async fn close(&self) -> Result<()> {
        self.page.close().await?;
        if !self.closed.swap(true, Ordering::SeqCst) {
            // Skip decrement if the owning context was already disposed so pages are not double-counted.
            let counted = self.open_pages.as_ref().is_none_or(|open| take_one(open));
            if counted {
                self.world.close_pages(1);
            }
        }
        Ok(())
    }
}
