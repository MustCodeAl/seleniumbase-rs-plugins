//! Label-based sync and async request router modeled after `crawlee.router.Router`.

use std::collections::BTreeMap;
use std::fmt;

use seleniumbase_rs_plugin::{Result, async_trait};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::request::{CrawlRequest, EnqueueFilter};
use super::session_pool::CrawlSession;
use super::storages::{Dataset, EnqueueReport, KeyValueStore, RequestQueue, StorageError};

/// Control-flow verdict returned by a middleware or route handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RouteOutcome {
    /// Proceed to the next middleware or matched route handler.
    Continue,
    /// Request was fully handled by a route handler.
    Handled,
    /// Short-circuit remaining middleware and route handlers without error.
    Stop,
}

/// Execution context passed to middleware and route handlers during [`CrawlRouter::dispatch`].
#[derive(Debug)]
pub struct CrawlContext<'a> {
    request: CrawlRequest,
    queue: &'a mut RequestQueue,
    dataset: &'a mut Dataset,
    kv_store: &'a mut KeyValueStore,
    session: Option<&'a mut CrawlSession>,
}

impl<'a> CrawlContext<'a> {
    /// Builds a [`CrawlContext`] borrowing the crawl storages and optional active session.
    #[must_use]
    pub fn new(
        request: CrawlRequest,
        queue: &'a mut RequestQueue,
        dataset: &'a mut Dataset,
        kv_store: &'a mut KeyValueStore,
        session: Option<&'a mut CrawlSession>,
    ) -> Self {
        Self {
            request,
            queue,
            dataset,
            kv_store,
            session,
        }
    }

    /// Returns the active [`CrawlRequest`] being routed.
    #[must_use]
    pub const fn request(&self) -> &CrawlRequest {
        &self.request
    }

    /// Returns the routing label of the active request, if any.
    #[must_use]
    pub fn label(&self) -> Option<&str> {
        self.request.label.as_deref()
    }

    /// Filters raw discovered `links` using `filter` and enqueues them into the
    /// borrowed [`RequestQueue`], returning counts of added vs. deduplicated links.
    pub fn enqueue_links(&mut self, links: &[String], filter: &EnqueueFilter) -> EnqueueReport {
        let filtered = filter.filter_links(&self.request, links);
        self.queue.add_requests(filtered)
    }

    /// Enqueues a single explicit [`CrawlRequest`] into the borrowed [`RequestQueue`].
    pub fn enqueue_request(&mut self, request: CrawlRequest) -> bool {
        self.queue.add_request(request)
    }

    /// Appends one structured JSON record to the borrowed [`Dataset`].
    pub fn push_data(&mut self, item: Value) {
        self.dataset.push_data(item);
    }

    /// Serializes `value` as JSON and writes it under `key` in the borrowed [`KeyValueStore`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if `key` is invalid or serialization/disk persistence fails.
    pub fn set_value<T: Serialize>(
        &mut self,
        key: &str,
        value: &T,
    ) -> std::result::Result<(), StorageError> {
        self.kv_store.set_json(key, value)
    }

    /// Reads and deserializes a JSON value from the borrowed [`KeyValueStore`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if `key` is invalid or JSON decoding fails.
    pub fn get_value<T: DeserializeOwned>(
        &self,
        key: &str,
    ) -> std::result::Result<Option<T>, StorageError> {
        self.kv_store.get_json(key)
    }

    /// Returns a shared view of the active [`CrawlSession`], if one was attached.
    #[must_use]
    pub fn session(&self) -> Option<&CrawlSession> {
        self.session.as_deref()
    }

    /// Returns a mutable view of the active [`CrawlSession`], if one was attached.
    #[must_use]
    pub fn session_mut(&mut self) -> Option<&mut CrawlSession> {
        self.session.as_deref_mut()
    }
}

/// Async route or middleware handler invoked by [`CrawlRouter`].
#[async_trait]
pub trait RouteHandler: Send + Sync {
    /// Processes `ctx` and returns a [`RouteOutcome`].
    ///
    /// # Errors
    ///
    /// Returns [`seleniumbase_rs_plugin::PluginError`] if handling fails.
    async fn handle(&self, ctx: &mut CrawlContext<'_>) -> Result<RouteOutcome>;
}

struct SyncHandler<F>(F);

#[async_trait]
impl<F> RouteHandler for SyncHandler<F>
where
    F: Fn(&mut CrawlContext<'_>) -> Result<RouteOutcome> + Send + Sync,
{
    async fn handle(&self, ctx: &mut CrawlContext<'_>) -> Result<RouteOutcome> {
        (self.0)(ctx)
    }
}

/// Label-based request router supporting sync and async middleware, named label
/// handlers, and a fallback default handler.
#[derive(Default)]
pub struct CrawlRouter {
    middlewares: Vec<Box<dyn RouteHandler>>,
    handlers: BTreeMap<String, Box<dyn RouteHandler>>,
    default: Option<Box<dyn RouteHandler>>,
}

impl fmt::Debug for CrawlRouter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let labels: Vec<&str> = self.handlers.keys().map(String::as_str).collect();
        f.debug_struct("CrawlRouter")
            .field("middlewares", &self.middlewares.len())
            .field("labels", &labels)
            .field("has_default", &self.default.is_some())
            .finish()
    }
}

impl CrawlRouter {
    /// Creates an empty [`CrawlRouter`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a synchronous middleware executed before label dispatch in FIFO order.
    #[must_use]
    pub fn use_middleware<F>(mut self, middleware: F) -> Self
    where
        F: Fn(&mut CrawlContext<'_>) -> Result<RouteOutcome> + Send + Sync + 'static,
    {
        self.middlewares.push(Box::new(SyncHandler(middleware)));
        self
    }

    /// Registers an async [`RouteHandler`] middleware executed before label dispatch.
    #[must_use]
    pub fn use_async_middleware(mut self, middleware: impl RouteHandler + 'static) -> Self {
        self.middlewares.push(Box::new(middleware));
        self
    }

    /// Registers a synchronous fallback handler used when a request has no label
    /// or its label has no specific handler.
    #[must_use]
    pub fn default_handler<F>(mut self, handler: F) -> Self
    where
        F: Fn(&mut CrawlContext<'_>) -> Result<RouteOutcome> + Send + Sync + 'static,
    {
        self.default = Some(Box::new(SyncHandler(handler)));
        self
    }

    /// Registers an async fallback [`RouteHandler`].
    #[must_use]
    pub fn default_async_handler(mut self, handler: impl RouteHandler + 'static) -> Self {
        self.default = Some(Box::new(handler));
        self
    }

    /// Registers a synchronous handler for requests whose `label` equals `label`.
    #[must_use]
    pub fn handler<F>(mut self, label: impl Into<String>, handler: F) -> Self
    where
        F: Fn(&mut CrawlContext<'_>) -> Result<RouteOutcome> + Send + Sync + 'static,
    {
        self.handlers
            .insert(label.into(), Box::new(SyncHandler(handler)));
        self
    }

    /// Registers an async [`RouteHandler`] for requests whose `label` equals `label`.
    #[must_use]
    pub fn async_handler(
        mut self,
        label: impl Into<String>,
        handler: impl RouteHandler + 'static,
    ) -> Self {
        self.handlers.insert(label.into(), Box::new(handler));
        self
    }

    /// Returns the sorted list of registered handler labels.
    #[must_use]
    pub fn labels(&self) -> Vec<&str> {
        self.handlers.keys().map(String::as_str).collect()
    }

    /// Dispatches `ctx` through every registered middleware, then invokes the handler
    /// matching `ctx.request().label` or falls back to [`Self::default_handler`].
    ///
    /// # Errors
    ///
    /// Propagates any error returned by a middleware or route handler.
    pub async fn dispatch(&self, ctx: &mut CrawlContext<'_>) -> Result<RouteOutcome> {
        for middleware in &self.middlewares {
            let outcome = middleware.handle(ctx).await?;
            if outcome != RouteOutcome::Continue {
                return Ok(outcome);
            }
        }

        if let Some(label) = ctx.label()
            && let Some(handler) = self.handlers.get(label)
        {
            return handler.handle(ctx).await;
        }

        if let Some(default) = &self.default {
            return default.handle(ctx).await;
        }

        Ok(RouteOutcome::Continue)
    }
}
