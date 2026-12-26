//! Runtime-agnostic blocking I/O offloading and future joining helpers.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use seleniumbase_rs_plugin::{PluginError, Result};

struct BlockingState<T> {
    done: bool,
    result: Option<T>,
    waker: Option<Waker>,
}

struct WakeOnDrop<T> {
    state: Arc<Mutex<BlockingState<T>>>,
}

impl<T> Drop for WakeOnDrop<T> {
    fn drop(&mut self) {
        let waker = {
            let mut guard = seleniumbase_rs_plugin::lock_unpoisoned(&self.state);
            guard.done = true;
            guard.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

struct BlockingOp<T> {
    state: Arc<Mutex<BlockingState<T>>>,
}

impl<T> Future for BlockingOp<T> {
    type Output = Option<T>;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = seleniumbase_rs_plugin::lock_unpoisoned(&self.state);
        if guard.done {
            Poll::Ready(guard.result.take())
        } else {
            guard.waker = Some(context.waker().clone());
            Poll::Pending
        }
    }
}

/// Runs a blocking closure on a short-lived background thread without depending
/// on a specific async runtime.
///
/// # Errors
///
/// Returns [`PluginError`] when spawning the worker thread fails, when `work`
/// returns an error, or when the worker thread terminates unexpectedly.
pub(crate) async fn spawn_blocking_io<T, F>(work: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let state: Arc<Mutex<BlockingState<Result<T>>>> = Arc::new(Mutex::new(BlockingState {
        done: false,
        result: None,
        waker: None,
    }));
    let worker_state = Arc::clone(&state);
    std::thread::Builder::new()
        .name("sbrs-browser-io".to_owned())
        .spawn(move || {
            let _notify = WakeOnDrop {
                state: Arc::clone(&worker_state),
            };
            let outcome = work();
            let mut guard = seleniumbase_rs_plugin::lock_unpoisoned(&worker_state);
            guard.result = Some(outcome);
            drop(guard);
        })
        .map_err(|error| PluginError::with_source("browser: spawn blocking I/O thread", error))?;

    BlockingOp { state }
        .await
        .unwrap_or_else(|| Err(PluginError::other("browser: blocking I/O worker panicked")))
}

/// Polls a small vector of homogeneous `Unpin` futures to completion together.
pub(crate) struct JoinAll<F> {
    pub(crate) futures: Vec<Option<F>>,
}

impl<F: Future + Unpin> Future for JoinAll<F> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        let mut all_done = true;
        for slot in &mut self.futures {
            if let Some(future) = slot.as_mut() {
                if Pin::new(future).poll(context).is_ready() {
                    *slot = None;
                } else {
                    all_done = false;
                }
            }
        }
        if all_done {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}
