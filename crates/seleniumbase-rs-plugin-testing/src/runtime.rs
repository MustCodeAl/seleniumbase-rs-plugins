//! Minimal single-threaded future executors for testing plugins with fakes.

use std::future::Future;
use std::time::Duration;

use crate::timer::ManualTimer;

fn poll_to_completion<F: Future>(future: F) -> F::Output {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
        std::thread::yield_now();
    }
}

/// Runs a future to completion on the current thread, for tests and examples
/// that do not want a runtime. The fakes never wait, so nothing else is needed.
pub fn block_on<F: Future>(future: F) -> F::Output {
    if tokio::runtime::Handle::try_current().is_err()
        && let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    {
        let _guard = rt.enter();
        return poll_to_completion(future);
    }
    poll_to_completion(future)
}

/// Like [`block_on`] for a future that waits on a [`ManualTimer`]: whenever the
/// future is pending, the timer moves on by `step`, so poll loops and time
/// limits finish without a real wait. A future that waits for something other
/// than the timer never finishes.
///
/// ```
/// use std::sync::Arc;
/// use std::time::Duration;
/// use seleniumbase_rs_plugin::Clock;
/// use seleniumbase_rs_plugin_testing::{block_on_advancing, ManualTimer};
///
/// let timer = Arc::new(ManualTimer::new());
/// let clock = Clock::new(timer.clone());
/// let answer = block_on_advancing(&timer, Duration::from_secs(1), async {
///     clock.sleep(Duration::from_secs(5)).await;
///     "done"
/// });
/// assert_eq!(answer, "done");
/// assert_eq!(timer.elapsed(), Duration::from_secs(5));
/// ```
pub fn block_on_advancing<F: Future>(timer: &ManualTimer, step: Duration, future: F) -> F::Output {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
        timer.advance(step);
    }
}
