//! Recording fakes of the seleniumbase-rs plugin handles.
//!
//! [`RecordingPage`] and [`RecordingBrowser`] implement [`PageHandle`](seleniumbase_rs_plugin::PageHandle) and
//! [`BrowserHandle`](seleniumbase_rs_plugin::BrowserHandle) without a browser: they write down every command and
//! script a plugin sends, so a test checks what a hook did.
//!
//! ```
//! use seleniumbase_rs_plugin::{async_trait, PageHandle, Plugin, PluginSet, Result};
//! use seleniumbase_rs_plugin_testing::{Call, RecordingPage};
//!
//! struct Hello;
//!
//! #[async_trait]
//! impl Plugin for Hello {
//!     fn name(&self) -> &str {
//!         "hello"
//!     }
//!     async fn on_page_created(&self, page: &dyn PageHandle) -> Result<()> {
//!         page.add_init_script("window.hello = 1").await
//!     }
//! }
//!
//! # tokio_test_block_on(async {
//! let page = RecordingPage::new();
//! PluginSet::new().with(Hello)?.on_page_created(&page).await?;
//! assert_eq!(page.calls(), [Call::InitScript("window.hello = 1".into())]);
//! # Ok::<(), seleniumbase_rs_plugin::PluginError>(())
//! # }).unwrap();
//! # fn tokio_test_block_on<F: std::future::Future>(future: F) -> F::Output {
//! #     seleniumbase_rs_plugin_testing::block_on(future)
//! # }
//! ```

mod browser;
mod contexts;
mod drive;
mod page;
mod runtime;
mod timer;

pub use browser::{RecordingBrowser, RecordingBrowserBuilder};
pub use contexts::FakeContext;
pub use drive::{VecSink, drive_request, drive_response};
pub use page::{Call, RecordingPage, RecordingPageBuilder};
pub use runtime::{block_on, block_on_advancing};
pub use timer::ManualTimer;
