//! Test hooks: a plugin learns when a test starts and ends and may fail it.
//!
//! The runner calls [`PluginSet::on_test_start`] and [`PluginSet::on_test_end`]
//! around each test, while the test's page is still open. Both reach only
//! plugins that hold [`Capability::TestHooks`].

/// A test, as the runner names it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TestInfo {
    /// The test's name, such as `checkout::pays_with_a_card`.
    pub name: String,
    /// The source file, when the runner knows it.
    pub file: Option<String>,
}

impl TestInfo {
    /// A test called `name`.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            file: None,
        }
    }

    /// Sets the source file.
    #[must_use]
    pub fn file(mut self, file: impl Into<String>) -> Self {
        self.file = Some(file.into());
        self
    }
}

/// How a test ended before the plugins had their say.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TestOutcome {
    /// Test completed with all assertions passing.
    Passed,
    /// It failed; the message says how.
    Failed(String),
    /// It did not run.
    Skipped,
}

/// What a plugin makes of a finished test.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TestVerdict {
    /// Leave the result as it is.
    Keep,
    /// Fail the test with this message, even if it passed.
    Fail(String),
}
