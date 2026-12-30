//! `CheckoutFlow` state-machine trait (`Monitor -> StockDetected -> Cart -> SizeSelect -> Checkout -> Verify -> Complete`),
//! persisted [`CheckoutProfile`] with `0600` atomic writes, optional AES-256-GCM encryption,
//! redacted `Debug`, and [`CheckoutPlugin`] plugin wrapper.

mod task;

use std::fmt;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use seleniumbase_rs_plugin::{
    Capability, Category, Configurable, Metadata, PathScope, Plugin, PluginError, Result, Task,
    async_trait,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tempfile::NamedTempFile;

/// Maximum serialized [`CheckoutProfile`] size on disk (4 MiB).
pub const MAX_CHECKOUT_PROFILE_BYTES: usize = 4 * 1024 * 1024;

const CHECKOUT_MAGIC: &[u8; 8] = b"SBRSCHK1";

/// Stages of a [`CheckoutFlow`] state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CheckoutStage {
    /// Watching availability/stock before adding to cart.
    Monitor,
    /// Stock availability confirmed; preparing variant/size selection.
    StockDetected,
    /// Adding target item(s) to cart.
    Cart,
    /// Selecting item size, color, or variant before adding to cart.
    SizeSelect,
    /// Submitting shipping/billing/payment checkout steps.
    Checkout,
    /// Verifying order confirmation or 3DS/challenge completion.
    Verify,
    /// Flow finished cleanly.
    Complete,
}

/// Error identifying which [`CheckoutStage`] failed and why.
#[derive(Debug, thiserror::Error)]
#[error("checkout failed at stage {stage:?}: {source}")]
pub struct CheckoutStageError {
    /// Stage where failure occurred.
    pub stage: CheckoutStage,
    /// Underlying plugin error.
    #[source]
    pub source: PluginError,
}

/// Persisted checkout profile with redacted [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CheckoutProfile {
    /// Profile identifier.
    pub id: String,
    /// Contact email (redacted in `Debug`).
    pub email: String,
    /// Full recipient name (redacted in `Debug`).
    pub full_name: String,
    /// Shipping address line (redacted in `Debug`).
    pub shipping_address: String,
    /// Postal/ZIP code (redacted in `Debug`).
    pub postal_code: String,
    /// Country code (e.g. `"US"`).
    pub country: String,
    /// Optional reference to a saved browser profile name.
    pub browser_profile: Option<String>,
}

impl CheckoutProfile {
    /// Construct a new [`CheckoutProfile`].
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        email: impl Into<String>,
        full_name: impl Into<String>,
        shipping_address: impl Into<String>,
        postal_code: impl Into<String>,
        country: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            email: email.into(),
            full_name: full_name.into(),
            shipping_address: shipping_address.into(),
            postal_code: postal_code.into(),
            country: country.into(),
            browser_profile: None,
        }
    }

    /// Associate a persistent browser profile name with this checkout profile.
    #[must_use]
    pub fn with_browser_profile(mut self, name: impl Into<String>) -> Self {
        self.browser_profile = Some(name.into());
        self
    }

    /// Persist this profile atomically to `path` with `0600` permissions and
    /// optional AES-256-GCM `encryption_key`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] on I/O, size-cap, or cryptographic failure.
    pub fn save(&self, path: &Path, encryption_key: Option<&[u8; 32]>) -> Result<()> {
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(dir).map_err(|e| io_err(&e))?;
        let plain = serde_json::to_vec(self)
            .map_err(|e| io_err(&std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?;
        if plain.len() > MAX_CHECKOUT_PROFILE_BYTES {
            return Err(io_err(&std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "checkout profile exceeds 4 MiB limit",
            )));
        }
        let payload = if let Some(key) = encryption_key {
            encrypt_checkout(key, &plain)?
        } else {
            plain
        };
        let mut tmp = NamedTempFile::new_in(dir).map_err(|e| io_err(&e))?;
        set_mode_0600(tmp.as_file()).map_err(|e| io_err(&e))?;
        tmp.write_all(&payload).map_err(|e| io_err(&e))?;
        tmp.as_file().sync_all().map_err(|e| io_err(&e))?;
        tmp.persist(path).map_err(|e| io_err(&e.error))?;
        Ok(())
    }

    /// Load a [`CheckoutProfile`] from `path`, decrypting with `encryption_key`
    /// when encrypted.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] on read, size-cap, format, or decryption failure.
    pub fn load(path: &Path, encryption_key: Option<&[u8; 32]>) -> Result<Self> {
        let raw = fs::read(path).map_err(|e| io_err(&e))?;
        if raw.len() > MAX_CHECKOUT_PROFILE_BYTES {
            return Err(io_err(&std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "checkout profile exceeds 4 MiB limit",
            )));
        }
        let plain = if raw.starts_with(CHECKOUT_MAGIC) {
            let key = encryption_key.ok_or_else(|| {
                io_err(&std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "checkout profile is encrypted",
                ))
            })?;
            decrypt_checkout(key, &raw)?
        } else {
            raw
        };
        serde_json::from_slice(&plain)
            .map_err(|e| io_err(&std::io::Error::new(std::io::ErrorKind::InvalidData, e)))
    }
}

impl fmt::Debug for CheckoutProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckoutProfile")
            .field("id", &self.id)
            .field("email", &"<redacted>")
            .field("full_name", &"<redacted>")
            .field("shipping_address", &"<redacted>")
            .field("postal_code", &"<redacted>")
            .field("country", &self.country)
            .field("browser_profile", &self.browser_profile)
            .finish()
    }
}

/// Async state-machine trait driving
/// `Monitor -> StockDetected -> Cart -> SizeSelect -> Checkout -> Verify -> Complete`.
#[async_trait]
pub trait CheckoutFlow: Send {
    /// Monitor target availability until ready to cart.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if monitoring fails, times out, or is aborted.
    async fn monitor(&mut self, profile: &CheckoutProfile) -> Result<()>;
    /// Optional hook run once stock is detected.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if the stock-detected hook fails.
    async fn stock_detected(&mut self, _profile: &CheckoutProfile) -> Result<()> {
        Ok(())
    }
    /// Add item(s) to cart.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if adding the target item to cart fails.
    async fn cart(&mut self, profile: &CheckoutProfile) -> Result<()>;
    /// Optional hook to select item size or variant.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if size or variant selection fails.
    async fn size_select(&mut self, _profile: &CheckoutProfile) -> Result<()> {
        Ok(())
    }
    /// Execute checkout submission.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if submitting checkout steps fails.
    async fn checkout(&mut self, profile: &CheckoutProfile) -> Result<()>;
    /// Verify order confirmation or post-checkout challenge.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if order verification fails.
    async fn verify(&mut self, profile: &CheckoutProfile) -> Result<()>;

    /// Execute the full pipeline, returning [`CheckoutStage::Complete`] on success.
    ///
    /// # Errors
    ///
    /// Returns the first [`PluginError`] emitted by any stage in the pipeline.
    async fn run_flow(&mut self, profile: &CheckoutProfile) -> Result<CheckoutStage> {
        self.monitor(profile).await?;
        self.stock_detected(profile).await?;
        self.cart(profile).await?;
        self.size_select(profile).await?;
        self.checkout(profile).await?;
        self.verify(profile).await?;
        Ok(CheckoutStage::Complete)
    }

    /// Swap egress/proxy mid-flow without discarding the active fingerprint or session cookies.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if proxy rotation is unsupported or fails.
    async fn swap_proxy(&mut self, _profile: &CheckoutProfile) -> Result<()> {
        Err(PluginError::unsupported("swap_proxy"))
    }

    /// Dispatch a single [`CheckoutStage`].
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if the dispatched stage handler fails.
    async fn run_stage(&mut self, stage: CheckoutStage, profile: &CheckoutProfile) -> Result<()> {
        match stage {
            CheckoutStage::Monitor => self.monitor(profile).await,
            CheckoutStage::StockDetected => self.stock_detected(profile).await,
            CheckoutStage::Cart => self.cart(profile).await,
            CheckoutStage::SizeSelect => self.size_select(profile).await,
            CheckoutStage::Checkout => self.checkout(profile).await,
            CheckoutStage::Verify => self.verify(profile).await,
            CheckoutStage::Complete => Ok(()),
        }
    }

    /// Retry a single [`CheckoutStage`] mid-flow by swapping proxy while keeping the
    /// same `CheckoutProfile`, browser profile, fingerprint, and cookies intact.
    ///
    /// # Errors
    ///
    /// Returns [`CheckoutStageError`] if [`Self::swap_proxy`] fails or retries are exhausted.
    async fn run_stage_with_proxy_retry(
        &mut self,
        stage: CheckoutStage,
        profile: &CheckoutProfile,
        max_retries: u32,
    ) -> std::result::Result<(), CheckoutStageError> {
        let mut attempts = 0_u32;
        loop {
            match self.run_stage(stage, profile).await {
                Ok(()) => return Ok(()),
                Err(source) if attempts < max_retries => {
                    attempts = attempts.saturating_add(1);
                    if let Err(swap_err) = self.swap_proxy(profile).await {
                        return Err(CheckoutStageError {
                            stage,
                            source: swap_err,
                        });
                    }
                    let _ = source;
                }
                Err(source) => return Err(CheckoutStageError { stage, source }),
            }
        }
    }

    /// Execute the full pipeline, retrying any failing stage mid-flow after swapping
    /// proxy without restarting earlier stages or resetting cookies/fingerprint.
    ///
    /// # Errors
    ///
    /// Returns [`CheckoutStageError`] naming the stage that exhausted retries.
    async fn run_flow_with_proxy_retry(
        &mut self,
        profile: &CheckoutProfile,
        max_stage_retries: u32,
    ) -> std::result::Result<CheckoutStage, CheckoutStageError> {
        for stage in [
            CheckoutStage::Monitor,
            CheckoutStage::StockDetected,
            CheckoutStage::Cart,
            CheckoutStage::SizeSelect,
            CheckoutStage::Checkout,
            CheckoutStage::Verify,
        ] {
            self.run_stage_with_proxy_retry(stage, profile, max_stage_retries)
                .await?;
        }
        Ok(CheckoutStage::Complete)
    }

    /// Execute the pipeline and report which [`CheckoutStage`] failed on error.
    ///
    /// # Errors
    ///
    /// Returns [`CheckoutStageError`] identifying the stage where the flow failed.
    async fn run_flow_reporting_stage(
        &mut self,
        profile: &CheckoutProfile,
    ) -> std::result::Result<CheckoutStage, CheckoutStageError> {
        self.run_flow_with_proxy_retry(profile, 0).await
    }
}

/// Plugin registration wrapper for checkout flow automation (`"checkout"`).
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct CheckoutPlugin {
    /// Default checkout profile ID if configured.
    pub default_profile_id: Option<String>,
    /// Default directory where encrypted checkout profiles are persisted.
    pub profiles_dir: Option<PathBuf>,
}

impl Configurable for CheckoutPlugin {
    const NAME: &'static str = "checkout";

    fn describe() -> Metadata {
        Metadata::new(Category::Environment)
            .version(env!("CARGO_PKG_VERSION"))
            .summary("Stateful CheckoutFlow state machine and encrypted 0600 CheckoutProfile persistence.")
            .capabilities([Capability::Task])
            .optional(Capability::HostFsRead(PathScope::Declared(Vec::new())))
            .optional(Capability::HostFsWrite(PathScope::Declared(Vec::new())))
    }

    fn configure(config: &Value) -> Result<Self> {
        if config.is_null() {
            return Ok(Self::default());
        }
        serde_json::from_value(config.clone())
            .map_err(|e| PluginError::config_source("checkout: invalid config", e))
    }
}

#[async_trait]
impl Plugin for CheckoutPlugin {
    fn name(&self) -> &str {
        Self::NAME
    }

    fn metadata(&self) -> Metadata {
        Self::describe()
    }

    fn task(&self) -> Option<&dyn Task> {
        Some(self)
    }
}

#[cfg(unix)]
fn set_mode_0600(file: &fs::File) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    const OWNER_READ_WRITE_MODE: u32 = 0o600;
    file.set_permissions(fs::Permissions::from_mode(OWNER_READ_WRITE_MODE))
}

#[cfg(not(unix))]
fn set_mode_0600(_file: &fs::File) -> std::io::Result<()> {
    Ok(())
}

fn io_err(err: &std::io::Error) -> PluginError {
    PluginError::other(format!("checkout profile I/O error: {err}"))
}

fn encrypt_checkout(key_bytes: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>> {
    let crypto_err = || PluginError::other("checkout profile encryption failed");
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_err| crypto_err())?;
    let key = LessSafeKey::new(unbound);
    let rng = SystemRandom::new();
    let mut nonce_bytes = [0_u8; 12];
    rng.fill(&mut nonce_bytes).map_err(|_err| crypto_err())?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plain.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
        .map_err(|_err| crypto_err())?;
    let mut out = Vec::with_capacity(CHECKOUT_MAGIC.len() + nonce_bytes.len() + in_out.len());
    out.extend_from_slice(CHECKOUT_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&in_out);
    Ok(out)
}

fn decrypt_checkout(key_bytes: &[u8; 32], raw: &[u8]) -> Result<Vec<u8>> {
    const AES_GCM_NONCE_LEN: usize = 12;
    let crypto_err = || PluginError::other("checkout profile decryption failed");
    let min_len = CHECKOUT_MAGIC.len() + AES_GCM_NONCE_LEN;
    if raw.len() < min_len || !raw.starts_with(CHECKOUT_MAGIC) {
        return Err(crypto_err());
    }
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_err| crypto_err())?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_bytes = [0_u8; AES_GCM_NONCE_LEN];
    nonce_bytes.copy_from_slice(&raw[CHECKOUT_MAGIC.len()..min_len]);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = raw[min_len..].to_vec();
    let plain = key
        .open_in_place(nonce, Aad::empty(), &mut in_out)
        .map_err(|_err| crypto_err())?;
    Ok(plain.to_vec())
}

#[cfg(test)]
mod tests {
    use seleniumbase_rs_plugin_testing::block_on;

    use super::*;

    struct MockFlow(Vec<CheckoutStage>);

    #[async_trait]
    impl CheckoutFlow for MockFlow {
        async fn monitor(&mut self, _profile: &CheckoutProfile) -> Result<()> {
            self.0.push(CheckoutStage::Monitor);
            Ok(())
        }
        async fn stock_detected(&mut self, _profile: &CheckoutProfile) -> Result<()> {
            self.0.push(CheckoutStage::StockDetected);
            Ok(())
        }
        async fn cart(&mut self, _profile: &CheckoutProfile) -> Result<()> {
            self.0.push(CheckoutStage::Cart);
            Ok(())
        }
        async fn size_select(&mut self, _profile: &CheckoutProfile) -> Result<()> {
            self.0.push(CheckoutStage::SizeSelect);
            Ok(())
        }
        async fn checkout(&mut self, _profile: &CheckoutProfile) -> Result<()> {
            self.0.push(CheckoutStage::Checkout);
            Ok(())
        }
        async fn verify(&mut self, _profile: &CheckoutProfile) -> Result<()> {
            self.0.push(CheckoutStage::Verify);
            Ok(())
        }
    }

    #[test]
    fn checkout_profile_persists_redacted_and_flow_runs_all_stages() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let path = dir.path().join("checkout.json");
        let key = [0x11_u8; 32];
        let profile = CheckoutProfile::new(
            "drop-1",
            "buyer@example.com",
            "Jane Doe",
            "123 Secret Ave",
            "90210",
            "US",
        )
        .with_browser_profile("acct-1");
        let dbg = format!("{profile:?}");
        assert!(!dbg.contains("buyer@example.com"));
        assert!(!dbg.contains("123 Secret Ave"));

        profile.save(&path, Some(&key)).expect("save state or data");
        let loaded = CheckoutProfile::load(&path, Some(&key)).expect("load state or data");
        assert_eq!(loaded, profile);

        let mut flow = MockFlow(Vec::new());
        let end = block_on(flow.run_flow_reporting_stage(&loaded))
            .expect("run flow reporting stage should succeed");
        assert_eq!(end, CheckoutStage::Complete);
        assert_eq!(
            flow.0,
            vec![
                CheckoutStage::Monitor,
                CheckoutStage::StockDetected,
                CheckoutStage::Cart,
                CheckoutStage::SizeSelect,
                CheckoutStage::Checkout,
                CheckoutStage::Verify,
            ]
        );
    }

    #[test]
    fn mid_flow_proxy_retry_preserves_session_and_retries_only_failed_stage() {
        struct RetryFlow {
            stages: Vec<CheckoutStage>,
            swaps: u32,
            cart_failed_once: bool,
            cookie_token: String,
        }

        #[async_trait]
        impl CheckoutFlow for RetryFlow {
            async fn monitor(&mut self, _profile: &CheckoutProfile) -> Result<()> {
                self.stages.push(CheckoutStage::Monitor);
                Ok(())
            }
            async fn stock_detected(&mut self, _profile: &CheckoutProfile) -> Result<()> {
                self.stages.push(CheckoutStage::StockDetected);
                Ok(())
            }
            async fn cart(&mut self, _profile: &CheckoutProfile) -> Result<()> {
                self.stages.push(CheckoutStage::Cart);
                if !self.cart_failed_once {
                    self.cart_failed_once = true;
                    return Err(PluginError::other("proxy tunnel reset"));
                }
                Ok(())
            }
            async fn size_select(&mut self, _profile: &CheckoutProfile) -> Result<()> {
                self.stages.push(CheckoutStage::SizeSelect);
                Ok(())
            }
            async fn checkout(&mut self, _profile: &CheckoutProfile) -> Result<()> {
                assert_eq!(self.cookie_token, "kept-session");
                self.stages.push(CheckoutStage::Checkout);
                Ok(())
            }
            async fn verify(&mut self, _profile: &CheckoutProfile) -> Result<()> {
                self.stages.push(CheckoutStage::Verify);
                Ok(())
            }
            async fn swap_proxy(&mut self, _profile: &CheckoutProfile) -> Result<()> {
                self.swaps += 1;
                Ok(())
            }
        }

        let profile = CheckoutProfile::new(
            "drop-2",
            "buyer@example.com",
            "Jane Doe",
            "123 Secret Ave",
            "90210",
            "US",
        )
        .with_browser_profile("acct-1");
        let mut flow = RetryFlow {
            stages: Vec::new(),
            swaps: 0,
            cart_failed_once: false,
            cookie_token: "kept-session".to_owned(),
        };
        let end = block_on(flow.run_flow_with_proxy_retry(&profile, 1))
            .expect("run flow with proxy retry should succeed");
        assert_eq!(end, CheckoutStage::Complete);
        assert_eq!(flow.swaps, 1);
        assert_eq!(
            flow.stages
                .iter()
                .filter(|s| **s == CheckoutStage::Monitor)
                .count(),
            1,
            "Monitor must not re-run when retrying Cart"
        );
        assert_eq!(
            flow.stages
                .iter()
                .filter(|s| **s == CheckoutStage::Cart)
                .count(),
            2
        );
    }

    #[test]
    fn checkout_plugin_registers_task_and_executes_profile_actions() {
        use std::sync::Arc;

        use seleniumbase_rs_plugin::{Clock, NoPrompt, PluginSet, TaskContext};
        use seleniumbase_rs_plugin_testing::{ManualTimer, RecordingBrowser, VecSink};
        use serde_json::json;

        let dir = tempfile::tempdir().expect("create temp directory");
        let plugin = CheckoutPlugin::configure(&json!({
            "default_profile_id": "drop-task",
            "profiles_dir": dir.path(),
        }))
        .expect("configure plugin");
        let set = PluginSet::strict()
            .with(plugin)
            .expect("register plugin in PluginSet");
        assert_eq!(set.task_names(), ["checkout"]);
        let task = set.task("checkout").expect("run plugin task");

        let sink = VecSink::new();
        let browser = RecordingBrowser::new();
        let prompt = NoPrompt;
        let clock = Clock::new(Arc::new(ManualTimer::new()));
        let key_hex = "11".repeat(32);

        let run_task = |input: &Value| {
            let cx = TaskContext::new(&browser, input, &sink, &set, &clock, &prompt);
            block_on(task.run(&cx))
        };

        let store_out = run_task(&json!({
            "action": "store_profile",
            "profile": {
                "id": "drop-task",
                "email": "buyer@example.com",
                "full_name": "Jane Doe",
                "shipping_address": "123 Secret Ave",
                "postal_code": "90210",
                "country": "US",
                "browser_profile": "acct-1"
            },
            "key_hex": key_hex,
        }))
        .expect("run task should succeed");
        assert_eq!(store_out["action"], "store_profile");
        assert_eq!(store_out["encrypted"], true);

        let load_out = run_task(&json!({
            "action": "load_profile",
            "key_hex": key_hex,
        }))
        .expect("run task should succeed");
        assert_eq!(load_out["id"], "drop-task");
        assert_eq!(load_out["country"], "US");
        assert_eq!(load_out["has_email"], true);
        assert!(!load_out.to_string().contains("buyer@example.com"));

        let verify_out = run_task(&json!({
            "action": "verify_profile",
            "key_hex": key_hex,
        }))
        .expect("run task should succeed");
        assert_eq!(verify_out["valid"], true);
        assert_eq!(verify_out["issues"], json!([]));

        let list_out =
            run_task(&json!({ "action": "list_profiles" })).expect("run task should succeed");
        assert_eq!(list_out["profiles"], json!(["drop-task"]));

        let traversal = run_task(&json!({
            "action": "load_profile",
            "profile_id": "../escape",
        }));
        assert!(traversal.is_err());

        assert_eq!(sink.lines().len(), 4);
    }
}
