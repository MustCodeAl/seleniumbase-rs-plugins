//! Loaded WebAssembly plugin data and [`Plugin`] implementation.

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::abi;
use super::error::WasmError;
use super::host;
use super::limits::Limits;
use crate::capability::{Capability, CapabilitySet, HostScope};
use crate::config::{Configurable, options};
use crate::error::{PluginError, Result};
use crate::handles::PageHandle;
use crate::launch::{LaunchSettings, Package, Requirements};
use crate::metadata::{Category, Metadata, OptionSpec, OptionType};
use crate::set::Plugin;

/// Configuration options for loading a [`WasmPlugin`] through [`Configurable`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct WasmPluginConfig {
    /// Path to a binary `.wasm` module file (required when configuring via [`Configurable`]).
    pub path: Option<PathBuf>,
    /// Optional allowlist of wasm-grantable capabilities (such as `"launch.args"`,
    /// `"cdp:Network"`, or `"page.script:*"`). When `None`, any wasm-grantable
    /// capability declared by the module is permitted.
    pub allowed_capabilities: Option<Vec<String>>,
    /// Optional override for [`Limits::max_module_bytes`].
    pub max_module_bytes: Option<usize>,
    /// Optional override for [`Limits::max_memory_bytes`].
    pub max_memory_bytes: Option<usize>,
    /// Optional override for [`Limits::fuel_per_call`].
    pub fuel_per_call: Option<u64>,
    /// Optional override for [`Limits::max_value_bytes`].
    pub max_value_bytes: Option<usize>,
}

impl WasmPluginConfig {
    fn build_limits(&self) -> Limits {
        let mut builder = Limits::builder();
        if let Some(bytes) = self.max_module_bytes {
            builder = builder.max_module_bytes(bytes);
        }
        if let Some(bytes) = self.max_memory_bytes {
            builder = builder.max_memory_bytes(bytes);
        }
        if let Some(fuel) = self.fuel_per_call {
            builder = builder.fuel_per_call(fuel);
        }
        if let Some(bytes) = self.max_value_bytes {
            builder = builder.max_value_bytes(bytes);
        }
        builder.build()
    }

    fn parse_allowed_capabilities(&self) -> Result<Option<CapabilitySet>> {
        let Some(raw_caps) = &self.allowed_capabilities else {
            return Ok(None);
        };
        let mut allowed = CapabilitySet::new();
        for raw in raw_caps {
            let cap: Capability = raw
                .parse()
                .map_err(|err| PluginError::config_source(WasmPlugin::NAME, err))?;
            if !cap.wasm_grantable() {
                return Err(PluginError::Config(format!(
                    "wasm: capability `{cap}` cannot be granted to a WASM module"
                )));
            }
            allowed.insert(cap);
        }
        Ok(Some(allowed))
    }
}

/// A plugin written in WebAssembly.
///
/// [`from_bytes`](Self::from_bytes) and [`from_file`](Self::from_file) load a
/// module, run the functions of the ABI once inside a sandbox, check what they
/// return and drop the module. What is left is plain data that implements
/// [`Plugin`]: no module runs while the browser does. See the crate's README for
/// the ABI.
#[derive(Clone, PartialEq, Eq)]
pub struct WasmPlugin {
    name: String,
    launch_args: Vec<String>,
    packages: Vec<Package>,
    blocked_urls: Vec<String>,
}

impl fmt::Debug for WasmPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmPlugin")
            .field("name", &self.name)
            .field("launch_args", &self.launch_args)
            .field("scripts", &self.packages.len())
            .field("blocked_urls", &self.blocked_urls)
            .finish()
    }
}

impl WasmPlugin {
    /// Loads a binary WebAssembly module with the default [`Limits`].
    ///
    /// # Errors
    ///
    /// A [`WasmError`] when the bytes are not a module, the module breaks the
    /// ABI or a limit, or one of its functions traps or runs out of fuel.
    pub fn from_bytes(wasm: &[u8]) -> std::result::Result<Self, WasmError> {
        Self::from_bytes_with(wasm, &Limits::default())
    }

    /// Loads a binary WebAssembly module with `limits`.
    ///
    /// # Errors
    ///
    /// As [`from_bytes`](Self::from_bytes).
    pub fn from_bytes_with(wasm: &[u8], limits: &Limits) -> std::result::Result<Self, WasmError> {
        let raw = host::read_exports(wasm, limits)?;
        let description = abi::describe(&raw)?;
        Ok(Self {
            name: description.name,
            launch_args: description.launch_args,
            packages: description.packages,
            blocked_urls: description.blocked_urls,
        })
    }

    /// Loads the module in a file with the default [`Limits`].
    ///
    /// # Errors
    ///
    /// [`WasmError::Read`] when the file cannot be read, otherwise as
    /// [`from_bytes`](Self::from_bytes).
    pub fn from_file(path: impl AsRef<Path>) -> std::result::Result<Self, WasmError> {
        Self::from_file_with(path, &Limits::default())
    }

    /// Loads the module in a file with `limits`. A file over
    /// [`Limits::max_module_bytes`] is not read whole.
    ///
    /// # Errors
    ///
    /// As [`from_file`](Self::from_file).
    pub fn from_file_with(
        path: impl AsRef<Path>,
        limits: &Limits,
    ) -> std::result::Result<Self, WasmError> {
        let path = path.as_ref();
        let read_error = |source| WasmError::Read {
            path: path.to_path_buf(),
            source,
        };
        let file = File::open(path).map_err(read_error)?;
        // Read one byte past the limit so oversized modules are rejected without reading the whole file.
        let cap = u64::try_from(limits.max_module_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let mut bytes = Vec::new();
        file.take(cap).read_to_end(&mut bytes).map_err(read_error)?;
        Self::from_bytes_with(&bytes, limits)
    }

    /// The browser switches the module asked for, already checked.
    #[must_use]
    pub fn launch_args(&self) -> &[String] {
        &self.launch_args
    }

    /// The URL patterns the module blocks, already checked.
    #[must_use]
    pub fn blocked_urls(&self) -> &[String] {
        &self.blocked_urls
    }
}

#[async_trait]
impl Plugin for WasmPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn requirements(&self) -> Requirements {
        if self.blocked_urls.is_empty() {
            Requirements::empty()
        } else {
            // Require Chromium because URL blocking relies on the DevTools Protocol.
            Requirements::CHROMIUM_ONLY
        }
    }

    fn metadata(&self) -> Metadata {
        let mut meta = Metadata::new(Category::Environment)
            .version(env!("CARGO_PKG_VERSION"))
            .summary("A sandboxed WebAssembly module");
        if !self.launch_args.is_empty() {
            meta = meta.capability(Capability::LaunchArgs);
        }
        if !self.blocked_urls.is_empty() {
            meta = meta.capability(Capability::Cdp("Network".into()));
        }
        if !self.packages.is_empty() {
            meta = meta.capability(Capability::PageScript(HostScope::Everywhere));
        }
        meta
    }

    fn packages(&self) -> Vec<Package> {
        self.packages.clone()
    }

    async fn before_launch(&self, launch: &mut LaunchSettings) -> Result<()> {
        launch.args.extend(self.launch_args.iter().cloned());
        Ok(())
    }

    async fn on_page_created(&self, page: &dyn PageHandle) -> Result<()> {
        if !self.blocked_urls.is_empty() {
            page.send("Network.enable", json!({})).await?;
            page.send(
                "Network.setBlockedURLs",
                json!({ "urls": self.blocked_urls }),
            )
            .await?;
        }
        Ok(())
    }
}

impl Configurable for WasmPlugin {
    const NAME: &'static str = "wasm";

    fn describe() -> Metadata {
        Metadata::new(Category::Environment)
            .version(env!("CARGO_PKG_VERSION"))
            .summary("A sandboxed WebAssembly module")
            .optional(Capability::LaunchArgs)
            .optional(Capability::Cdp("Network".into()))
            .optional(Capability::PageScript(HostScope::Everywhere))
            .options([
                OptionSpec::new("path", OptionType::String)
                    .description("Path to a binary .wasm plugin module (required)"),
                OptionSpec::new("allowed_capabilities", OptionType::StringList)
                    .description("Optional allowlist of wasm-grantable capabilities"),
                OptionSpec::new("max_module_bytes", OptionType::Integer)
                    .default_value("4194304")
                    .description("Maximum .wasm module size in bytes"),
                OptionSpec::new("max_memory_bytes", OptionType::Integer)
                    .default_value("16777216")
                    .description("Maximum linear memory in bytes"),
                OptionSpec::new("fuel_per_call", OptionType::Integer)
                    .default_value("20000000")
                    .description("Instruction fuel limit per ABI call"),
                OptionSpec::new("max_value_bytes", OptionType::Integer)
                    .default_value("1048576")
                    .description("Maximum JSON payload size returned by an ABI call"),
            ])
    }

    fn configure(raw_options: &Value) -> Result<Self> {
        let config: WasmPluginConfig = options(Self::NAME, raw_options)?;
        let path = config
            .path
            .as_ref()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| PluginError::Config("wasm: `path` option is required".to_owned()))?;
        let allowed = config.parse_allowed_capabilities()?;
        let limits = config.build_limits();
        let plugin = Self::from_file_with(path, &limits)?;
        if let Some(allowed_set) = allowed {
            let denied = plugin
                .metadata()
                .capabilities
                .iter()
                .find(|cap| !allowed_set.covers(cap))
                .map(ToString::to_string);
            if let Some(capability) = denied {
                return Err(PluginError::Capability {
                    plugin: plugin.name,
                    capability,
                    reason: "not listed in `wasm.allowed_capabilities`".to_owned(),
                });
            }
        }
        Ok(plugin)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn configurable_loads_wasm_module_and_enforces_limits_and_capabilities() {
        let wat_src = include_str!("../../examples/hello.wat");
        let wasm_bytes = wat::parse_str(wat_src).expect("compile WAT test module");
        let dir = tempfile::tempdir().expect("create temp directory");
        let wasm_path = dir.path().join("hello.wasm");
        std::fs::write(&wasm_path, &wasm_bytes).expect("write test file");

        let missing =
            WasmPlugin::configure(&Value::Null).expect_err("WasmPlugin::configure should fail");
        assert!(missing.is_config(), "{missing:?}");

        let configured = WasmPlugin::configure(&json!({
            "path": wasm_path,
            "allowed_capabilities": ["page.script:*"],
            "fuel_per_call": 20_000_000,
            "max_memory_bytes": 16 * 1024 * 1024,
        }))
        .expect("configure plugin");
        assert_eq!(configured.name(), "hello");
        assert_eq!(configured.packages().len(), 1);

        let denied = WasmPlugin::configure(&json!({
            "path": wasm_path,
            "allowed_capabilities": ["launch.args"],
        }))
        .expect_err("WasmPlugin::configure should fail");
        assert!(
            matches!(denied, PluginError::Capability { .. }),
            "{denied:?}"
        );

        let non_grantable = WasmPlugin::configure(&json!({
            "path": wasm_path,
            "allowed_capabilities": ["raw:cdp"],
        }))
        .expect_err("WasmPlugin::configure should fail");
        assert!(non_grantable.is_config(), "{non_grantable:?}");

        let too_small = WasmPlugin::configure(&json!({
            "path": wasm_path,
            "max_module_bytes": 4,
        }))
        .expect_err("WasmPlugin::configure should fail");
        assert!(
            too_small.to_string().contains("more than the limit"),
            "{too_small}"
        );

        let out_of_fuel = WasmPlugin::configure(&json!({
            "path": wasm_path,
            "fuel_per_call": 1,
        }))
        .expect_err("WasmPlugin::configure should fail");
        assert!(out_of_fuel.to_string().contains("fuel"), "{out_of_fuel}");
    }
}
