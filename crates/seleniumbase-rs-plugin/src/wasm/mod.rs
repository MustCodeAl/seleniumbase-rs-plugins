//! Sandboxed WebAssembly plugin host (`wasmi`, feature `wasm`).

mod abi;
mod constants;
mod error;
mod host;
mod limits;
mod plugin;

pub use constants::{ABI_VERSION, FORBIDDEN_FLAGS};
pub use error::{ExportTypeError, JsonDecodeError, WasmError};
pub use limits::{Limits, LimitsBuilder};
pub use plugin::{WasmPlugin, WasmPluginConfig};
