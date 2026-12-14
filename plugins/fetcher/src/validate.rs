//! Shared configuration validators for globs and HTTP header values.

use seleniumbase_rs_plugin::{PluginError, Result};

/// A glob is bad when it is empty or holds whitespace or a control character:
/// no URL does, so it could never match.
pub(crate) fn check_glob(option: &str, glob: &str) -> Result<()> {
    if glob.is_empty() || glob.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(PluginError::Config(format!(
            "fetcher: bad glob `{glob}` in `{option}`"
        )));
    }
    Ok(())
}

/// Validates a header value for line breaks, NUL bytes, and excessive length.
pub(crate) fn check_header_value(name: &str, value: &str) -> Result<()> {
    const MAX_HEADER_VALUE_BYTES: usize = 8192;
    if value.len() > MAX_HEADER_VALUE_BYTES
        || value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return Err(PluginError::Config(format!(
            "fetcher: the value of header `{name}` has a line break or is too long"
        )));
    }
    Ok(())
}
