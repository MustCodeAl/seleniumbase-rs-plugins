//! ABI version and forbidden browser switch list.

/// The ABI version this host speaks: what `sbrs_abi_version` must return.
pub const ABI_VERSION: i32 = 1;

/// Browser switches (names, without the leading dashes) that a module may not
/// ask for: the ones that run a program, switch the browser's sandbox or other
/// protections off, open a control channel, load code from disk, or send the
/// traffic elsewhere. The list is a floor, not an audit of every switch; see the
/// README.
pub const FORBIDDEN_FLAGS: &[&str] = &[
    // Blocked because these let a module execute host programs.
    "renderer-cmd-prefix",
    "utility-cmd-prefix",
    "zygote-cmd-prefix",
    "gpu-launcher",
    "ppapi-plugin-launcher",
    "browser-subprocess-path",
    "nacl-gdb",
    // Blocked because these disable browser sandboxing or security protections.
    "no-sandbox",
    "disable-setuid-sandbox",
    "disable-gpu-sandbox",
    "no-zygote",
    "disable-web-security",
    "ignore-certificate-errors",
    // Blocked because proxies must be configured via `LaunchSettings::proxy` instead.
    "proxy-server",
    "proxy-pac-url",
    // Blocked because these expose a remote control channel to the browser.
    "remote-debugging-port",
    "remote-debugging-address",
    "remote-debugging-pipe",
    "remote-allow-origins",
    // Blocked because these load untrusted extensions or profiles from disk.
    "load-extension",
    "disable-extensions-except",
    "user-data-dir",
];
