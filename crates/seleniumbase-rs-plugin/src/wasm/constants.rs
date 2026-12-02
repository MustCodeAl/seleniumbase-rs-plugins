//! ABI version and forbidden browser switch list.

/// The ABI version this host speaks: what `sbrs_abi_version` must return.
pub const ABI_VERSION: i32 = 1;

/// Browser switches (names, without the leading dashes) that a module may not
/// ask for: the ones that run a program, switch the browser's sandbox or other
/// protections off, open a control channel, load code from disk, or send the
/// traffic elsewhere. The list is a floor, not an audit of every switch; see the
/// README.
pub const FORBIDDEN_FLAGS: &[&str] = &[
    // Run a program of the module's choosing.
    "renderer-cmd-prefix",
    "utility-cmd-prefix",
    "zygote-cmd-prefix",
    "gpu-launcher",
    "ppapi-plugin-launcher",
    "browser-subprocess-path",
    "nacl-gdb",
    // Switch the browser's sandbox or protections off.
    "no-sandbox",
    "disable-setuid-sandbox",
    "disable-gpu-sandbox",
    "no-zygote",
    "disable-web-security",
    "ignore-certificate-errors",
    // Send the traffic elsewhere; `LaunchSettings::proxy` is the way to set a proxy.
    "proxy-server",
    "proxy-pac-url",
    // Open a control channel to the browser.
    "remote-debugging-port",
    "remote-debugging-address",
    "remote-debugging-pipe",
    "remote-allow-origins",
    // Load code or a profile from disk.
    "load-extension",
    "disable-extensions-except",
    "user-data-dir",
];
