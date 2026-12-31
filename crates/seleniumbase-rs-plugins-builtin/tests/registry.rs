//! The registry for the enabled built-in plugins (`shield`, `fetcher`,
//! `extractor`, `batcher`, `crawler`, `browser`, `json-capture`,
//! `proxy-health`, `response-cache`, `renderer`).

use seleniumbase_rs_plugins_builtin::registry;

#[cfg(not(any(
    feature = "shield",
    feature = "fetcher",
    feature = "extractor",
    feature = "batcher",
    feature = "crawler",
    feature = "browser",
    feature = "json-capture",
    feature = "proxy-health",
    feature = "response-cache",
    feature = "renderer"
)))]
#[test]
fn with_no_feature_the_registry_is_empty() {
    assert!(
        registry().names().is_empty(),
        "default build without plugin features should register no built-ins"
    );
    let Err(error) = registry().build(&seleniumbase_rs_plugins_builtin::PluginSpec::new("shield"))
    else {
        panic!("an unknown name must fail");
    };
    assert!(
        error.to_string().contains("no plugin named `shield`"),
        "{error}"
    );
}

#[cfg(feature = "shield")]
mod shield {
    use super::registry;
    use seleniumbase_rs_plugins_builtin::PluginSpec;
    use serde_json::json;

    #[test]
    fn it_is_listed_and_builds_with_and_without_tor() {
        let registry = registry();
        assert!(registry.names().contains(&"shield"));
        let descriptor = registry.get("shield").expect("entry should be present");
        assert!(descriptor.metadata().is_declared());

        let strict = registry
            .build(&PluginSpec::new("shield").options(json!({ "level": "strict" })))
            .expect("build instance");
        assert_eq!(strict.name(), "shield");

        let with_tor = registry
            .build(&PluginSpec::new("shield").options(json!({ "tor": true })))
            .expect("build instance");
        assert_eq!(with_tor.name(), "shield");

        let custom_tor = registry
            .build(&PluginSpec::new("shield").options(json!({
                "tor": { "socks": "127.0.0.1:9150", "isolation": "browser" }
            })))
            .expect("build instance");
        assert_eq!(custom_tor.name(), "shield");

        let flat_tor = registry
            .build(&PluginSpec::new("shield").options(json!({
                "tor_socks": "127.0.0.1:9150",
                "tor_isolation": "browser"
            })))
            .expect("build instance");
        assert_eq!(flat_tor.name(), "shield");
    }

    #[test]
    fn a_wrong_option_fails_closed() {
        let Err(error) =
            registry().build(&PluginSpec::new("shield").options(json!({ "levle": "strict" })))
        else {
            panic!("a typo must fail");
        };
        assert!(error.to_string().contains("levle"), "{error}");
    }
}

#[cfg(feature = "browser")]
#[test]
fn browser_is_listed_and_builds_with_extension_options() {
    use seleniumbase_rs_plugins_builtin::PluginSpec;
    let registry = registry();
    assert!(registry.names().contains(&"browser"));
    assert_eq!(
        registry
            .build(&PluginSpec::new("browser").options(serde_json::json!({
                "crx_zip": [],
                "crx_dir": [],
                "extension_zip": [],
                "extension_dir": []
            })))
            .expect("build instance")
            .name(),
        "browser"
    );
    assert_eq!(
        registry
            .build(&PluginSpec::new("browser").options(serde_json::json!({
                "session": "ext-session",
                "crx": {
                    "extension_zip": [],
                    "extension_dir": [],
                    "require_manifest_v3": true
                }
            })))
            .expect("build instance")
            .name(),
        "browser"
    );
}

#[cfg(all(
    feature = "shield",
    feature = "fetcher",
    feature = "extractor",
    feature = "batcher",
    feature = "crawler",
    feature = "browser"
))]
mod all_built_ins {
    use super::registry;
    use seleniumbase_rs_plugin::{BrowserFamily, Engine, HostInfo, LaunchContext};
    use seleniumbase_rs_plugins_builtin::PluginSpec;
    use serde_json::json;

    fn context() -> LaunchContext {
        LaunchContext {
            engine: Engine::Cdp,
            family: BrowserFamily::Chromium,
            headless: true,
            connecting: false,
        }
    }

    #[test]
    fn all_core_builtins_compose_without_conflict() {
        let specs = vec![
            PluginSpec::new("shield"),
            PluginSpec::new("fetcher"),
            PluginSpec::new("extractor"),
            PluginSpec::new("batcher"),
            PluginSpec::new("crawler"),
            PluginSpec::new("browser").options(json!({
                "country": "US",
                "extension_zip": [],
                "extension_dir": []
            })),
        ];
        let set = registry().plugin_set(&specs).expect("build plugin set");
        set.check(&context())
            .expect("plugin compatibility check should succeed");
        set.check_with(&context(), &HostInfo::cdp())
            .expect("plugin compatibility check should succeed");
        let mut names = set.names();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "batcher",
                "browser",
                "crawler",
                "extractor",
                "fetcher",
                "shield"
            ]
        );
    }

    #[test]
    fn community_and_merged_plugins_are_not_in_builtin_registry() {
        let names = registry().names();
        for absent in ["block-resources", "crx", "imap", "tor", "wasm"] {
            assert!(
                !names.contains(&absent),
                "`{absent}` should not be in built-in registry: {names:?}"
            );
        }
    }
}

#[cfg(feature = "renderer")]
#[test]
fn renderer_is_listed_and_builds() {
    use seleniumbase_rs_plugins_builtin::PluginSpec;
    let registry = registry();
    assert!(registry.names().contains(&"renderer"));
    assert_eq!(
        registry
            .build(&PluginSpec::new("renderer").options(serde_json::json!({
                "ssrf": "public-only",
                "max_concurrent": 4,
                "cache_ttl_secs": 120
            })))
            .expect("renderer plugin builds")
            .name(),
        "renderer"
    );
}
