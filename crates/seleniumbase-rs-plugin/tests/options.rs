//! `config::options`, the helper `Configurable::configure` uses.

use seleniumbase_rs_plugin::PluginError;
use seleniumbase_rs_plugin::config::options;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
struct Opts {
    depth: u32,
    hosts: Vec<String>,
}

fn message(error: &PluginError) -> String {
    error.config_message().map_or_else(
        || panic!("not a configuration error: {error:?}"),
        str::to_owned,
    )
}

#[test]
fn no_options_give_the_defaults() {
    assert_eq!(
        options::<Opts>("crawler", &Value::Null).expect("parse plugin options"),
        Opts::default()
    );
    assert_eq!(
        options::<Opts>("crawler", &json!({})).expect("parse plugin options"),
        Opts::default()
    );
}

#[test]
fn given_options_are_read_and_the_rest_keep_their_defaults() {
    let opts: Opts = options("crawler", &json!({"depth": 2})).expect("parse plugin options");
    assert_eq!(
        opts,
        Opts {
            depth: 2,
            hosts: Vec::new()
        }
    );
    let opts: Opts =
        options("crawler", &json!({"hosts": ["a.test"]})).expect("parse plugin options");
    assert_eq!(opts.hosts, ["a.test"]);
}

#[test]
fn an_unknown_option_is_named_with_the_plugin() {
    let error = options::<Opts>("crawler", &json!({"depth": 1, "dept": 2}))
        .expect_err("options should fail");
    assert_eq!(message(&error), "crawler: unknown option `dept`");
}

#[test]
fn a_wrong_type_or_shape_names_the_plugin_and_says_what_was_wrong() {
    let error =
        options::<Opts>("crawler", &json!({"depth": "deep"})).expect_err("options should fail");
    let text = message(&error);
    assert!(text.starts_with("crawler: invalid type: string"), "{text}");
    let error = options::<Opts>("crawler", &json!("depth=2")).expect_err("options should fail");
    assert!(message(&error).starts_with("crawler: "));
}

#[test]
fn metadata_option_specs_capture_schema_and_serialize() {
    use seleniumbase_rs_plugin::{Category, Metadata, OptionRequirement, OptionSpec, OptionType};

    let meta = Metadata::new(Category::Core)
        .option(
            OptionSpec::new("mode", OptionType::Enum(vec!["fast".into(), "full".into()]))
                .default_value("fast")
                .required(OptionRequirement::Required)
                .description("Crawl mode"),
        )
        .options([
            OptionSpec::new("depth", OptionType::Integer)
                .default_value("3")
                .description("Max traversal depth"),
            OptionSpec::new("hosts", OptionType::StringList).description("Allowed host patterns"),
        ]);

    assert_eq!(meta.options.len(), 3);
    assert_eq!(meta.options[0].name, "mode");
    assert_eq!(
        meta.options[0].kind,
        OptionType::Enum(vec!["fast".into(), "full".into()])
    );
    assert_eq!(meta.options[0].default.as_deref(), Some("fast"));
    assert!(meta.options[0].required);
    assert_eq!(meta.options[0].description, "Crawl mode");

    assert_eq!(meta.options[1].kind, OptionType::Integer);
    assert!(!meta.options[1].required);
    assert_eq!(meta.options[2].kind, OptionType::StringList);
    assert_eq!(meta.options[2].default, None);

    let encoded = serde_json::to_value(&meta.options).expect("serialize to JSON value");
    assert_eq!(encoded[0]["name"], "mode");
    assert_eq!(encoded[0]["required"], true);
    assert_eq!(encoded[1]["kind"], "integer");
    assert_eq!(encoded[2]["kind"], "string-list");
}
