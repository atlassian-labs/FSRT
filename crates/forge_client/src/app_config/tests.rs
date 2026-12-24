use super::*;

fn extension(module_key: &str, extension_id: &str) -> ExtensionConfig {
    extension_with_type(module_key, extension_id, "jira:issuePanel")
}

fn extension_with_type(
    module_key: &str,
    extension_id: &str,
    extension_type: &str,
) -> ExtensionConfig {
    ExtensionConfig {
        module_key: module_key.into(),
        deployment_id: extension_id.into(),
        extension_id: extension_id.into(),
        extension_type: extension_type.into(),
    }
}

fn config(extensions: Vec<ExtensionConfig>) -> AppConfig {
    AppConfig {
        context_id: "ari:cloud:jira::site/cloud-1".into(),
        app_version: "1.0.0".into(),
        extensions,
        installation_id: "installation-1".into(),
    }
}

#[test]
fn module_keys_are_matched_exactly_without_format_validation() {
    let key = "future:key.with@syntax/segment";
    let config = config(vec![extension(key, "extension-1")]);

    assert_eq!(
        config.extension_for_module_key(key).unwrap().extension_id(),
        "extension-1"
    );
    assert!(
        config
            .extension_for_module_key(&format!(" {key} "))
            .is_err()
    );
}
#[test]
fn duplicate_module_keys_return_the_first_extension() {
    let config = config(vec![
        extension("duplicate", "extension-1"),
        extension("duplicate", "extension-2"),
    ]);

    assert_eq!(
        config
            .extension_for_module_key("duplicate")
            .unwrap()
            .extension_id(),
        "extension-1"
    );
}

#[test]
fn remote_keys_include_unique_core_remote_extensions() {
    let config = config(vec![
        extension_with_type("remote-b", "extension-1", "core:remote"),
        extension_with_type("panel", "extension-2", "jira:issuePanel"),
        extension_with_type("remote-a", "extension-3", "core:remote"),
        extension_with_type("remote-b", "extension-4", "core:remote"),
        extension_with_type("", "extension-5", "core:remote"),
    ]);

    assert_eq!(
        config.remote_keys(),
        vec![
            "".to_string(),
            "remote-a".to_string(),
            "remote-b".to_string()
        ]
    );
}
