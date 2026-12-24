use super::*;

#[test]
fn retains_module_uses_with_function_declarations() {
    let manifest: ForgeManifest<'_> = serde_json::from_str(
        r#"{
            "modules": {
                "function": [{"key":"main","handler":"index.run"}],
                "trigger": [{"key":"events","function":"main","events":["avi:jira:created:issue"]}],
                "scheduledTrigger": [{"key":"clock","function":"main","interval":"hour"}],
                "webtrigger": [{"key":"web","function":"main"}]
            },
            "app": {"id":"test"}
        }"#,
    )
    .unwrap();
    let entry = manifest.modules.into_analyzable_functions().next().unwrap();
    assert_eq!(entry.product_events, ["avi:jira:created:issue"]);
    assert!(entry.web_trigger);
    assert!(entry.scheduled);
}
