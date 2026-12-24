use super::*;

#[test]
fn test_load_compass_api_scopes() {
    let scopes = load_compass_api_scopes();

    // Verify that the scopes are loaded correctly
    assert!(scopes.contains_key("addEventSource"));
    assert_eq!(
        scopes.get("addEventSource").unwrap(),
        &vec![
            "write:component:compass".to_string(),
            "write:event:compass".to_string()
        ]
    );

    assert!(scopes.contains_key("addLabels"));
    assert_eq!(
        scopes.get("addLabels").unwrap(),
        &vec!["write:component:compass".to_string()]
    );
}
