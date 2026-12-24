use super::*;
use pretty_assertions::assert_eq;

#[test]
fn test_deserialize() {
    let json = r#"{
            "app": {
                "name": "My App",
                "id": "my-app"
            },
            "modules": {
                "macro": [
                {
                    "key": "my-macro",
                    "function": "My Macro"
                }
                ],
                "function": [
                {
                    "key": "my-function",
                    "handler": "my-function-handler",
                    "providers": {
                        "auth": ["my-auth-provider"]
                    }
                }
                ],
                "webtrigger": [
                {
                    "key": "my-webtrigger",
                    "function": "my-webtrigger-handler"
                }
                ]
            },
            "permissions": {
                "scopes": [
                    "my-scope"
                ],
                "content": {
                    "scripts": [
                        "my-script.js"
                    ],
                    "styles": [
                        "my-style.css"
                    ]
                }
            }
        }"#;
    let manifest: ForgeManifest<'_> = serde_json::from_str(json).unwrap();
    assert_eq!(manifest.app.name, Some("My App"));
    assert_eq!(manifest.app.id, "my-app");
    assert_eq!(manifest.modules.macros.len(), 1);
    assert_eq!(manifest.modules.macros[0].common_keys.key, "my-macro");
    // assert_eq!(manifest.modules.macros[0].function, "my-macro");
    assert_eq!(manifest.modules.functions.len(), 1);
    assert_eq!(
        manifest.modules.functions[0],
        FunctionMod {
            key: "my-function",
            handler: "my-function-handler",
            providers: Some(AuthProviders {
                auth: vec!["my-auth-provider"]
            }),
        }
    );
}

#[test]
fn test_function_handler_parsing() {
    let func_handler = FunctionMod {
        key: "my-function",
        handler: "my-function-handler.app",
        providers: Some(AuthProviders {
            auth: vec!["my-auth-provider"],
        }),
    };
    let func_ref: FunctionRef<'_> = FunctionRef::try_from(func_handler).unwrap();
    assert_eq!(
        func_ref,
        FunctionRef {
            func: "app",
            key: "my-function",
            path: "src/my-function-handler".into(),
            status: Unresolved,
        }
    );
}

// Modified specific deserialization schemes for modules. Checking that new schemes can deserialize function values.
#[test]
fn test_new_deserialize() {
    let json = r#"{
            "app": {
                "name": "My App",
                "id": "my-app"
            },
            "modules": {
                "macro": [
                {
                    "key": "my-macro",
                    "title": "My Macro",
                    "function": "Catch-me-if-you-can0", 
                    "resolver": {
                        "function": "Catch-me-if-you-can1"
                    },
                    "config": {
                        "function": "Catch-me-if-you-can2"
                    },
                    "export": {
                        "function": "Catch-me-if-you-can3"
                    }
                }
                ],
                "function": [
                {
                    "key": "my-function",
                    "handler": "my-function-handler",
                    "providers": {
                        "auth": ["my-auth-provider"]
                    }
                }
                ],
                "webtrigger": [
                {
                    "key": "my-webtrigger",
                    "function": "my-webtrigger-handler"
                }
                ]
            },
            "permissions": {
                "scopes": [
                    "my-scope"
                ],
                "content": {
                    "scripts": [
                        "my-script.js"
                    ],
                    "styles": [
                        "my-style.css"
                    ]
                }
            }
        }"#;
    let manifest: ForgeManifest<'_> = serde_json::from_str(json).unwrap();
    assert_eq!(manifest.modules.macros.len(), 1);
    if let Some(string) = manifest.modules.macros[0].common_keys.function {
        assert_eq!(string, "Catch-me-if-you-can0");
    }

    let Some(ref resolver) = manifest.modules.macros[0].common_keys.resolver else {
        panic!("No dice!")
    };

    if let Some(string) = resolver.function {
        assert_eq!(string, "Catch-me-if-you-can1");
    }
    if let Some(MacroConfig::Object(justfunc)) = manifest.modules.macros[0].config {
        let func = justfunc.function.unwrap();
        assert_eq!(func, "Catch-me-if-you-can2");
    } else {
        panic!("No config function found")
    }

    if let Some(justfunc) = manifest.modules.macros[0].export {
        let func = justfunc.function.unwrap();
        assert_eq!(func, "Catch-me-if-you-can3");
    }
}

// Test checking whether jira:adminPage gets flagged.
#[test]
fn test_deserialize_admin_check() {
    let json = r#"{
            "app": {
                "name": "My App",
                "id": "my-app"
            },
            "modules": {
                "jira:adminPage": [
                {
                    "key": "testing-admin-tag",
                    "function": "main1",
                    "title": "writing-a-test-for-admin-flag"
                }
                ],
                "macro": [
                {
                    "key": "my-macro",
                    "function": "main2"
                }
                ],
                "function": [
                {
                    "key": "main1",
                    "handler": "index.run"
                },
                {
                    "key": "main2",
                    "handler": "src.run"
                }
                ]
            },
            "permissions": {
                "scopes": [
                    "my-scope"
                ],
                "content": {
                    "scripts": [
                        "my-script.js"
                    ],
                    "styles": [
                        "my-style.css"
                    ]
                }
            }
        }"#;
    let manifest: ForgeManifest<'_> = serde_json::from_str(json).unwrap();
    let mut admin_func = manifest.modules.into_analyzable_functions();

    assert_eq!(
        admin_func.next(),
        Some(Entrypoint {
            function: FunctionRef::try_from(FunctionMod {
                key: "main1",
                handler: "index.run",
                providers: None,
            })
            .unwrap(),
            handler: "index.run",
            module_bindings: vec![],
            invokable: false,
            web_trigger: false,
            admin: true,
            product_events: vec![],
            scheduled: false,
        })
    );

    assert_eq!(
        admin_func.next(),
        Some(Entrypoint {
            function: FunctionRef::try_from(FunctionMod {
                key: "main2",
                handler: "src.run",
                providers: None,
            })
            .unwrap(),
            handler: "src.run",
            module_bindings: vec![ModuleBinding {
                module_type: "macro",
                key: "my-macro",
                property: "function".to_owned(),
                kind: BindingKind::Invokable,
            }],
            invokable: true,
            web_trigger: false,
            admin: false,
            product_events: vec![],
            scheduled: false,
        })
    );
}

#[test]
fn asset_import_bindings_preserve_each_callback_property() {
    let yaml = r#"
app: { id: test-app }
modules:
  jiraServiceManagement:assetsImportType:
    - key: sample-import
      function: main
      resolver: { function: main }
      onDeleteImport: { function: main }
      stopImport: { function: main }
      startImport: { function: main }
      importStatus: { function: main }
  function:
    - { key: main, handler: index.run }
"#;
    let manifest: ForgeManifest<'_> = serde_yaml::from_str(yaml).unwrap();
    let entrypoint = manifest.modules.into_analyzable_functions().next().unwrap();
    assert!(entrypoint.invokable);
    assert!(!entrypoint.web_trigger);
    let properties: Vec<_> = entrypoint
        .module_bindings
        .iter()
        .map(|binding| {
            assert_eq!(
                binding.module_type,
                "jiraServiceManagement:assetsImportType"
            );
            assert_eq!(binding.key, "sample-import");
            binding.property.as_str()
        })
        .collect();
    assert_eq!(
        properties,
        vec![
            "function",
            "importStatus.function",
            "onDeleteImport.function",
            "resolver.function",
            "startImport.function",
            "stopImport.function",
        ]
    );
}

#[test]
fn test_workflow_validator_only_resolver_is_invokable() {
    let yaml = r#"
app:
  id: my-app
modules:
  jira:workflowValidator:
    - key: validator-with-resolver
      function: validator
      resolver:
        function: resolver
    - key: validator-without-resolver
      function: standalone-validator
    - key: validator-shared-with-panel
      function: shared-handler
    - key: validator-with-remote-resolver
      function: remote-validator
      resolver:
        endpoint: remote-endpoint
  jira:issuePanel:
    - key: panel
      function: shared-handler
  function:
    - key: validator
      handler: index.validate
    - key: resolver
      handler: index.resolve
    - key: standalone-validator
      handler: index.standalone
    - key: shared-handler
      handler: index.shared
    - key: remote-validator
      handler: index.remote
"#;
    let manifest: ForgeManifest<'_> = serde_yaml::from_str(yaml).unwrap();
    let functions: Vec<_> = manifest
        .modules
        .into_analyzable_functions()
        .map(|entrypoint| (entrypoint.function.key, entrypoint.invokable))
        .collect();

    assert_eq!(
        functions,
        vec![
            ("validator", false),
            ("resolver", true),
            ("standalone-validator", false),
            ("shared-handler", true),
            ("remote-validator", false),
        ]
    );
}

#[test]
fn test_api_route_functions_are_invokable() {
    let json = r#"{
            "app": {
                "id": "my-app"
            },
            "modules": {
                "apiRoute": [
                    {
                        "key": "get-employee",
                        "path": "/employee",
                        "operation": "GET",
                        "function": "route-handler",
                        "accept": ["application/json"],
                        "scopes": ["read:employee:custom"]
                    }
                ],
                "function": [
                    {
                        "key": "route-handler",
                        "handler": "index.routeHandler"
                    },
                    {
                        "key": "unused-handler",
                        "handler": "index.unusedHandler"
                    }
                ]
            }
        }"#;
    let manifest: ForgeManifest<'_> = serde_json::from_str(json).unwrap();
    let mut functions = manifest.modules.into_analyzable_functions();

    assert!(functions.next().unwrap().invokable);
    assert!(!functions.next().unwrap().invokable);
}

#[test]
fn test_remote_keys_are_deserialized_without_breaking_legacy_entries() {
    let json = r#"{
            "app": { "id": "my-app" },
            "modules": {},
            "remotes": [
                { "key": "primary", "baseUrl": "https://example.com" },
                { "baseUrl": "https://legacy.example.com" }
            ]
        }"#;
    let manifest: ForgeManifest<'_> = serde_json::from_str(json).unwrap();
    let remotes = manifest.remotes.unwrap();

    assert_eq!(remotes[0].key, "primary");
    assert_eq!(remotes[1].key, "");
}

// Test to check if Rovo modules can be deserialized properly from a sample manifest file.
#[test]
fn test_rovo_agent_deserialize() {
    let json = r#"{
            "app": {
                "runtime": {
                    "name": "nodejs18.x"
                },
                "id": "ari:cloud:ecosystem::app/test-id"
            },
            "modules": {
                "rovo:agent": [{
                    "key": "data-discoverability",
                    "name": "Data Discoverability",
                    "description": "Test description",
                    "prompt": "You are a helpful assistant that helps users manage their project risks. \nYou can retrieve risks from the risk register, create new risks and update existing ones.",
                    "conversationStarters": [
                        "starter1",
                        "starter2",
                        "starter3"
                    ],
                    "actions": [
                        "indexing-compass"
                    ]
                }],
                "action": [{
                    "key": "indexing-compass",
                    "function": "compass-fn",
                    "name": "example action",
                    "actionVerb": "GET",
                    "description": "Test action description",
                    "inputs": {
                        "data": {
                            "title": "Data",
                            "type": "string",
                            "required": true,
                            "description": "Test input description"
                        }
                    }
                }],
                "function": [{
                    "key": "compass-fn",
                    "handler": "index.compassDataProvider"
                }]
            },
            "permissions": {
                "scopes": [
                    "read:component:compass"
                ],
                "external": {
                    "fetch": {
                        "backend": [
                            "vnext-data-catalog.jira-dev.com"
                        ]
                    }
                }
            }
        }"#;

    let manifest: ForgeManifest<'_> = serde_json::from_str(json).unwrap();

    // Verify RovoAgent
    assert_eq!(manifest.modules.rovo_agent.len(), 1);
    let agent = &manifest.modules.rovo_agent[0];
    assert_eq!(agent.key, "data-discoverability");
    assert_eq!(agent.name, "Data Discoverability");
    assert_eq!(agent.description.as_deref(), Some("Test description"));
    assert_eq!(
        agent.prompt,
        "You are a helpful assistant that helps users manage their project risks. \nYou can retrieve risks from the risk register, create new risks and update existing ones."
    );
    assert_eq!(
        agent.conversation_starters,
        vec!["starter1", "starter2", "starter3"]
    );
    assert_eq!(agent.actions, vec!["indexing-compass"]);

    // Verify Action
    assert_eq!(manifest.modules.action.len(), 1);
    let action = &manifest.modules.action[0];
    assert_eq!(action.key, "indexing-compass");
    assert_eq!(action.function, Some("compass-fn"));
    assert_eq!(action.endpoint, None);
}

#[test]
fn test_permission_scopes_deserialize_from_mapping() {
    let yaml = r#"
app:
  id: my-app
modules:
  function:
    - key: functionHandler
      handler: jqlFunctions/functionProcessor.handleFunction
permissions:
  scopes:
    read:jira-work: &id001
      allowImpersonation: true
    write:jira-work: *id001
"#;

    let manifest: ForgeManifest<'_> = serde_yaml::from_str(yaml).unwrap();
    assert_eq!(
        manifest.permissions.scopes,
        vec!["read:jira-work".to_string(), "write:jira-work".to_string()]
    );
}

// Test to check if hardcoded secrets are detected properly in OAuth2 Provider
#[test]
fn test_oauth_provider_hardcoded_secrets() {
    let json = r#"{
            "app": {
                "name": "My App",
                "id": "ari:cloud:ecosystem::app/test-id"
            },
            "modules": {},
            "permissions": {
                "scopes": []
            },
            "providers": {
                "auth": [
                    {
                        "key": "oauth-provider-1",
                        "actions": {
                            "authorization": {
                                "queryParameters": {
                                    "client_id": "{{client_id}}",
                                    "client_secret": "hardcoded_secret_value"
                                }
                            },
                            "exchange": {
                                "overrides": {
                                    "headers": {
                                        "Authorization": "Bearer hardcoded_token_value"
                                    },
                                    "body": {
                                        "api_key": "{{api_key}}",
                                        "password": "hardcoded_password_value"
                                    }
                                }
                            },
                            "refresh": {
                                "overrides": {
                                    "headers": {
                                        "refresh-token": "hardcoded_token_value"
                                    },
                                    "body": {
                                        "client_secret": "hardcoded_refresh_secret_value"
                                    }
                                }
                            }
                        }
                    }
                ]
            }
        }"#;

    let manifest: ForgeManifest<'_> = serde_json::from_str(json).unwrap();
    let providers = manifest.providers.unwrap();
    let auth_providers = providers.auth.unwrap();

    let mut secrets_found = Vec::new();
    for provider in auth_providers {
        let findings = provider.find_hardcoded_secrets();
        secrets_found.extend(findings);
    }

    let secrets_expected = vec![
        "providers.auth[oauth-provider-1].actions.authorization.queryParams.client_secret"
            .to_string(),
        "providers.auth[oauth-provider-1].actions.exchange.overrides.headers.Authorization"
            .to_string(),
        "providers.auth[oauth-provider-1].actions.exchange.overrides.body.password".to_string(),
        "providers.auth[oauth-provider-1].actions.refresh.overrides.headers.refresh-token"
            .to_string(),
        "providers.auth[oauth-provider-1].actions.refresh.overrides.body.client_secret".to_string(),
    ];

    assert_eq!(secrets_found, secrets_expected);

    assert!(!is_hardcoded_variable(
        "Basic {{http_basic_auth_credentials}}",
    ));
    assert!(!is_hardcoded_variable("{{prefix}}_{{suffix}}"));
    assert!(!is_hardcoded_variable("     {{client_secret}}     "));
}
