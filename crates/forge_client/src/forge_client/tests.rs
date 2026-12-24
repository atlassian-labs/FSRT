use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ureq::{
    Body, SendBody,
    http::{Request, Response},
    middleware::MiddlewareNext,
};

const APP_ID: &str = "ari:cloud:ecosystem::app/app-1";
const CONTEXT_ID: &str = "ari:cloud:jira::site/cloud-1";

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn jwt(exp: i64) -> String {
    let header = URL_SAFE_NO_PAD.encode(serde_json::json!({ "alg": "RS256" }).to_string());
    let payload = URL_SAFE_NO_PAD.encode(serde_json::json!({ "exp": exp }).to_string());
    format!("{header}.{payload}.{}", URL_SAFE_NO_PAD.encode("signature"))
}

fn client() -> ForgeClient {
    ForgeClient {
        config: AppConfig {
            context_id: CONTEXT_ID.into(),
            app_version: "1.0.0".into(),
            extensions: vec![ExtensionConfig {
                module_key: "module".into(),
                deployment_id: "deployment".into(),
                extension_id: "ari:cloud:ecosystem::extension/app-1/environment-1/static/module"
                    .into(),
                extension_type: "jira:issuePanel".into(),
            }],
            installation_id: "installation-1".into(),
        },
        agent: Agent::new_with_defaults(),
        site: Url::parse("https://example.atlassian.net").unwrap(),
        cached_fct_jwt: RefCell::new(String::new()),
    }
}

fn deployed_extension(module_key: &str, extension_type: &str) -> ExtensionConfig {
    ExtensionConfig {
        module_key: module_key.into(),
        deployment_id: format!("{module_key}-deployment"),
        extension_id: format!("{module_key}-extension"),
        extension_type: extension_type.into(),
    }
}

fn response_agent(status: u16, body: impl Into<String>) -> Agent {
    let body = body.into();
    Agent::config_builder()
        .http_status_as_error(false)
        .middleware(
            move |_request: Request<SendBody<'_>>, _next: MiddlewareNext<'_>| {
                Ok(Response::builder()
                    .status(status)
                    .header("Content-Type", "application/json")
                    .body(Body::builder().data(body.clone()))
                    .unwrap())
            },
        )
        .build()
        .into()
}

fn installation(id: &str, environment: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "appEnvironment": {
            "envId": format!("{environment}-id"),
            "key": environment
        },
        "appEnvironmentVersion": {
            "version": "1.0.0",
            "extensions": { "nodes": [{
                "id": format!("{id}-deployment"),
                "key": format!("{id}-module"),
                "extensionTypeKey": "jira:issuePanel"
            }] }
        }
    })
}

fn resolve(
    installations: &[(&str, &str)],
    environment: EnvironmentSelection,
) -> Result<AppConfig, ForgeClientError> {
    let installations = installations
        .iter()
        .map(|&(id, environment)| installation(id, environment))
        .collect::<Vec<_>>();
    let data = serde_json::from_value(serde_json::json!({
        "ecosystem": {
            "appsInstalledInContexts": {
                "edges": [{
                    "node": {
                        "id": APP_ID,
                        "installationsByContexts": { "nodes": installations }
                    }
                }]
            }
        }
    }))
    .unwrap();
    resolve_app_config(data, CONTEXT_ID, APP_ID, environment)
}

fn selected(installations: &[(&str, &str)], environment: EnvironmentSelection) -> String {
    resolve(installations, environment)
        .unwrap()
        .installation_id()
        .into()
}

fn assert_selected(
    installations: &[(&str, &str)],
    environment: EnvironmentSelection,
    expected: &str,
) {
    assert_eq!(selected(installations, environment), expected);
}

#[test]
fn app_query_response_drives_mint_request() {
    assert!(
        [
            "$appId: String!",
            "appsInstalledInContexts(",
            "filters: {type: ONLY_APP_IDS, values: [$appId]}",
            "installationsByContexts(contextIds: [$ctx])",
            "envId: id",
            "appEnvironmentVersion",
            "extensionTypeKey",
        ]
        .iter()
        .all(|field| APPS_QUERY.contains(field))
    );
    assert!(!APPS_QUERY.contains("$filters"));

    let mut client = client();
    client.config = resolve(
        &[("installation-1", "production")],
        EnvironmentSelection::Automatic,
    )
    .unwrap();
    let context = serde_json::json!({ "fakebanana": true });
    let request = client
        .mint_fct_request("installation-1-module", &context)
        .unwrap();

    assert_eq!(request.operation_name, "SignForgeContextToken");
    assert!(
        request
            .query
            .contains("globalApp_signForgeContextTokens(input: $input)")
    );
    assert_eq!(
        request.variables,
        serde_json::json!({
            "input": {
                "contextIds": [CONTEXT_ID],
                "extensionContexts": [{
                    "appVersion": "1.0.0",
                    "context": context,
                    "extensionId": "ari:cloud:ecosystem::extension/app-1/production-id/static/installation-1-module",
                    "extensionType": "jira:issuePanel",
                    "installationId": "installation-1"
                }]
            }
        })
    );
    assert!(matches!(
        client.mint_fct_request("installation-1-module", &serde_json::json!([])),
        Err(ForgeClientError::InvalidFctContext)
    ));
}

#[test]
fn selects_installations_and_reports_errors() {
    use EnvironmentSelection::{Automatic, Key};

    assert_selected(&[("only", "development")], Key("missing".into()), "only");
    let preferred = [("default", "default"), ("production", "production")];
    assert_selected(&preferred, Automatic, "production");
    assert_selected(&preferred, Key("default".into()), "default");
    assert_selected(
        &[("development", "development"), ("staging", "staging")],
        Automatic,
        "development",
    );
    assert_selected(
        &[("first", "production"), ("second", "production")],
        Automatic,
        "first",
    );

    assert!(matches!(
        resolve(&[], Automatic),
        Err(ForgeClientError::NoInstallations { .. })
    ));
    assert!(matches!(
        resolve(
            &[("production", "production"), ("default", "default")],
            Key("staging".into())
        ),
        Err(ForgeClientError::EnvironmentNotFound { .. })
    ));
}

#[test]
fn cached_fct_returns_valid_tokens_and_reports_other_states() {
    let client = client();
    let valid = jwt(now() + 60);
    client.cached_fct_jwt.borrow_mut().clone_from(&valid);
    assert_eq!(client.cached_fct_jwt().unwrap(), valid);

    for (jwt, expected) in [
        (String::new(), JwtValidity::Invalid),
        (jwt(now() - 60), JwtValidity::Expired),
        ("not-a-jwt".into(), JwtValidity::Invalid),
    ] {
        client.cached_fct_jwt.borrow_mut().clone_from(&jwt);
        assert_eq!(client.cached_fct_jwt(), Err(expected));
    }
}

#[test]
fn builds_fit_request_without_changing_the_fct() {
    let request = client()
        .mint_fit_request(" fct ", "not-declared-in-manifest")
        .unwrap();

    assert_eq!(request.operation_name, "SignInvocationTokenForUI");
    assert!(
        request
            .query
            .contains("signInvocationTokenForUI(input: $input)")
    );
    assert_eq!(
        request.variables,
        serde_json::json!({
            "input": {
                "forgeContextToken": " fct ",
                "remoteKey": "not-declared-in-manifest"
            }
        })
    );
}

#[test]
fn failed_fit_mint_preserves_the_error_and_reports_deployed_remotes() {
    let mut client = client();
    client.agent = response_agent(200, r#"{"errors":[{"message":"unknown remote"}]}"#);
    client.config.extensions.extend([
        deployed_extension("remote-b", "core:remote"),
        deployed_extension("panel", "jira:issuePanel"),
        deployed_extension("remote-a", "core:remote"),
    ]);

    let error = client
        .mint_fit("not-declared-in-manifest", "provided-fct")
        .unwrap_err();
    let display = error.to_string();
    let ForgeClientError::FitMintFailed { source, available } = error else {
        panic!("unexpected error variant")
    };

    assert!(matches!(
        source.as_ref(),
        ForgeClientError::GraphqlRejected { errors, .. }
            if errors.first().and_then(|error| error.message.as_deref())
                == Some("unknown remote")
    ));
    assert_eq!(
        available,
        vec!["remote-a".to_string(), "remote-b".to_string()]
    );
    assert!(display.contains("unknown remote"));
    assert!(display.contains("possible remotes: [\"remote-a\", \"remote-b\"]"));
}
