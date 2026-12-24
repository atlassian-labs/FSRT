use super::*;
use serde_json::json;

struct HeaderAssertions;

impl Middleware for HeaderAssertions {
    fn handle(
        &self,
        request: Request<SendBody<'_>>,
        _next: MiddlewareNext<'_>,
    ) -> Result<Response<Body>, ureq::Error> {
        let (response_body, has_graphql_headers) =
            if request.uri() == "https://foo.jira-dev.com/gateway/api/graphql" {
                (r#"{"data":{"value":1}}"#, true)
            } else {
                assert_eq!(request.uri(), "https://foo.jira-dev.com/_edge/tenant_info");
                (r#"{"cloudId":"cloud-1"}"#, false)
            };
        let cookie = request
            .headers()
            .get(COOKIE)
            .and_then(|value| value.to_str().ok());
        let origin = request
            .headers()
            .get(ORIGIN)
            .and_then(|value| value.to_str().ok());
        if has_graphql_headers {
            assert_eq!(cookie, Some("tenant.session.token=test"));
            assert_eq!(origin, Some(GRAPHQL_ORIGIN));
        } else {
            assert_eq!(cookie, None);
            assert_eq!(origin, None);
        }

        Ok(Response::builder()
            .status(200)
            .header("Content-Type", "application/json")
            .body(Body::builder().data(response_body))
            .unwrap())
    }
}

fn response_agent(status: u16, body: impl Into<String>) -> ureq::Agent {
    let body = body.into();
    ureq::Agent::config_builder()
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

fn request() -> GraphqlRequest<serde_json::Value> {
    GraphqlRequest {
        operation_name: "Test".into(),
        query: "query Test { value }".into(),
        variables: json!({}),
    }
}

fn test_site() -> Url {
    Url::parse("https://foo.jira-dev.com").unwrap()
}

fn test_graphql_endpoint() -> Url {
    let mut endpoint = test_site();
    endpoint.set_path("/gateway/api/graphql");
    endpoint
}

#[test]
fn graphql_headers_are_only_sent_to_the_https_graphql_endpoint() {
    let graphql_endpoint = test_graphql_endpoint();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .middleware(
            GraphqlHeaders::new("tenant.session.token=test".into(), &graphql_endpoint).unwrap(),
        )
        .middleware(HeaderAssertions)
        .build()
        .into();

    assert_eq!(fetch_cloud_id(&agent, &test_site()).unwrap(), "cloud-1");
    let data: serde_json::Value = post_graphql(&agent, &graphql_endpoint, &request()).unwrap();
    assert_eq!(data, json!({ "value": 1 }));
}

#[test]
fn post_graphql_returns_generic_required_data() {
    #[derive(Deserialize)]
    struct Data {
        value: u8,
    }

    let data: Data = post_graphql(
        &response_agent(200, r#"{"data":{"value":7},"errors":null}"#),
        &test_graphql_endpoint(),
        &request(),
    )
    .unwrap();
    assert_eq!(data.value, 7);
}

#[test]
fn post_graphql_preserves_error_objects_with_nullable_messages() {
    let error = post_graphql::<_, serde_json::Value>(
        &response_agent(
            200,
            r#"{"errors":[{"message":"denied"},{"message":null},{}]}"#,
        ),
        &test_graphql_endpoint(),
        &request(),
    )
    .unwrap_err();

    let ForgeClientError::GraphqlRejected { errors, .. } = error else {
        panic!("unexpected error variant")
    };
    assert_eq!(errors.len(), 3);
    assert_eq!(errors[0].message.as_deref(), Some("denied"));
    assert_eq!(errors[1].message, None);
    assert_eq!(errors[2].message, None);
}

#[test]
fn graphql_error_display_uses_structured_fields() {
    let error = ForgeClientError::GraphqlRejected {
        operation_name: "MutationUnderTest".into(),
        errors: vec![GraphqlErrorObject {
            message: Some("denied".into()),
        }],
    };

    let display = error.to_string();
    assert!(display.contains("MutationUnderTest"));
    assert!(display.contains("denied"));
}

#[test]
fn missing_required_graphql_fields_fail_deserialization() {
    #[derive(Deserialize)]
    struct Data {
        #[allow(dead_code)]
        value: u8,
    }

    for body in [r#"{"errors":[]}"#, r#"{"data":{}}"#, r#"{"data":null}"#] {
        assert!(matches!(
            post_graphql::<_, Data>(
                &response_agent(200, body),
                &test_graphql_endpoint(),
                &request()
            ),
            Err(ForgeClientError::GraphqlInvalidJson { .. })
        ));
    }
}

#[test]
fn graphql_http_errors_retain_status() {
    let error = post_graphql::<_, serde_json::Value>(
        &response_agent(503, "unavailable"),
        &test_graphql_endpoint(),
        &request(),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        ForgeClientError::GraphqlHttpStatus {
            status: 503,
            body,
            ..
        } if body == "unavailable"
    ));
}
