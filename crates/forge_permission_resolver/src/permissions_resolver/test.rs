use super::*;

#[test]
fn test_simple_url_with_end_var() {
    let result = find_regex_for_endpoint("/rest/api/3/version/{id}/mergeto/{moveIssuesTo}");
    assert_eq!(result, "/rest/api/3/version/.*/mergeto/.*-");
}

#[test]
fn test_simple_url_with_middle_var() {
    let result = find_regex_for_endpoint("/rest/api/3/issue/{issueIdOrKey}/comment");
    assert_eq!(result, "/rest/api/3/issue/.*/comment-");
}

#[test]
fn test_simple_url_with_no_var() {
    let result = find_regex_for_endpoint("/rest/api/3/fieldconfigurationscheme/project");
    assert_eq!(result, "/rest/api/3/fieldconfigurationscheme/project-");
}

#[test]
fn test_resolving_permssion_basic() {
    let (permission_map, regex_map) = get_permission_resolver_jira(&CacheConfig::default());
    let url = "/rest/api/3/issue/27/attachments";
    let request_type = RequestType::Post;
    let result = check_url_for_permissions(&permission_map, &regex_map, request_type, url);

    let expected_permission: Vec<String> = vec![
        String::from("write:jira-work"),
        String::from("read:user:jira"),
        String::from("write:attachment:jira"),
        String::from("read:attachment:jira"),
        String::from("read:avatar:jira"),
    ];

    assert_eq!(result, expected_permission);
}

#[test]
fn test_resolving_permssion_end_var() {
    let (permission_map, regex_map) = get_permission_resolver_confluence(&CacheConfig::default());
    let url = "/wiki/rest/api/relation/1/from/1/2/to/3/4";
    let request_type = RequestType::Get;
    let result = check_url_for_permissions(&permission_map, &regex_map, request_type, url);

    let expected_permission: Vec<String> = vec![
        String::from("read:confluence-content.summary"),
        String::from("read:relation:confluence"),
        String::from("read:content-details:confluence"),
    ];

    assert_eq!(result, expected_permission);
}

#[test]
fn test_resolving_permssion_no_var() {
    let (permission_map, regex_map) = get_permission_resolver_jira(&CacheConfig::default());
    let url = "/rest/api/3/issue/archive";
    let request_type = RequestType::Post;
    let result = check_url_for_permissions(&permission_map, &regex_map, request_type, url);

    let expected_permission: Vec<String> = vec![
        String::from("write:jira-work"),
        String::from("write:issue:jira"),
    ];

    assert_eq!(result, expected_permission);
}

#[test]
fn test_get_organization() {
    let (permission_map, regex_map) =
        get_permission_resolver_jira_service_management(&CacheConfig::default());
    let url = "/rest/servicedeskapi/organization";
    let request_type = RequestType::Get;
    let result = check_url_for_permissions(&permission_map, &regex_map, request_type, url);

    assert!(!result.is_empty(), "Should have parsed permissions");
    assert!(
        result.contains(&String::from("manage:servicedesk-customer")),
        "Should require manage:servicedesk-customer permission"
    );
}

#[test]
fn test_resolving_default_reviewer_check_permissions() {
    let (permission_map, regex_map) = get_permission_resolver_bitbucket(&CacheConfig::default());
    let url = "/repositories/mockworkspace/mockreposlug/default-reviewers/jcg";
    let request_type = RequestType::Get;
    let result = check_url_for_permissions(&permission_map, &regex_map, request_type, url);

    assert!(
        !result.is_empty(),
        "Should have parsed permissions for checking default reviewers endpoint"
    );
    assert!(
        result.contains(&String::from("read:pullrequest:bitbucket")),
        "Should require read:pullrequest:bitbucket permission"
    );
}

#[test]
fn test_resolving_default_reviewer_add_permissions() {
    let (permission_map, regex_map) = get_permission_resolver_bitbucket(&CacheConfig::default());
    let url = "/repositories/mockworkspace/mockreposlug/default-reviewers/jcg";
    let request_type = RequestType::Put;
    let result = check_url_for_permissions(&permission_map, &regex_map, request_type, url);

    assert!(
        !result.is_empty(),
        "Should have parsed permissions for adding default reviewers endpoint"
    );
    assert!(
        result.contains(&String::from("admin:repository:bitbucket")),
        "Should require admin:repository:bitbucket permission"
    );
}

#[test]
fn test_resolving_repositories_workspace_permissions() {
    let (permission_map, regex_map) = get_permission_resolver_bitbucket(&CacheConfig::default());
    let url = "/repositories/asecurityteam";
    let request_type = RequestType::Get;
    let result = check_url_for_permissions(&permission_map, &regex_map, request_type, url);

    assert!(
        !result.is_empty(),
        "Should have parsed permissions for workspace repositories endpoint"
    );
    assert!(
        result.contains(&String::from("read:repository:bitbucket")),
        "Should require read:repository:bitbucket permission"
    );
}

#[test]
fn test_resolving_branch_restriction_permissions() {
    let (permission_map, regex_map) = get_permission_resolver_bitbucket(&CacheConfig::default());
    let url = "/repositories/asecurityteam/mock/branch-restrictions";
    let request_type = RequestType::Get;
    let result = check_url_for_permissions(&permission_map, &regex_map, request_type, url);

    assert!(
        !result.is_empty(),
        "Should have parsed permissions for branch restrictions endpoint"
    );
    assert!(
        result.contains(&String::from("admin:repository:bitbucket")),
        "Should require admin:repository:bitbucket permission"
    );
}

#[test]
fn test_get_issues_for_epic() {
    let (permission_map, regex_map) =
        get_permission_resolver_jira_software(&CacheConfig::default());
    let url = "/rest/agile/1.0/sprint/23";
    let request_type = RequestType::Get;
    let result = check_url_for_permissions(&permission_map, &regex_map, request_type, url);

    assert!(!result.is_empty(), "Should have parsed permissions");
    assert!(
        result.contains(&String::from("read:sprint:jira-software")),
        "Should require read:sprint:jira-software permission"
    );
}

#[test]
fn test_get_all_boards() {
    let (permission_map, regex_map) =
        get_permission_resolver_jira_software(&CacheConfig::default());
    let url = "/rest/agile/1.0/board";
    let request_type = RequestType::Get;
    let result = check_url_for_permissions(&permission_map, &regex_map, request_type, url);

    assert!(!result.is_empty(), "Should have parsed permissions");

    let expected_permission: Vec<String> = vec![
        String::from("read:board-scope:jira-software"),
        String::from("read:project:jira"),
    ];

    assert_eq!(result, expected_permission);
}
