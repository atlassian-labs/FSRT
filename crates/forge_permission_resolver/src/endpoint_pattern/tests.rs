use super::EndpointPattern;

#[test]
fn parameters_match_any_text_and_the_rest_matches_literally() {
    for (path, url, expected) in [
        ("/issue/{id}/comment", "/issue/KEY-1/comment-", true),
        ("/issue/{id}/comment", "/issue//comment-", true),
        ("/issue/{id}/comment", "/issue/KEY-1/comments-", false),
        ("/issue/{id}/comment", "/issue/KEY-1-", false),
        ("/issue/{id}/comment", "/comment/issue/KEY-1-", false),
        ("/version/{id}/mergeto/{to}", "/version/1/mergeto/2-", true),
        ("/version/{id}/mergeto/{to}", "/mergeto/version/1-", false),
        ("/field/project", "https://example.com/field/project-", true),
        ("/field/project", "/field/project/1-", false),
        // One stretch of the URL cannot match two parts of the path.
        ("/a/{b}/a/{c}", "/a/1-", false),
        ("/agile/1.0/board", "/agile/1.0/board-", true),
        ("/agile/1.0/board", "/agile/1x0/board-", false),
    ] {
        assert_eq!(
            EndpointPattern::new(path).is_match(url),
            expected,
            "{path} {url}"
        );
    }
}

#[test]
fn literal_text_is_more_specific_than_a_parameter() {
    let specificity = |path| EndpointPattern::new(path).specificity();
    assert!(specificity("/issue/picker") > specificity("/issue/{issueIdOrKey}"));
    assert!(specificity("/issue/{id}/comment") > specificity("/issue/{issueIdOrKey}"));
    assert_eq!(specificity("/issue/{id}"), specificity("/issue/{key}"));
}
