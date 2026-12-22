//! The personal-data logging scanner, source by source. Every name, address and
//! account ID in a fixture is synthetic.

use super::*;

const PREFIX: &str = "Custom-Check-Personal-Data-Logging-";

fn manifest(modules: &str) -> String {
    format!("modules:\n{modules}app:\n  id: test-app\npermissions:\n  scopes: []\n")
}

const FUNCTION: &str = "  function:\n    - key: main\n      handler: index.run\n";

fn function_manifest() -> String {
    manifest(FUNCTION)
}

fn event_manifest(events: &[&str]) -> String {
    manifest(&format!(
        "  trigger:\n    - key: on-event\n      function: main\n      events: [{}]\n{FUNCTION}",
        events.join(", ")
    ))
}

fn web_trigger_manifest() -> String {
    manifest(&format!(
        "  webtrigger:\n    - key: hook\n      function: main\n{FUNCTION}"
    ))
}

fn scan_with(source: &str, manifest: String, options: &[&str]) -> Report {
    let mut project = MockForgeProject::files_from_string("// src/index.js\n");
    project.add_file("src/index.js", source);
    project.manifest_file_content = Some(manifest);
    let args = ["fsrt", "--scanners", "personal-data-logging"]
        .into_iter()
        .chain(options.iter().copied());
    let report = scan_directory_test_with_args(project, Args::parse_from(args));
    assert!(!report.has_errors(), "{report:#?}");
    report
}

fn kind_of(description: &str) -> &'static str {
    [
        ("A user's display name", "name"),
        ("A user's email address", "email"),
        ("An Atlassian account ID", "account-id"),
        ("User-generated content", "ugc"),
    ]
    .into_iter()
    .find(|(noun, _)| description.starts_with(noun))
    .unwrap_or_else(|| panic!("unexpected wording: {description}"))
    .1
}

/// The kinds a report finds, one per finding, sorted.
fn kinds(report: &Report) -> Vec<&'static str> {
    let mut kinds: Vec<_> = report
        .into_vulns()
        .iter()
        .map(|vuln| {
            assert!(vuln.check_name().starts_with(PREFIX), "{vuln:?}");
            kind_of(vuln.description())
        })
        .collect();
    kinds.sort_unstable();
    kinds
}

fn function_kinds(body: &str) -> Vec<&'static str> {
    kinds(&scan_with(
        &format!("export async function run(event, context) {{ {body} }}"),
        function_manifest(),
        &[],
    ))
}

fn resolver_kinds(body: &str) -> Vec<&'static str> {
    kinds(&scan_with(
        &format!(
            "import Resolver from '@forge/resolver';
            const resolver = new Resolver();
            resolver.define('getUser', async ({{ payload, context }}) => {{ {body} }});
            export const run = resolver.getDefinitions();"
        ),
        function_manifest(),
        &[],
    ))
}

fn event_kinds(events: &[&str], body: &str) -> Vec<&'static str> {
    kinds(&scan_with(
        &format!("export async function run(event, context) {{ {body} }}"),
        event_manifest(events),
        &[],
    ))
}

fn web_trigger_kinds(body: &str) -> Vec<&'static str> {
    kinds(&scan_with(
        &format!("export async function run(request, context) {{ {body} }}"),
        web_trigger_manifest(),
        &[],
    ))
}

const NONE: [&str; 0] = [];

#[test]
fn personal_data_logging_is_opt_in() {
    assert!(!Scanner::PersonalDataLogging.enabled_by_default());
    assert!(!Args::parse_from(["fsrt"]).scanner_enabled(Scanner::PersonalDataLogging));
    assert!(
        Args::parse_from(["fsrt", "--scanners", "personal-data-logging"])
            .scanner_enabled(Scanner::PersonalDataLogging)
    );
    assert!(
        !Args::parse_from(["fsrt", "--scanners", "secret-logging"])
            .scanner_enabled(Scanner::PersonalDataLogging)
    );

    // A default scan never carries one of its findings.
    let mut project = MockForgeProject::files_from_string("// src/index.js\n");
    project.add_file(
        "src/index.js",
        "export function run(event, context) { console.log(context.principal.accountId); }",
    );
    project.manifest_file_content = Some(function_manifest());
    let report = scan_directory_test(project);
    assert!(
        report
            .into_vulns()
            .iter()
            .all(|vuln| !vuln.check_name().starts_with(PREFIX))
    );
}

#[test]
fn personal_data_logging_runs_alone_and_with_other_scanners() {
    let source = "export function run(event, context) { console.log('started'); }";
    for scanners in [
        "personal-data-logging",
        "secret-logging,personal-data-logging",
    ] {
        let mut project = MockForgeProject::files_from_string("// src/index.js\n");
        project.add_file("src/index.js", source);
        project.manifest_file_content = Some(function_manifest());
        let report = scan_directory_test_with_args(
            project,
            Args::parse_from(["fsrt", "--scanners", scanners]),
        );
        assert!(!report.has_errors());
        assert!(report.has_no_vulns());
    }
}

#[test]
fn personal_data_kinds_are_limited_by_the_option() {
    let source = "export function run(event, context) {
        console.log(event.user.displayName, event.user.emailAddress, event.user.accountId);
    }";
    let scan = |options: &[&str]| {
        kinds(&scan_with(
            source,
            event_manifest(&["avi:jira:created:user"]),
            options,
        ))
    };
    assert_eq!(scan(&[]), ["account-id", "email", "name"]);
    assert_eq!(
        scan(&["--personal-data-logging-kinds", "email,account-id"]),
        ["account-id", "email"]
    );
}

// Resolver context and payload.

#[test]
fn resolver_context_account_id_is_reported_in_both_parameter_forms() {
    assert_eq!(
        resolver_kinds("console.log(context.accountId);"),
        ["account-id"]
    );
    assert_eq!(
        kinds(&scan_with(
            "import Resolver from '@forge/resolver';
            const resolver = new Resolver();
            resolver.define('getUser', async (req) => {
                console.log(req.context.accountId);
            });
            export const run = resolver.getDefinitions();",
            function_manifest(),
            &[],
        )),
        ["account-id"]
    );
    assert_eq!(
        resolver_kinds("const { accountId } = context; console.log(accountId);"),
        ["account-id"]
    );
    assert_eq!(
        resolver_kinds("console.log(`user ${context.accountId} asked`);"),
        ["account-id"]
    );
    assert_eq!(
        resolver_kinds("console.log('account', context.accountId);"),
        ["account-id"]
    );
}

#[test]
fn resolver_payload_reports_only_the_four_approved_names_labelled_app_defined() {
    assert_eq!(resolver_kinds("console.log(payload.email);"), ["email"]);
    assert_eq!(
        resolver_kinds("console.log(payload.emailAddress);"),
        ["email"]
    );
    assert_eq!(
        resolver_kinds("console.log(payload.displayName);"),
        ["name"]
    );
    assert_eq!(
        resolver_kinds("console.log(payload.accountId);"),
        ["account-id"]
    );
    // Anything else in an app-defined payload is not a known source, and
    // user text and session IDs never come from one.
    for field in [
        "phone",
        "comment",
        "body",
        "text",
        "sessionId",
        "username",
        "name",
    ] {
        assert_eq!(
            resolver_kinds(&format!("console.log(payload.{field});")),
            NONE,
            "{field}"
        );
    }
    let report = scan_with(
        "import Resolver from '@forge/resolver';
        const resolver = new Resolver();
        resolver.define('getUser', async ({ payload }) => { console.log(payload.email); });
        export const run = resolver.getDefinitions();",
        function_manifest(),
        &[],
    );
    let proof = report.into_vulns()[0].proof();
    assert!(proof.contains("(app-defined)"), "{proof}");
    assert!(
        proof.contains("https://developer.atlassian.com/"),
        "{proof}"
    );
}

#[test]
fn only_what_the_context_documents_is_reported() {
    assert_eq!(resolver_kinds("console.log(context.cloudId);"), NONE);
    assert_eq!(resolver_kinds("console.log(context.moduleKey);"), NONE);
    assert_eq!(resolver_kinds("console.log(context.accountType);"), NONE);
    assert_eq!(resolver_kinds("console.log(context.extension);"), NONE);
}

// Forge function context.

#[test]
fn function_context_principal_and_actor_are_account_ids() {
    assert_eq!(
        function_kinds("console.log(context.principal.accountId);"),
        ["account-id"]
    );
    assert_eq!(
        function_kinds("console.log(context.actorAccountId);"),
        ["account-id"]
    );
    assert_eq!(
        function_kinds("const { principal } = context; console.info(principal.accountId);"),
        ["account-id"]
    );
    assert_eq!(function_kinds("console.log(context.cloudId);"), NONE);
    assert_eq!(function_kinds("console.log(context.principal);"), NONE);
    // The first argument of a function that is neither an event nor a web
    // trigger is the app's own.
    assert_eq!(function_kinds("console.log(event.accountId);"), NONE);
    assert_eq!(function_kinds("console.log(event.email);"), NONE);
}

// Events.

#[test]
fn jira_user_events_carry_a_name_an_email_and_an_account_id() {
    let events = ["avi:jira:created:user"];
    assert_eq!(
        event_kinds(&events, "console.log(event.user.displayName);"),
        ["name"]
    );
    assert_eq!(
        event_kinds(&events, "console.log(event.user.emailAddress);"),
        ["email"]
    );
    assert_eq!(
        event_kinds(&events, "console.log(event.user.accountId);"),
        ["account-id"]
    );
    assert_eq!(
        event_kinds(
            &events,
            "const { displayName, emailAddress } = event.user; console.log(displayName, emailAddress);"
        ),
        ["email", "name"]
    );
    assert_eq!(event_kinds(&events, "console.log(event.user);"), NONE);
    assert_eq!(event_kinds(&events, "console.log(event);"), NONE);
    assert_eq!(
        event_kinds(&events, "console.log(event.user.accountType);"),
        NONE
    );
}

#[test]
fn jira_issue_events_carry_account_ids() {
    let events = ["avi:jira:created:issue"];
    for (body, expected) in [
        ("console.log(event.atlassianId);", "account-id"),
        (
            "console.log(event.issue.fields.creator.accountId);",
            "account-id",
        ),
        (
            "console.log(event.issue.fields.reporter.accountId);",
            "account-id",
        ),
        (
            "console.log(event.issue.fields.assignee.accountId);",
            "account-id",
        ),
        (
            "console.log(event.associatedUsers[0].accountId);",
            "account-id",
        ),
        (
            "console.log(event.associatedUsers.associatedUsers[0].accountId);",
            "account-id",
        ),
        (
            "console.log(event.issue.fields.parent.fields.creator.accountId);",
            "account-id",
        ),
    ] {
        assert_eq!(event_kinds(&events, body), [expected], "{body}");
    }
    // A name, an email or a description is not part of an issue event.
    for body in [
        "console.log(event.issue.fields.creator.displayName);",
        "console.log(event.issue.fields.creator.emailAddress);",
        "console.log(event.issue.fields.description);",
        "console.log(event.issue.key);",
        "console.log(event.user.displayName);",
        "console.log(event.issue);",
        "console.log(event.issue.fields);",
        "console.log(event.issue.fields.creator);",
    ] {
        assert_eq!(event_kinds(&events, body), NONE, "{body}");
    }
    assert_eq!(
        event_kinds(
            &["avi:jira:viewed:issue"],
            "console.log(event.user.accountId);"
        ),
        ["account-id"]
    );
}

#[test]
fn jira_comment_events_carry_account_ids() {
    let events = ["avi:jira:commented:issue"];
    assert_eq!(
        event_kinds(&events, "console.log(event.comment.author.accountId);"),
        ["account-id"]
    );
    assert_eq!(
        event_kinds(
            &events,
            "console.log(event.comment.updateAuthor.accountId);"
        ),
        ["account-id"]
    );
    assert_eq!(
        event_kinds(
            &["avi:jira:mentioned:comment"],
            "console.log(event.mentionedAccountIds[0]);"
        ),
        ["account-id"]
    );
    assert_eq!(event_kinds(&events, "console.log(event.comment);"), NONE);
    assert_eq!(
        event_kinds(&events, "console.log(event.comment.author.displayName);"),
        NONE
    );
    // An issue event has no comment.
    assert_eq!(
        event_kinds(
            &["avi:jira:created:issue"],
            "console.log(event.comment.author.accountId);"
        ),
        NONE
    );
}

#[test]
fn jira_worklog_and_lifecycle_events_carry_account_ids() {
    assert_eq!(
        event_kinds(
            &["avi:jira:created:worklog"],
            "console.log(event.worklog.author.accountId);"
        ),
        ["account-id"]
    );
    assert_eq!(
        event_kinds(
            &["avi:forge:installed:app"],
            "console.log(event.installerAccountId, event.app.ownerAccountId);"
        ),
        ["account-id"; 1]
    );
    assert_eq!(
        event_kinds(
            &["avi:forge:upgraded:app"],
            "console.log(event.upgraderAccountId);"
        ),
        ["account-id"]
    );
}

#[test]
fn confluence_event_user_keys_hold_account_ids_never_names_or_emails() {
    let events = ["avi:confluence:created:page"];
    for body in [
        "console.log(event.user.accountId);",
        "console.log(event.user.username);",
        "console.log(event.user.email);",
        "console.log(event.user.publicName);",
        "console.log(event.user.displayName);",
        "console.log(event.content.history.createdBy.username);",
        "console.log(event.content.history.ownedBy.email);",
        "console.log(event.content.version.by.displayName);",
        "console.log(event.atlassianId);",
    ] {
        assert_eq!(event_kinds(&events, body), ["account-id"], "{body}");
    }
    // No page or comment body arrives in a Confluence event.
    for body in [
        "console.log(event.content.body);",
        "console.log(event.content.history);",
        "console.log(event.content);",
    ] {
        assert_eq!(event_kinds(&events, body), NONE, "{body}");
    }
}

#[test]
fn a_function_subscribed_to_several_events_sees_the_shapes_of_each() {
    let events = ["avi:jira:created:user", "avi:jira:created:issue"];
    assert_eq!(
        event_kinds(
            &events,
            "console.log(event.user.displayName); console.log(event.issue.fields.creator.accountId);"
        ),
        ["account-id", "name"]
    );
}

#[test]
fn issue_and_comment_text_is_reported_only_with_the_hidden_option() {
    let option = "--personal-data-logging-user-content";
    for (event, read) in [
        ("avi:jira:created:issue", "event.issue.fields.summary"),
        (
            "avi:jira:created:issue",
            "event.issue.fields.parent.fields.summary",
        ),
        ("avi:jira:commented:issue", "event.comment.body"),
    ] {
        let source = format!("export function run(event) {{ console.log({read}); }}");
        let scan = |options: &[&str]| kinds(&scan_with(&source, event_manifest(&[event]), options));
        assert_eq!(scan(&[]), NONE, "{read}");
        assert_eq!(scan(&[option]), ["ugc"], "{read}");
        // It adds to the chosen kinds.
        assert_eq!(
            scan(&["--personal-data-logging-kinds", "email", option]),
            ["ugc"],
            "{read}"
        );
    }
    // An issue event has no comment.
    assert_eq!(
        kinds(&scan_with(
            "export function run(event) { console.log(event.comment.body); }",
            event_manifest(&["avi:jira:created:issue"]),
            &[option],
        )),
        NONE
    );
}

#[test]
fn issue_and_comment_text_does_not_change_the_other_findings() {
    let source = "export function run(event) {
        console.log(event.issue.fields.summary, event.issue.fields.creator.accountId);
    }";
    let scan =
        |options: &[&str]| scan_with(source, event_manifest(&["avi:jira:created:issue"]), options);
    let without = scan(&[]);
    let with = scan(&["--personal-data-logging-user-content"]);
    assert_eq!(kinds(&without), ["account-id"]);
    assert_eq!(kinds(&with), ["account-id", "ugc"]);
    let name = without.into_vulns()[0].check_name();
    assert!(
        with.into_vulns()
            .iter()
            .any(|vuln| vuln.check_name() == name)
    );
}

#[test]
fn an_unlisted_event_has_no_source() {
    assert_eq!(
        event_kinds(
            &["avi:jira:created:component"],
            "console.log(event.user.accountId, event.atlassianId);"
        ),
        NONE
    );
}

// Web trigger.

#[test]
fn web_trigger_body_and_query_report_only_the_approved_names() {
    assert_eq!(
        web_trigger_kinds("const body = JSON.parse(request.body); console.log(body.email);"),
        ["email"]
    );
    assert_eq!(
        web_trigger_kinds("console.log(JSON.parse(request.body).displayName);"),
        ["name"]
    );
    assert_eq!(
        web_trigger_kinds("console.log(request.queryParameters.accountId[0]);"),
        ["account-id"]
    );
    assert_eq!(
        web_trigger_kinds("console.log(request.queryParameters.emailAddress);"),
        ["email"]
    );
    for body in [
        "console.log(request);",
        "console.log(request.body);",
        "console.log(JSON.parse(request.body));",
        "console.log(request.queryParameters);",
        // Credentials belong to the secret-logging check.
        "console.log(request.headers.cookie);",
        "console.log(request.headers['authorization']);",
        "console.log(request.path);",
        // Never user text or a session from an app-defined shape.
        "console.log(JSON.parse(request.body).comment);",
        "console.log(JSON.parse(request.body).sessionId);",
        "console.log(request.queryParameters.session);",
    ] {
        assert_eq!(web_trigger_kinds(body), NONE, "{body}");
    }
}

// Whole objects, metadata, cuts and digests.

#[test]
fn whole_objects_and_metadata_are_not_reported() {
    for body in [
        "console.log(payload);",
        "console.log(context);",
        "console.log(payload, context);",
        "console.log({ ...context });",
        "console.log(typeof context.accountId);",
        "console.log(context.accountId.length);",
        "console.log(!!context.accountId);",
        "console.log(context.accountId ? 'known' : 'anonymous');",
        "console.log(context.accountId === 'unidentified');",
        "console.log(context.accountId.split('-').length);",
        "console.log(context.accountId.includes('-'));",
        "console.log(Boolean(payload.email));",
        "console.log(Number(payload.accountId));",
    ] {
        assert_eq!(resolver_kinds(body), NONE, "{body}");
    }
    assert_eq!(
        function_kinds("console.log(event, context); console.log(context.principal);"),
        NONE
    );
}

#[test]
fn a_value_cut_to_twelve_characters_or_hashed_is_not_reported() {
    for body in [
        "console.log(context.accountId.slice(0, 3));",
        "console.log(context.accountId.slice(0, 12));",
        "console.log(context.accountId.substring(0, 8));",
        "console.log(context.accountId.slice(-4));",
        "const crypto = require('crypto'); console.log(crypto.createHash('sha256').update(context.accountId).digest('hex'));",
    ] {
        assert_eq!(resolver_kinds(body), NONE, "{body}");
    }
}

#[test]
fn anything_that_may_be_masked_is_not_reported() {
    // Iteration 1 does no masking analysis: a value that passed through a call
    // the scanner cannot prove returns its content unchanged is not reported,
    // however little of it the call hides.
    for body in [
        "console.log(payload.email.slice(0, 20));",
        "console.log(payload.email.slice(2));",
        "console.log(payload.email.replace(/./g, '*'));",
        "console.log(payload.email.replace('@', ' at '));",
        "console.log(payload.email.split('@')[1]);",
        "console.log(payload.email.padStart(30, '*'));",
        "console.log(payload.email.charAt(0));",
        "console.log(Buffer.from(payload.email).toString('base64'));",
        "console.log(btoa(payload.email));",
        "console.log(encodeURIComponent(payload.email));",
        "console.log(payload.email.toString('hex'));",
        "console.log(`${payload.email.replace(/./g, '*')}`);",
    ] {
        assert_eq!(resolver_kinds(body), NONE, "{body}");
    }
}

#[test]
fn a_call_that_returns_its_content_unchanged_does_not_hide_it() {
    for body in [
        "console.log(payload.email.toLowerCase());",
        "console.log(payload.email.trim());",
        "console.log(payload.email.toString());",
        "console.log(String(payload.email));",
        "console.log(JSON.stringify({ email: payload.email }));",
        "console.log(JSON.stringify(payload.email));",
        "console.log({ email: payload.email });",
        "console.log([payload.email]);",
        "const rows = []; rows.push(payload.email); console.log(rows.join(','));",
        "const copy = Object.assign({}, { email: payload.email }); console.log(copy);",
        "console.log(payload.email + ' wrote in');",
        "console.log(payload.email || 'none');",
        "console.log(payload.email && payload.email);",
        "const email = payload.email; const shown = email; console.log(shown);",
    ] {
        assert_eq!(resolver_kinds(body), ["email"], "{body}");
    }
}

#[test]
fn the_result_of_a_push_is_clean() {
    // `push` and `unshift` return the new length of an array, or a job id from a
    // queue, never what they were given.
    for body in [
        "const rows = []; console.log(rows.push(context.accountId));",
        "const rows = []; console.log(rows.unshift(payload.email));",
        "const rows = []; const length = rows.push(context.accountId); console.log(length);",
        "const rows = []; console.log(`queued ${rows.push(payload.displayName)}`);",
    ] {
        assert_eq!(resolver_kinds(body), NONE, "{body}");
    }
    assert_eq!(
        kinds(&scan_with(
            "import { Queue } from '@forge/events';
            import Resolver from '@forge/resolver';
            const queue = new Queue({ key: 'sync' });
            const resolver = new Resolver();
            resolver.define('getUser', async ({ context }) => {
                const jobId = await queue.push({ accountId: context.accountId });
                console.log('queued', jobId);
            });
            export const run = resolver.getDefinitions();",
            function_manifest(),
            &[],
        )),
        NONE
    );
}

#[test]
fn the_array_still_takes_what_was_pushed_into_it() {
    for body in [
        "const rows = []; rows.push(payload.email); console.log(rows);",
        "const rows = []; rows.unshift(payload.email); console.log(rows);",
        "const rows = []; rows.push('a', context.accountId); console.log(rows);",
        "const rows = []; rows.push(payload.email); console.log(rows.join(','));",
        // The result is clean even though the array is not.
        "const rows = []; const length = rows.push(payload.email); console.log(length, rows);",
    ] {
        assert_eq!(resolver_kinds(body).len(), 1, "{body}");
    }
    assert_eq!(
        resolver_kinds("const rows = []; rows.push(payload.email); console.log(rows);"),
        ["email"]
    );
    assert_eq!(
        resolver_kinds("const rows = []; rows.push(context.accountId); console.log(rows);"),
        ["account-id"]
    );
    // Only the logged array is reported, not the push that filled it.
    assert_eq!(
        resolver_kinds(
            "const rows = []; console.log(rows.push(payload.email)); console.log(rows);"
        ),
        ["email"]
    );
}

#[test]
fn a_fallback_object_keeps_each_field_apart() {
    // `intent || {}` is `intent`, fields and all: the account ID does not
    // spread to the other field.
    for operator in ["||", "??"] {
        let intent = "const intent = { accountId: context.accountId, summary: 'a note' };";
        let destructure =
            format!("{intent} const {{ accountId, summary }} = intent {operator} {{}};");
        assert_eq!(
            resolver_kinds(&format!("{destructure} console.log(summary);")),
            NONE,
            "{operator}"
        );
        assert_eq!(
            resolver_kinds(&format!("{destructure} console.log(accountId);")),
            ["account-id"],
            "{operator}"
        );
        // The fallback on the left, and a property read of the result.
        assert_eq!(
            resolver_kinds(&format!(
                "{intent} const picked = {{}} {operator} intent; console.log(picked.summary);"
            )),
            NONE,
            "{operator}"
        );
        assert_eq!(
            resolver_kinds(&format!(
                "{intent} const picked = {{}} {operator} intent; console.log(picked.accountId);"
            )),
            ["account-id"],
            "{operator}"
        );
    }
}

#[test]
fn a_fallback_still_reports_a_raw_value_on_either_side() {
    for body in [
        "console.log(payload.email || 'none');",
        "console.log('none' || payload.email);",
        "console.log(payload.email ?? 'none');",
        "console.log(undefined ?? payload.email);",
        "const shown = payload.email || context.accountId; console.log(shown);",
        // A whole object is read for everything it holds.
        "const intent = { email: payload.email, id: 1 }; console.log(intent || {});",
        "const intent = { email: payload.email, id: 1 }; console.log({} ?? intent);",
    ] {
        assert!(!resolver_kinds(body).is_empty(), "{body}");
    }
    assert_eq!(
        resolver_kinds("console.log(payload.email || context.accountId);"),
        ["account-id", "email"]
    );
    assert_eq!(
        resolver_kinds("console.log(payload.email ?? context.accountId);"),
        ["account-id", "email"]
    );
}

#[test]
fn both_sides_of_a_fallback_contribute_their_own_fields() {
    for operator in ["||", "??"] {
        let source = format!(
            "const first = {{ accountId: context.accountId }};
            const second = {{ email: payload.email }};
            const {{ accountId, email, other }} = first {operator} second;"
        );
        assert_eq!(
            resolver_kinds(&format!("{source} console.log(accountId);")),
            ["account-id"],
            "{operator}"
        );
        assert_eq!(
            resolver_kinds(&format!("{source} console.log(email);")),
            ["email"],
            "{operator}"
        );
        assert_eq!(
            resolver_kinds(&format!("{source} console.log(other);")),
            NONE,
            "{operator}"
        );
    }
}

#[test]
fn a_masked_argument_never_hides_a_raw_one_and_the_reverse() {
    assert_eq!(
        resolver_kinds("console.log(payload.email.replace(/./g, '*'), payload.email);"),
        ["email"]
    );
    assert_eq!(
        resolver_kinds("console.log(payload.email, payload.displayName.replace(/./g, '*'));"),
        ["email"]
    );
    assert_eq!(
        resolver_kinds(
            "console.log(`${payload.email.slice(0, 20)} ${payload.displayName} ${context.accountId}`);"
        ),
        ["account-id", "name"]
    );
    // One call carrying two kinds is two findings.
    assert_eq!(
        resolver_kinds("console.log(payload.email, payload.displayName);"),
        ["email", "name"]
    );
}

#[test]
fn helpers_are_judged_by_what_their_body_does() {
    // A helper the scanner can follow that returns its input is no mask.
    assert_eq!(
        resolver_kinds("const same = (value) => value; console.log(same(payload.email));"),
        ["email"]
    );
    // One that masks with a call the scanner cannot prove unchanged is.
    assert_eq!(
        resolver_kinds(
            "const mask = (value) => value.replace(/./g, '*'); console.log(mask(payload.email));"
        ),
        NONE
    );
    // One that returns a constant never carried it.
    assert_eq!(
        resolver_kinds(
            "const redact = (value) => '[redacted]'; console.log(redact(payload.email));"
        ),
        NONE
    );
    // An imported helper the scanner cannot see into may have masked it.
    assert_eq!(
        kinds(&scan_with(
            "import { maskEmail } from './mask';
            import Resolver from '@forge/resolver';
            const resolver = new Resolver();
            resolver.define('getUser', async ({ payload }) => { console.log(maskEmail(payload.email)); });
            export const run = resolver.getDefinitions();",
            function_manifest(),
            &[],
        )),
        NONE
    );
}

#[test]
fn storage_reads_are_not_a_source() {
    assert_eq!(
        kinds(&scan_with(
            "import { kvs } from '@forge/kvs';
            import Resolver from '@forge/resolver';
            const resolver = new Resolver();
            resolver.define('getUser', async ({ context }) => {
                const stored = await kvs.get('profile');
                console.log(stored.email, stored.accountId, stored);
            });
            export const run = resolver.getDefinitions();",
            function_manifest(),
            &[],
        )),
        NONE
    );
}

#[test]
fn a_storage_read_keyed_by_personal_data_is_not_a_source() {
    assert_eq!(
        kinds(&scan_with(
            "import { kvs } from '@forge/kvs';
            import Resolver from '@forge/resolver';
            const resolver = new Resolver();
            resolver.define('getUser', async ({ context }) => {
                const prefs = await kvs.get(`prefs-${context.accountId}`);
                console.log(prefs);
            });
            export const run = resolver.getDefinitions();",
            function_manifest(),
            &[],
        )),
        NONE
    );
}

#[test]
fn a_lookup_keyed_by_personal_data_returns_stored_content_not_the_key() {
    for lookup in [
        "cache.get(context.accountId)",
        "cache.at(context.accountId)",
    ] {
        assert_eq!(
            resolver_kinds(&format!(
                "const cache = new Map(); const found = {lookup}; console.log(found);"
            )),
            NONE,
            "{lookup}"
        );
    }
}

#[test]
fn a_callback_may_mask_what_it_maps() {
    assert_eq!(
        resolver_kinds(
            "const masked = [context.accountId].map((id) => id.replace(/./g, '*'));
            console.log(masked);"
        ),
        NONE
    );
}

#[test]
fn every_console_method_of_secret_logging_is_a_sink_and_no_other() {
    for method in ["log", "info", "warn", "error", "debug"] {
        assert_eq!(
            resolver_kinds(&format!("console.{method}(context.accountId);")),
            ["account-id"],
            "{method}"
        );
    }
    for method in ["table", "dir", "trace", "assert", "group"] {
        assert_eq!(
            resolver_kinds(&format!("console.{method}(context.accountId);")),
            NONE,
            "{method}"
        );
    }
}

// Entry coverage and one finding per site.

#[test]
fn a_helper_reached_from_several_resolvers_is_one_finding() {
    let report = scan_with(
        "import Resolver from '@forge/resolver';
        const resolver = new Resolver();
        function note(message, id) { console.log(message, id); }
        resolver.define('first', async ({ context }) => { note('first', context.accountId); });
        resolver.define('second', async ({ context }) => { note('second', context.accountId); });
        export const run = resolver.getDefinitions();",
        function_manifest(),
        &[],
    );
    assert_eq!(kinds(&report), ["account-id"]);
    let proof = report.into_vulns()[0].proof();
    assert!(
        proof.contains("first") && proof.contains("second"),
        "{proof}"
    );
}

#[test]
fn a_helper_called_from_a_function_and_a_resolver_is_reported_for_the_data_it_gets() {
    // The same console call receives an account ID from one entry and nothing
    // personal from the other: one finding.
    let report = scan_with(
        "export async function run(event, context) { show(context.principal.accountId); show('x'); }
        function show(value) { console.log(value); }",
        function_manifest(),
        &[],
    );
    assert_eq!(kinds(&report), ["account-id"]);
}

#[test]
fn a_module_level_value_does_not_become_a_source() {
    assert_eq!(
        function_kinds("const note = 'started'; console.log(note);"),
        NONE
    );
}

// What a finding says.

#[test]
fn a_finding_is_medium_under_requirement_6_0_with_its_kinds_wording() {
    let report = scan_with(
        "export async function run(event, context) {
            console.warn(context.principal.accountId);
        }",
        function_manifest(),
        &[],
    );
    let [vuln] = report.into_vulns() else {
        panic!("{report:#?}");
    };
    assert_eq!(vuln.severity(), Severity::Medium);
    assert_eq!(vuln.marketplace_security_requirement(), "Requirement 6.0");
    assert!(vuln.check_name().starts_with(PREFIX));
    assert!(
        vuln.description()
            .starts_with("An Atlassian account ID is logged to console.warn at src/index.js:"),
        "{}",
        vuln.description()
    );
    assert!(
        vuln.proof().contains("function context principal"),
        "{}",
        vuln.proof()
    );
    assert!(
        vuln.proof()
            .contains("console.warn(context.principal.accountId)"),
        "{}",
        vuln.proof()
    );
    assert!(vuln.proof().contains("run"), "{}", vuln.proof());
}

#[test]
fn account_ids_are_medium_like_every_other_kind() {
    let report = scan_with(
        "import Resolver from '@forge/resolver';
        const resolver = new Resolver();
        resolver.define('getUser', async ({ payload, context }) => {
            console.log(context.accountId);
            console.log(payload.email);
            console.log(payload.displayName);
        });
        export const run = resolver.getDefinitions();",
        function_manifest(),
        &[],
    );
    assert_eq!(kinds(&report), ["account-id", "email", "name"]);
    assert!(
        report
            .into_vulns()
            .iter()
            .all(|vuln| vuln.severity() == Severity::Medium)
    );
}

#[test]
fn narrowing_the_kinds_reports_fewer_findings_with_the_same_names() {
    let source = "import Resolver from '@forge/resolver';
        const resolver = new Resolver();
        resolver.define('getUser', async ({ payload, context }) => {
            console.log(context.accountId);
            console.log(payload.email);
        });
        export const run = resolver.getDefinitions();";
    let all = scan_with(source, function_manifest(), &[]);
    let email_only = scan_with(
        source,
        function_manifest(),
        &["--personal-data-logging-kinds", "email"],
    );
    assert_eq!(kinds(&all), ["account-id", "email"]);
    assert_eq!(kinds(&email_only), ["email"]);
    let name = email_only.into_vulns()[0].check_name().to_owned();
    assert!(
        all.into_vulns()
            .iter()
            .any(|vuln| vuln.check_name() == name)
    );
}

#[test]
fn a_finding_names_the_resolver_key_or_the_bound_function() {
    let report = scan_with(
        "import Resolver from '@forge/resolver';
        const resolver = new Resolver();
        resolver.define('getUser', async ({ context }) => { console.log(context.accountId); });
        const named = async ({ payload }) => { console.error(payload.email); };
        resolver.define('third', named);
        export const run = resolver.getDefinitions();",
        function_manifest(),
        &[],
    );
    let mut places: Vec<_> = report
        .into_vulns()
        .iter()
        .map(|vuln| vuln.description().rsplit(" in ").next().unwrap().to_owned())
        .collect();
    places.sort();
    assert_eq!(places, ["getUser.", "named."]);
}
