//! Values keep their taint through loops and callbacks.

use super::*;

fn project(source: &str) -> MockForgeProject<'_> {
    let mut project = MockForgeProject::files_from_string(source);
    project.manifest_file_content = Some("modules:\n  macro:\n    - key: test\n      function: main\n      title: Test\n  function:\n    - key: main\n      handler: index.run\napp:\n  id: test-app\npermissions:\n  scopes: []\n".to_owned());
    project
}

fn scan(source: &str, scanner: &str) -> Report {
    let mut project = project("// src/index.js\n");
    project.add_file("src/index.js", source);
    scan_directory_test_with_args(project, Args::parse_from(["fsrt", "--scanners", scanner]))
}

/// Logged-secret findings for `body`, run after a secret read named `secrets`
/// and a non-secret read named `rows`.
fn logged_secrets(body: &str) -> usize {
    let source = format!(
        "import {{ kvs }} from '@forge/kvs';
         export async function run() {{
             const secrets = await kvs.getSecret('key');
             const rows = await kvs.get('key');
             {body}
         }}"
    );
    let report = scan(&source, "secret-logging");
    assert!(!report.has_errors(), "{source}\n{report:#?}");
    report.into_vulns().len()
}

fn assert_logged(cases: &[(&str, usize)]) {
    for &(body, count) in cases {
        assert_eq!(logged_secrets(body), count, "{body}");
    }
}

#[test]
fn for_of_binds_the_element_of_a_tainted_value() {
    assert_logged(&[
        ("for (const secret of secrets) console.log(secret);", 1),
        ("for (let secret of secrets) console.log(secret);", 1),
        (
            "let secret; for (secret of secrets) console.log(secret);",
            1,
        ),
        (
            "for (const secret of secrets) { console.log(secret.token); }",
            1,
        ),
        ("for (const { token } of secrets) console.log(token);", 1),
        (
            "for (const [first] of secrets) console.log(first.token);",
            1,
        ),
        (
            "for await (const secret of secrets) console.log(secret);",
            1,
        ),
        (
            "for (const secret of secrets) { const copy = secret; console.log(copy); }",
            1,
        ),
    ]);
}

#[test]
fn for_of_over_an_untainted_value_stays_clean() {
    assert_logged(&[
        ("for (const row of rows) console.log(row);", 0),
        ("for (const item of ['a', 'b']) console.log(item);", 0),
        ("for (const item of secrets) console.log('static');", 0),
        (
            "for (const item of secrets) { const item2 = 'x'; console.log(item2); }",
            0,
        ),
    ]);
}

#[test]
fn for_in_binds_keys_not_values() {
    assert_logged(&[
        ("for (const key in secrets) console.log(key);", 0),
        ("for (const key in secrets) console.log(secrets);", 1),
    ]);
}

#[test]
fn for_each_callback_receives_the_element() {
    assert_logged(&[
        ("secrets.forEach(secret => console.log(secret));", 1),
        ("secrets.forEach(secret => { console.log(secret); });", 1),
        (
            "secrets.forEach(function (secret) { console.log(secret); });",
            1,
        ),
        ("secrets.forEach(({ token }) => console.log(token));", 1),
        (
            "secrets.forEach((secret, index) => console.log(secret));",
            1,
        ),
        (
            "secrets.forEach(secret => { if (secret.ok) { console.log(secret); } });",
            1,
        ),
        ("rows.forEach(row => console.log(row));", 0),
        ("secrets.forEach(secret => console.log('static'));", 0),
        ("secrets.forEach(secret => console.log(rows));", 0),
        ("['a'].forEach(item => console.log(item));", 0),
    ]);
}

#[test]
fn map_callback_receives_the_element_and_its_result_is_the_mapped_value() {
    assert_logged(&[
        ("secrets.map(secret => console.log(secret));", 1),
        (
            "secrets.map(secret => secret.token).forEach(name => console.log(name));",
            1,
        ),
        (
            "const names = secrets.map(secret => secret.token); console.log(names.join(','));",
            1,
        ),
        (
            "const names = secrets.map(secret => secret); console.log(names[0].token);",
            1,
        ),
        (
            "const names = secrets.map(function (secret) { return secret.token; }); console.log(names);",
            1,
        ),
        (
            "const names = secrets.map(secret => { return secret; }); names.forEach(name => console.log(name));",
            1,
        ),
        (
            "secrets.map(secret => secret.token).map(name => name.trim()).forEach(name => console.log(name));",
            1,
        ),
        (
            "rows.map(row => row.name).forEach(name => console.log(name));",
            0,
        ),
        (
            "secrets.map(secret => 'redacted').forEach(name => console.log(name));",
            0,
        ),
        (
            "secrets.map(secret => rows).forEach(name => console.log(name));",
            0,
        ),
        (
            "const names = secrets.map(secret => 'redacted'); console.log(names.join(','));",
            0,
        ),
    ]);
}

#[test]
fn filter_callback_receives_the_element_and_keeps_the_receiver() {
    assert_logged(&[
        ("secrets.filter(secret => console.log(secret));", 1),
        (
            "secrets.filter(secret => secret.active).forEach(secret => console.log(secret));",
            1,
        ),
        (
            "const kept = secrets.filter(secret => secret.active); console.log(kept);",
            1,
        ),
        (
            "rows.filter(row => row.active).forEach(row => console.log(row));",
            0,
        ),
        ("rows.filter(row => console.log(row));", 0),
    ]);
}

#[test]
fn then_callback_receives_the_resolved_value() {
    assert_logged(&[
        (
            "kvs.getSecret('key').then(secret => console.log(secret));",
            1,
        ),
        (
            "kvs.getSecret('key').then(secrets => secrets.map(secret => secret.token)).then(names => names.forEach(name => console.log(name)));",
            1,
        ),
        (
            "kvs.getSecret('key').then(secrets => { for (const secret of secrets) console.log(secret); });",
            1,
        ),
        (
            "secrets.map(secret => secret.token).then(name => console.log(name));",
            1,
        ),
        ("kvs.get('key').then(row => console.log(row));", 0),
        (
            "kvs.getSecret('key').then(secret => console.log('static'));",
            0,
        ),
    ]);
}

#[test]
fn catch_callback_receives_the_tracked_value() {
    assert_logged(&[
        (
            "kvs.getSecret('key').catch(error => console.log(error));",
            1,
        ),
        (
            "kvs.getSecret('key').catch(function (error) { console.log(error); });",
            1,
        ),
        (
            "kvs.getSecret('key').catch(() => null).then(secret => console.log(secret));",
            1,
        ),
        ("kvs.get('key').catch(error => console.log(error));", 0),
        (
            "kvs.getSecret('key').catch(error => console.log('static'));",
            0,
        ),
    ]);
}

#[test]
fn callbacks_do_not_return_from_the_enclosing_function() {
    assert_logged(&[
        (
            "secrets.forEach(secret => { if (!secret) return; }); console.log(secrets);",
            1,
        ),
        (
            "secrets.map(secret => { return 'x'; }); console.log(secrets);",
            1,
        ),
        (
            "secrets.filter(secret => { return false; }); console.log(secrets);",
            1,
        ),
        (
            "kvs.get('key').catch(error => { return null; }); console.log(secrets);",
            1,
        ),
    ]);
}

#[test]
fn callbacks_see_captured_variables_and_shadow_them_with_parameters() {
    assert_logged(&[
        ("rows.forEach(row => console.log(secrets));", 1),
        (
            "const secret = 'public'; secrets.forEach(secret => console.log(secret));",
            1,
        ),
        ("rows.forEach(secrets => console.log(secrets));", 0),
    ]);
}

#[test]
fn nested_loops_and_callbacks_carry_the_value_to_the_innermost_sink() {
    assert_logged(&[
        (
            "for (const group of secrets) { group.forEach(member => console.log(member)); }",
            1,
        ),
        (
            "secrets.forEach(group => { for (const member of group) console.log(member); });",
            1,
        ),
        (
            "Promise.all(secrets.map(async secret => { console.log(secret); }));",
            1,
        ),
        (
            "for (const row of rows) { row.forEach(cell => console.log(cell)); }",
            0,
        ),
    ]);
}

#[test]
fn other_scanners_share_the_iteration_flow() {
    for (body, count) in [
        ("for (const command of input) eval(command);", 1),
        ("input.forEach(command => eval(command));", 1),
        (
            "input.map(command => command.trim()).forEach(command => eval(command));",
            1,
        ),
        (
            "input.filter(command => command).forEach(command => eval(command));",
            1,
        ),
        (
            "Promise.resolve(input).then(commands => eval(commands));",
            1,
        ),
        ("['ls'].forEach(command => eval(command));", 0),
        ("for (const command of ['ls']) eval(command);", 0),
    ] {
        let source = format!("export function run(input) {{ {body} }}");
        let report = scan(&source, "arbitrary-code-execution");
        assert!(
            report.contains_arbitrary_code_execution_vuln(count),
            "{body}\n{report:#?}"
        );
    }
}
