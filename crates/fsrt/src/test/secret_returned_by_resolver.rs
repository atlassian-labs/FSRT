use super::*;

const RETURNED: &str = "Custom-Check-Secret-Returned-By-Resolver-";
const LOGGED: &str = "Custom-Check-Secret-Logging-";

fn project(source: &str) -> MockForgeProject<'_> {
    let mut project = MockForgeProject::files_from_string(source);
    project.manifest_file_content = Some("modules:\n  macro:\n    - key: test\n      function: main\n      title: Test\n  function:\n    - key: main\n      handler: index.run\napp:\n  id: test-app\npermissions:\n  scopes: []\n".to_owned());
    project
}

fn scan(source: &str) -> Report {
    scan_directory_test_with_args(
        project(source),
        Args::parse_from(["fsrt", "--scanners", "secret-logging"]),
    )
}

/// Scan a resolver whose single handler `read` has `body`.
fn scan_resolver(body: &str) -> Report {
    scan(&format!(
        "// src/index.js
        import Resolver from '@forge/resolver';
        import {{ kvs }} from '@forge/kvs';
        const resolver = new Resolver();
        resolver.define('read', async (req) => {{ {body} }});
        export const run = resolver.getDefinitions();"
    ))
}

fn check_names(report: &Report) -> Vec<&str> {
    report.into_vulns().iter().map(|v| v.check_name()).collect()
}

fn assert_returned(body: &str, count: usize) {
    let report = scan_resolver(&format!(
        "const secret = await kvs.getSecret('key'); {body}"
    ));
    assert!(!report.has_errors());
    let names = check_names(&report);
    assert_eq!(names.len(), count, "body: {body}\n{report:#?}");
    assert!(
        names.iter().all(|name| name.starts_with(RETURNED)),
        "body: {body}\n{report:#?}"
    );
}

#[test]
fn reports_a_resolver_returning_a_value_read_from_secret_storage() {
    for body in [
        "return secret;",
        "return { email: 'a@example.com', token: secret };",
        "return { apiKey: secret };",
        "return [secret];",
        "return `Bearer ${secret}`;",
        "return secret.trim();",
        "return await Promise.resolve(secret);",
        "const value = secret; return value;",
        "return secret || 'none';",
    ] {
        assert_returned(body, 1);
    }
}

#[test]
fn reports_a_secret_returned_through_helpers_and_other_resolver_shapes() {
    for source in [
        // A helper reads the secret and the resolver returns what it gets.
        "// src/index.js
         import Resolver from '@forge/resolver';
         import { kvs } from '@forge/kvs';
         async function loadToken() { return kvs.getSecret('key'); }
         const resolver = new Resolver();
         resolver.define('read', async () => { return { token: await loadToken() }; });
         export const run = resolver.getDefinitions();",
        // An arrow function with an expression body.
        "// src/index.js
         import Resolver from '@forge/resolver';
         import { kvs } from '@forge/kvs';
         const resolver = new Resolver();
         resolver.define('read', () => kvs.getSecret('key'));
         export const run = resolver.getDefinitions();",
        // A fulfillment callback's value is the resolver's return value.
        "// src/index.js
         import Resolver from '@forge/resolver';
         import { kvs } from '@forge/kvs';
         const resolver = new Resolver();
         resolver.define('read', () => kvs.getSecret('key').then(value => ({ value })));
         export const run = resolver.getDefinitions();",
        // The legacy storage export.
        "// src/index.js
         import Resolver from '@forge/resolver';
         import { storage } from '@forge/api';
         const resolver = new Resolver();
         resolver.define('read', async () => ({ token: await storage.getSecret('key') }));
         export const run = resolver.getDefinitions();",
        // makeResolver.
        "// src/index.js
         import { makeResolver } from '@forge/resolver';
         import { kvs } from '@forge/kvs';
         export const run = makeResolver({ read: async () => kvs.getSecret('key') });",
    ] {
        let report = scan(source);
        assert!(!report.has_errors());
        assert_eq!(
            report.into_vulns().len(),
            1,
            "source: {source}\n{report:#?}"
        );
        assert!(check_names(&report)[0].starts_with(RETURNED));
    }
}

#[test]
fn does_not_report_a_returned_value_that_never_touched_get_secret() {
    for body in [
        "return { token: 'literal', apiKey: req.payload.apiKey };",
        "return await kvs.get('token');",
        "const token = await kvs.get('token'); return { token };",
        "const token = process.env.TOKEN; return { token };",
        "return { token: req.payload.token, password: 'x' };",
    ] {
        let report = scan_resolver(body);
        assert!(!report.has_errors());
        assert!(report.into_vulns().is_empty(), "body: {body}\n{report:#?}");
    }
}

#[test]
fn does_not_report_a_secret_that_is_read_but_not_returned() {
    for body in [
        "await kvs.getSecret('key'); return { ok: true };",
        "const secret = await kvs.getSecret('key'); return { configured: Boolean(secret) };",
        "const secret = await kvs.getSecret('key'); return { configured: !!secret, length: secret.length };",
        "const secret = await kvs.getSecret('key'); return { same: secret === req.payload.key };",
        // The response to a call authenticated with the secret is not the secret.
        "const secret = await kvs.getSecret('key'); const res = await fetch(req.payload.url, { headers: { Authorization: secret } }); return res.json();",
        "const { host } = await kvs.getSecret('key'); return { host };",
    ] {
        let report = scan_resolver(body);
        assert!(!report.has_errors());
        assert!(report.into_vulns().is_empty(), "body: {body}\n{report:#?}");
    }
}

#[test]
fn applies_the_secret_logging_rules_for_masking_and_digests() {
    // Masked, replaced or digested before the return: clean, as when logged.
    for (body, count) in [
        ("return secret.slice(-4);", 0),
        ("return `${secret.slice(0, 4)}...${secret.slice(-4)}`;", 0),
        ("return text.split(secret).join('[REDACTED]');", 0),
        ("return hmac.digest('hex');", 0),
        ("return secret.slice(7);", 1),
        ("return secret.toString('base64');", 1),
        ("return text.split(secret).join(secret);", 1),
    ] {
        assert_returned(
            &format!(
                "const text = req.payload.text; const hmac = crypto.createHmac('sha256', secret); {body}"
            ),
            count,
        );
    }
}

#[test]
fn applies_the_secret_logging_property_rules_to_a_returned_secret() {
    for (body, count) in [
        ("return secret.password;", 1),
        ("return { apiToken: secret.config.apiToken };", 1),
        ("return secret.host;", 0),
        ("return secret.config.nextPageToken;", 0),
        (
            "const { host, password } = secret; return { host, password };",
            1,
        ),
        ("const { host } = secret; return { host };", 0),
    ] {
        assert_returned(body, count);
    }
}

#[test]
fn reports_only_the_resolver_return_not_a_helper_return() {
    // The helper returns the secret to the resolver, which returns only a flag.
    let report = scan(
        "// src/index.js
         import Resolver from '@forge/resolver';
         import { kvs } from '@forge/kvs';
         async function loadToken() { return kvs.getSecret('key'); }
         const resolver = new Resolver();
         resolver.define('status', async () => ({ configured: Boolean(await loadToken()) }));
         export const run = resolver.getDefinitions();",
    );
    assert!(!report.has_errors());
    assert!(report.into_vulns().is_empty(), "{report:#?}");
}

#[test]
fn does_not_report_a_return_that_is_not_a_resolver_return() {
    for source in [
        // A function entrypoint is not invoked by the browser.
        "// src/index.js
         import { kvs } from '@forge/kvs';
         export async function run() { return kvs.getSecret('key'); }",
        // A resolver callback's closure is not the resolver's return.
        "// src/index.js
         import Resolver from '@forge/resolver';
         import { kvs } from '@forge/kvs';
         const resolver = new Resolver();
         resolver.define('read', async () => {
             const values = [await kvs.getSecret('key')].map(value => value);
             return { count: values.length };
         });
         export const run = resolver.getDefinitions();",
    ] {
        let report = scan(source);
        assert!(!report.has_errors());
        assert!(
            report.into_vulns().is_empty(),
            "source: {source}\n{report:#?}"
        );
    }
}

#[test]
fn reports_a_return_on_one_branch_and_each_return_separately() {
    assert_returned("if (req.payload.debug) { return secret; } return 'ok';", 1);
    assert_returned(
        "if (req.payload.debug) { return secret; } return { token: secret };",
        2,
    );
}

#[test]
fn reports_logging_and_returning_the_same_secret_as_separate_findings() {
    let report = scan_resolver(
        "const secret = await kvs.getSecret('key'); console.log(secret); return { secret };",
    );
    assert!(!report.has_errors());
    let names = check_names(&report);
    assert_eq!(names.len(), 2, "{report:#?}");
    assert_eq!(
        names.iter().filter(|name| name.starts_with(LOGGED)).count(),
        1
    );
    assert_eq!(
        names
            .iter()
            .filter(|name| name.starts_with(RETURNED))
            .count(),
        1
    );
}

#[test]
fn describes_a_returned_secret_for_the_reviewer() {
    let report = scan_resolver("return await kvs.getSecret('key');");
    let diagnostics = serde_json::to_value(report.into_vulns()).unwrap();
    let diagnostic = &diagnostics.as_array().unwrap()[0];
    assert_eq!(diagnostic["severity"], "High");
    let description = diagnostic["description"].as_str().unwrap();
    assert!(description.contains("returned to the browser by the resolver"));
    let proof = diagnostic["proof"].as_str().unwrap();
    assert!(proof.contains("sink: resolver return"), "{proof}");
    assert!(proof.contains("kvs.getSecret"), "{proof}");
}
