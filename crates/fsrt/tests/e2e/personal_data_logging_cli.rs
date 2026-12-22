use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const PREFIX: &str = "Custom-Check-Personal-Data-Logging-";

fn fsrt(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fsrt"))
        .args(args)
        .env_remove("FORGE_LOG")
        .output()
        .unwrap()
}

/// A Forge app with one function handler, written to a fresh directory below
/// `name`, so a test can scan the same code at different depths.
fn write_app(name: &str, handler: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("personal-data-logging");
    let dir = root.join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("manifest.yml"),
        "modules:\n  function:\n    - key: main\n      handler: index.run\napp:\n  id: ari:cloud:ecosystem::app/test-id\n  runtime:\n    name: nodejs22.x\npermissions:\n  scopes: []\n",
    )
    .unwrap();
    fs::write(dir.join("src/index.js"), handler).unwrap();
    dir
}

fn scan(dir: &Path, scanners: &str) -> serde_json::Value {
    let output = fsrt(&["--scanners", scanners, dir.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["errors"], false);
    report
}

fn personal_data_findings(report: &serde_json::Value) -> Vec<&serde_json::Value> {
    report["vulns"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|vuln| {
            vuln["check_name"]
                .as_str()
                .is_some_and(|name| name.starts_with(PREFIX))
        })
        .collect()
}

#[test]
fn help_lists_personal_data_logging_options_under_their_own_heading() {
    let output = fsrt(&["--help"]);
    // Compare without the terminal-dependent line wrapping.
    let help = String::from_utf8(output.stdout)
        .unwrap()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    assert!(output.status.success());
    assert!(help.contains("Personal data logging (--scanners personal-data-logging):"));
    assert!(help.contains("--personal-data-logging-kinds <KINDS>"));
    assert!(help.contains("[default: name email account-id]"));
    assert!(!help.contains("personal-data-logging-user-content"));
    // Usernames and session IDs are not kinds of this scanner.
    assert!(!help.contains("username"));
    assert!(!help.contains("session-id"));
}

#[test]
fn an_unknown_kind_is_refused() {
    for kind in ["username", "session-id", "phone"] {
        let output = fsrt(&[
            "--scanners",
            "personal-data-logging",
            "--personal-data-logging-kinds",
            kind,
        ]);
        assert!(!output.status.success(), "{kind} was accepted");
    }
}

#[test]
fn the_scanner_runs_only_when_selected() {
    let dir = write_app(
        "opt-in",
        "export function run(event, context) {\n  console.log(context.principal.accountId);\n}\n",
    );
    // Selected alone, on its own or with another scanner, it scans cleanly.
    scan(&dir, "personal-data-logging");
    scan(&dir, "secret,personal-data-logging");
    // Another scanner's scan never carries one of its findings.
    let output = fsrt(&["--scanners", "secret", dir.to_str().unwrap()]);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(personal_data_findings(&report).is_empty());
}

fn check_names(report: &serde_json::Value) -> Vec<String> {
    let mut names: Vec<_> = personal_data_findings(report)
        .iter()
        .map(|vuln| vuln["check_name"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    names
}

const HANDLER: &str = "export function run(event, context) {\n  console.log('who', context.principal.accountId);\n}\n";

#[test]
fn a_finding_has_the_golden_check_name() {
    let dir = write_app("golden", HANDLER);
    let report = scan(&dir, "personal-data-logging");
    // fnv1a64 over the versioned domain, src/index.js, run, log, account-id, 0.
    assert_eq!(
        check_names(&report),
        ["Custom-Check-Personal-Data-Logging-12223400486595396372"],
    );
}

#[test]
fn the_name_survives_a_move_an_unrelated_edit_and_a_change_of_logged_text() {
    let original = check_names(&scan(
        &write_app("stable/a", HANDLER),
        "personal-data-logging",
    ));
    assert_eq!(original.len(), 1);

    // The same app at another directory depth.
    let deeper = check_names(&scan(
        &write_app("stable/deeper/still/b", HANDLER),
        "personal-data-logging",
    ));
    assert_eq!(deeper, original);

    // Lines added above, which move the line numbers.
    let above = format!(
        "// note\n\nconst unrelated = 1;\nfunction helper() {{ return unrelated; }}\n{HANDLER}"
    );
    assert_eq!(
        check_names(&scan(
            &write_app("stable/c", &above),
            "personal-data-logging"
        )),
        original
    );

    // A different message in the logged call.
    let edited = HANDLER.replace("'who'", "'the caller was'");
    assert_eq!(
        check_names(&scan(
            &write_app("stable/d", &edited),
            "personal-data-logging"
        )),
        original
    );

    // The check name does not depend on which kinds are asked for.
    let narrowed = fsrt(&[
        "--scanners",
        "personal-data-logging",
        "--personal-data-logging-kinds",
        "account-id",
        write_app("stable/e", HANDLER).to_str().unwrap(),
    ]);
    let narrowed: serde_json::Value = serde_json::from_slice(&narrowed.stdout).unwrap();
    assert_eq!(check_names(&narrowed), original);
}

#[test]
fn two_scans_of_the_same_app_report_the_same_findings() {
    let dir = write_app("repeat", HANDLER);
    let first = scan(&dir, "personal-data-logging");
    let second = scan(&dir, "personal-data-logging");
    assert_eq!(first["vulns"], second["vulns"]);
}

#[test]
fn two_findings_at_one_site_and_two_sites_get_distinct_names() {
    let source = "export function run(event, context) {\n  console.log(context.principal.accountId);\n  console.log(context.principal.accountId);\n  console.warn(context.principal.accountId);\n}\n";
    let names = check_names(&scan(
        &write_app("distinct", source),
        "personal-data-logging",
    ));
    assert_eq!(names.len(), 3);
    let mut unique = names.clone();
    unique.dedup();
    assert_eq!(unique, names);
}

#[test]
fn one_sink_reached_from_two_entries_is_one_finding() {
    let dir = write_app(
        "two-entries",
        "function show(value) { console.log(value); }\nexport function run(event, context) { show(context.principal.accountId); }\nexport function second(event, context) { show(context.actorAccountId); }\n",
    );
    fs::write(
        dir.join("manifest.yml"),
        "modules:\n  function:\n    - key: main\n      handler: index.run\n    - key: other\n      handler: index.second\napp:\n  id: ari:cloud:ecosystem::app/test-id\n  runtime:\n    name: nodejs22.x\npermissions:\n  scopes: []\n",
    )
    .unwrap();
    let report = scan(&dir, "personal-data-logging");
    assert_eq!(personal_data_findings(&report).len(), 1);
}
