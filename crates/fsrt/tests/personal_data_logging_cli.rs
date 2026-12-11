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
    assert!(help.contains("[default: name email account-id ugc]"));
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
