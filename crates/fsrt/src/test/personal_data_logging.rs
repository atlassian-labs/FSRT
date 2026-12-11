use super::*;

const PREFIX: &str = "Custom-Check-Personal-Data-Logging-";

fn project(source: &str) -> MockForgeProject<'_> {
    let mut project = MockForgeProject::files_from_string(source);
    project.manifest_file_content = Some("modules:\n  function:\n    - key: main\n      handler: index.run\napp:\n  id: test-app\npermissions:\n  scopes: []\n".to_owned());
    project
}

fn personal_data_findings(report: &Report) -> usize {
    report
        .into_vulns()
        .iter()
        .filter(|vuln| vuln.check_name().starts_with(PREFIX))
        .count()
}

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
    let source = "// src/index.js
        export function run(event, context) {
            console.log(context.principal.accountId);
        }";
    assert_eq!(
        personal_data_findings(&scan_directory_test(project(source))),
        0
    );
}

#[test]
fn personal_data_logging_runs_alone_and_with_other_scanners() {
    let source = "// src/index.js
        export function run(event, context) {
            console.log('started');
        }";
    for scanners in [
        "personal-data-logging",
        "secret-logging,personal-data-logging",
    ] {
        let report = scan_directory_test_with_args(
            project(source),
            Args::parse_from(["fsrt", "--scanners", scanners]),
        );
        assert!(!report.has_errors());
        assert!(report.has_no_vulns());
    }
}

#[test]
fn personal_data_kinds_are_limited_by_the_option() {
    let all = Args::parse_from(["fsrt"]);
    assert_eq!(all.personal_data_logging.kinds().count(), 4);
    let args = Args::parse_from([
        "fsrt",
        "--scanners",
        "personal-data-logging",
        "--personal-data-logging-kinds",
        "email,account-id",
    ]);
    let kinds: Vec<_> = args.personal_data_logging.kinds().collect();
    assert_eq!(
        kinds,
        [
            forge_analyzer::checkers::PersonalDataKind::Email,
            forge_analyzer::checkers::PersonalDataKind::AccountId
        ]
    );
}
