use super::*;
use clap::Parser;

#[derive(Debug, Parser)]
struct TestArgs {
    #[command(flatten)]
    fit: MintFitArgs,
}

#[test]
fn accepts_fct_input_modes() {
    assert!(TestArgs::try_parse_from(["fsrt", "remote-key", "--fct", "provided-fct"]).is_ok());
    assert!(TestArgs::try_parse_from(["fsrt", "remote-key", "--module", "module-key",]).is_ok());
    assert!(
        TestArgs::try_parse_from([
            "fsrt",
            "remote-key",
            "--module",
            "module-key",
            "--ctx",
            r#"{"issueKey":"TEST-1"}"#,
        ])
        .is_ok()
    );
}

#[test]
fn rejects_conflicting_fct_input_modes() {
    for args in [
        &[
            "fsrt",
            "remote-key",
            "--fct",
            "provided-fct",
            "--module",
            "module-key",
        ][..],
        &[
            "fsrt",
            "remote-key",
            "--fct",
            "provided-fct",
            "--module",
            "module-key",
            "--ctx",
            r#"{"issueKey":"TEST-1"}"#,
        ][..],
        &[
            "fsrt",
            "remote-key",
            "--fct",
            "provided-fct",
            "--ctx",
            r#"{"issueKey":"TEST-1"}"#,
        ][..],
    ] {
        let error = TestArgs::try_parse_from(args).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
    }
}

#[test]
fn rejects_incomplete_or_positional_module_inputs() {
    assert!(TestArgs::try_parse_from(["fsrt", "remote-key"]).is_err());
    assert!(
        TestArgs::try_parse_from(["fsrt", "remote-key", "--ctx", r#"{"issueKey":"TEST-1"}"#,])
            .is_err()
    );
    assert!(
        TestArgs::try_parse_from([
            "fsrt",
            "remote-key",
            "--ctx",
            r#"{"issueKey":"TEST-1"}"#,
            "--fct",
            "provided-fct",
        ])
        .is_err()
    );
    assert!(TestArgs::try_parse_from(["fsrt", "module-key", "remote-key"]).is_err());
}
