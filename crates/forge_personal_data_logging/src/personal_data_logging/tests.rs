use super::*;

fn checker() -> PersonalDataLoggingChecker {
    PersonalDataLoggingChecker::new(Lrc::default(), PathBuf::from("app"), PersonalDataKind::ALL)
}

fn key(
    file: &str,
    function: &str,
    method: ConsoleMethod,
    kind: PersonalDataKind,
    line: usize,
) -> SiteKey {
    SiteKey {
        file: file.to_owned(),
        function: function.to_owned(),
        method: method.name(),
        kind,
        position: Position::Source { line, column: 5 },
    }
}

fn site(method: ConsoleMethod, expression: &str, row: &str, entry: &str) -> Site {
    Site {
        method,
        location: String::new(),
        expression: expression.to_owned(),
        rows: BTreeSet::from([row.to_owned()]),
        entries: BTreeSet::from([entry.to_owned()]),
    }
}

fn names(checker: PersonalDataLoggingChecker) -> Vec<String> {
    checker
        .into_vulns()
        .into_iter()
        .map(|vuln| vuln.check_name)
        .collect()
}

#[test]
fn fnv1a64_matches_the_published_vectors() {
    assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
    assert_eq!(fnv1a64(b"foobar"), 0x8594_4171_f739_67e8);
}

#[test]
fn kind_ids_are_pinned() {
    let ids: Vec<_> = PersonalDataKind::ALL.iter().map(|kind| kind.id()).collect();
    assert_eq!(ids, ["name", "email", "account-id", "ugc"]);
}

#[test]
fn check_names_are_pinned() {
    // A failing golden name means a change is about to rename every issued
    // finding. Bump `NAME_DOMAIN` on purpose, or undo the change.
    assert_eq!(
        check_name(
            "src/index.js",
            "getUser",
            ConsoleMethod::Log,
            PersonalDataKind::AccountId,
            0
        ),
        "Custom-Check-Personal-Data-Logging-17939070432877517134"
    );
    assert_eq!(
        check_name(
            "src/resolvers/profile.ts",
            "<anonymous>",
            ConsoleMethod::Error,
            PersonalDataKind::Email,
            2
        ),
        "Custom-Check-Personal-Data-Logging-2835591838967257846"
    );
}

#[test]
fn check_name_depends_on_each_input_and_nothing_else() {
    let base = check_name("a.js", "f", ConsoleMethod::Log, PersonalDataKind::Name, 0);
    assert!(base.starts_with("Custom-Check-Personal-Data-Logging-"));
    assert!(
        base["Custom-Check-Personal-Data-Logging-".len()..]
            .chars()
            .all(|c| c.is_ascii_digit())
    );
    let changed = [
        check_name("b.js", "f", ConsoleMethod::Log, PersonalDataKind::Name, 0),
        check_name("a.js", "g", ConsoleMethod::Log, PersonalDataKind::Name, 0),
        check_name("a.js", "f", ConsoleMethod::Warn, PersonalDataKind::Name, 0),
        check_name("a.js", "f", ConsoleMethod::Log, PersonalDataKind::Email, 0),
        check_name("a.js", "f", ConsoleMethod::Log, PersonalDataKind::Name, 1),
    ];
    for name in &changed {
        assert_ne!(*name, base);
    }
    // Fields cannot run into each other.
    assert_ne!(
        check_name("a.jsf", "", ConsoleMethod::Log, PersonalDataKind::Name, 0),
        check_name("a.js", "f", ConsoleMethod::Log, PersonalDataKind::Name, 0)
    );
    assert_eq!(
        base,
        check_name("a.js", "f", ConsoleMethod::Log, PersonalDataKind::Name, 0)
    );
}

#[test]
fn ordinals_count_in_source_order_within_a_path_function_method_and_kind() {
    let mut checker = checker();
    // Recorded out of order, as reaching entries in another order would.
    for line in [30, 10, 20] {
        checker.add_site(
            key(
                "src/a.js",
                "f",
                ConsoleMethod::Log,
                PersonalDataKind::Email,
                line,
            ),
            site(ConsoleMethod::Log, "", "row", "entry"),
        );
    }
    checker.add_site(
        key(
            "src/a.js",
            "f",
            ConsoleMethod::Log,
            PersonalDataKind::Name,
            15,
        ),
        site(ConsoleMethod::Log, "", "row", "entry"),
    );
    checker.add_site(
        key(
            "src/a.js",
            "f",
            ConsoleMethod::Error,
            PersonalDataKind::Email,
            12,
        ),
        site(ConsoleMethod::Error, "", "row", "entry"),
    );
    let expected = |method, kind, ordinal| check_name("src/a.js", "f", method, kind, ordinal);
    let mut found = names(checker);
    found.sort();
    let mut want = vec![
        expected(ConsoleMethod::Log, PersonalDataKind::Email, 0),
        expected(ConsoleMethod::Log, PersonalDataKind::Email, 1),
        expected(ConsoleMethod::Log, PersonalDataKind::Email, 2),
        expected(ConsoleMethod::Log, PersonalDataKind::Name, 0),
        expected(ConsoleMethod::Error, PersonalDataKind::Email, 0),
    ];
    want.sort();
    assert_eq!(found, want);
}

#[test]
fn a_site_reached_from_several_entries_is_one_finding_listing_each() {
    let mut checker = checker();
    let key = key(
        "src/a.js",
        "log",
        ConsoleMethod::Info,
        PersonalDataKind::Name,
        4,
    );
    checker.add_site(
        key.clone(),
        site(ConsoleMethod::Info, "", "row one", "first"),
    );
    checker.add_site(key, site(ConsoleMethod::Info, "", "row two", "second"));
    let vulns: Vec<_> = checker.into_vulns().into_iter().collect();
    assert_eq!(vulns.len(), 1);
    assert_eq!(vulns[0].entries, ["first", "second"]);
    assert_eq!(vulns[0].rows, ["row one", "row two"]);
}

#[test]
fn names_ignore_the_logged_text_line_numbers_and_unrelated_findings() {
    let build = |lines: [usize; 2], text: &str, unrelated: bool| {
        let mut checker = checker();
        for line in lines {
            checker.add_site(
                key(
                    "src/a.js",
                    "f",
                    ConsoleMethod::Log,
                    PersonalDataKind::Email,
                    line,
                ),
                site(ConsoleMethod::Log, text, "row", "entry"),
            );
        }
        if unrelated {
            // Another function or another file never shifts an ordinal.
            checker.add_site(
                key(
                    "src/a.js",
                    "g",
                    ConsoleMethod::Log,
                    PersonalDataKind::Email,
                    1,
                ),
                site(ConsoleMethod::Log, "", "row", "entry"),
            );
            checker.add_site(
                key(
                    "src/b.js",
                    "f",
                    ConsoleMethod::Log,
                    PersonalDataKind::Email,
                    1,
                ),
                site(ConsoleMethod::Log, "", "row", "entry"),
            );
        }
        names(checker)
    };
    let expected = [0, 1].map(|ordinal| {
        check_name(
            "src/a.js",
            "f",
            ConsoleMethod::Log,
            PersonalDataKind::Email,
            ordinal,
        )
    });
    for found in [
        build([10, 20], "console.log(user.emailAddress)", false),
        // Reformatted, moved and edited, but in the same order.
        build(
            [40, 55],
            "console.log(`Email: ${user.emailAddress}`)",
            false,
        ),
        build([10, 20], "console.log(user.emailAddress)", true),
    ] {
        for name in &expected {
            assert!(found.contains(name), "{name} missing from {found:?}");
        }
    }
}

#[test]
fn narrowing_the_kinds_never_renames_a_finding() {
    let all = {
        let mut checker = checker();
        for kind in PersonalDataKind::ALL {
            checker.add_site(
                key("src/a.js", "f", ConsoleMethod::Log, kind, 3),
                site(ConsoleMethod::Log, "", "row", "entry"),
            );
        }
        names(checker)
    };
    let email_only = {
        let mut checker = PersonalDataLoggingChecker::new(
            Lrc::default(),
            PathBuf::from("app"),
            [PersonalDataKind::Email],
        );
        checker.add_site(
            key(
                "src/a.js",
                "f",
                ConsoleMethod::Log,
                PersonalDataKind::Email,
                3,
            ),
            site(ConsoleMethod::Log, "", "row", "entry"),
        );
        names(checker)
    };
    assert!(all.contains(&email_only[0]));
}

#[test]
fn paths_are_relative_to_the_manifest_directory() {
    let real = |path: &str| FileName::Real(PathBuf::from(path));
    assert_eq!(
        app_relative_path(
            Path::new("/tmp/one/app"),
            &real("/tmp/one/app/src/index.js")
        ),
        "src/index.js"
    );
    assert_eq!(
        app_relative_path(
            Path::new("/var/deeper/nest/app"),
            &real("/var/deeper/nest/app/src/index.js")
        ),
        "src/index.js"
    );
    assert_eq!(
        app_relative_path(Path::new("./app"), &real("./app/src/lib/util.ts")),
        "src/lib/util.ts"
    );
    assert_eq!(
        app_relative_path(Path::new(""), &real("src/index.js")),
        "src/index.js"
    );
    // A file outside the app keeps only its name.
    assert_eq!(
        app_relative_path(Path::new("/tmp/app"), &real("/elsewhere/shared/util.js")),
        "util.js"
    );
}

#[test]
fn a_long_call_is_quoted_on_one_line_and_cut() {
    assert_eq!(quote("console.log(\n  a,\n  b)"), "console.log( a, b)");
    let long = format!("console.log({})", "x".repeat(300));
    let quoted = quote(&long);
    assert_eq!(quoted.chars().count(), MAX_EXPRESSION_CHARS + 3);
    assert!(quoted.ends_with("..."));
}
