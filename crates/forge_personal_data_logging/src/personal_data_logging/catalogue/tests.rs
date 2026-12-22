use std::collections::BTreeSet;

use super::*;

const MINIMAL: &str = "
version: 1
shapes:
  - { id: a, label: A }
  - { id: b, label: B }
seeds:
  - { selector: function-1, shape: a, evidence: https://developer.atlassian.com/platform/forge/x/ }
events:
  - { names: [avi:jira:created:user], shapes: [a], evidence: https://developer.atlassian.com/platform/forge/x/ }
rows:
  - { shape: a, name: child, child: b, basis: doc, evidence: https://developer.atlassian.com/platform/forge/x/ }
  - { shape: b, name: mail, kind: email, basis: doc, evidence: https://developer.atlassian.com/platform/forge/x/ }
";

#[test]
fn the_shipped_catalogue_loads_and_every_line_has_evidence() {
    let catalogue = &*CATALOGUE;
    assert!(!catalogue.rows.is_empty());
    for row in &catalogue.rows {
        assert!(
            row.evidence.starts_with("https://developer.atlassian.com/"),
            "{}.{}",
            catalogue.label(row.shape),
            row.name
        );
    }
    assert!(catalogue.seed(Seed::ResolverCallback0).is_some());
    assert!(catalogue.seed(Seed::Function1).is_some());
    assert!(catalogue.seed(Seed::WebTrigger0).is_some());
    assert_ne!(catalogue.event_shapes("avi:jira:created:user"), 0);
    assert_eq!(catalogue.event_shapes("avi:jira:unknown:thing"), 0);
}

#[test]
fn the_catalogue_does_not_accept_username_or_session_kinds() {
    for kind in ["username", "session-id", "session"] {
        let yaml = MINIMAL.replace("kind: email", &format!("kind: {kind}"));
        assert!(Catalogue::parse(&yaml).is_err(), "{kind}");
    }
    for row in &CATALOGUE.rows {
        if let Target::Kind(kind) = row.target {
            assert!(PersonalDataKind::ALL.contains(&kind));
        }
    }
}

#[test]
fn the_shipped_catalogue_matches_its_golden_listing() {
    // A row change shows up here, in review. Regenerate with
    // `FSRT_UPDATE_GOLDEN=1 cargo test -p forge_personal_data_logging shipped_catalogue`.
    let golden = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/personal_data_catalogue.golden.txt"
    );
    let listing = CATALOGUE.listing();
    if std::env::var_os("FSRT_UPDATE_GOLDEN").is_some() {
        std::fs::write(golden, &listing).unwrap();
    }
    assert_eq!(listing, std::fs::read_to_string(golden).unwrap());
}

#[test]
fn a_minimal_catalogue_loads() {
    let catalogue = Catalogue::parse(MINIMAL).unwrap();
    let a = catalogue.seed(Seed::Function1).unwrap();
    let (_, child) = catalogue.row(a, "child").unwrap();
    let Target::Child(b) = child.target else {
        panic!("not a child row")
    };
    let (id, mail) = catalogue.row(b, "mail").unwrap();
    assert_eq!(mail.target, Target::Kind(PersonalDataKind::Email));
    assert_eq!(catalogue.kind_of(id), Some(PersonalDataKind::Email));
    assert!(
        catalogue
            .describe(id)
            .contains("https://developer.atlassian.com/")
    );
    assert!(catalogue.row(b, "other").is_none());
}

#[test]
fn a_row_without_evidence_does_not_load() {
    for broken in [
        MINIMAL.replace(
            "{ shape: b, name: mail, kind: email, basis: doc, evidence: https://developer.atlassian.com/platform/forge/x/ }",
            "{ shape: b, name: mail, kind: email, basis: doc }",
        ),
        MINIMAL.replace(
            "name: mail, kind: email, basis: doc, evidence: https://developer.atlassian.com/platform/forge/x/",
            "name: mail, kind: email, basis: doc, evidence: https://example.com/page",
        ),
        MINIMAL.replace(
            "{ selector: function-1, shape: a, evidence: https://developer.atlassian.com/platform/forge/x/ }",
            "{ selector: function-1, shape: a }",
        ),
        MINIMAL.replace(
            "{ names: [avi:jira:created:user], shapes: [a], evidence: https://developer.atlassian.com/platform/forge/x/ }",
            "{ names: [avi:jira:created:user], shapes: [a], evidence: '' }",
        ),
    ] {
        let error = Catalogue::parse(&broken).unwrap_err();
        assert!(error.contains("evidence URL"), "{error}");
    }
}

#[test]
fn a_property_is_an_object_or_personal_data_never_both_or_neither() {
    let evidence = "basis: doc, evidence: https://developer.atlassian.com/platform/forge/x/";
    for row in [
        format!("{{ shape: a, name: both, child: b, kind: email, {evidence} }}"),
        format!("{{ shape: a, name: neither, {evidence} }}"),
    ] {
        let yaml = MINIMAL.replace("rows:\n", &format!("rows:\n  - {row}\n"));
        let error = Catalogue::parse(&yaml).unwrap_err();
        assert!(error.contains("exactly one of child and kind"), "{error}");
    }
}

#[test]
fn unknown_shapes_kinds_and_duplicates_are_refused() {
    let evidence = "basis: doc, evidence: https://developer.atlassian.com/platform/forge/x/";
    let with_row = |row: String| MINIMAL.replace("rows:\n", &format!("rows:\n  - {row}\n"));
    assert!(
        Catalogue::parse(&with_row(format!(
            "{{ shape: missing, name: x, kind: email, {evidence} }}"
        )))
        .unwrap_err()
        .contains("unknown shape")
    );
    assert!(
        Catalogue::parse(&with_row(format!(
            "{{ shape: a, name: x, kind: username, {evidence} }}"
        )))
        .is_err()
    );
    assert!(
        Catalogue::parse(&with_row(format!(
            "{{ shape: b, name: mail, kind: email, {evidence} }}"
        )))
        .unwrap_err()
        .contains("defined twice")
    );
    assert!(
        Catalogue::parse(&MINIMAL.replace("avi:jira:created:user", "jira:created:user"))
            .unwrap_err()
            .contains("avi:")
    );
}

#[test]
fn shape_sets_round_trip_through_their_bits() {
    let set = ShapeId(0).bit() | ShapeId(5).bit() | ShapeId(63).bit();
    assert_eq!(
        shapes_in(set).collect::<Vec<_>>(),
        [ShapeId(0), ShapeId(5), ShapeId(63)]
    );
    assert_eq!(shapes_in(0).count(), 0);
}

#[test]
fn confluence_user_keys_are_account_ids_not_names_or_emails() {
    let catalogue = &*CATALOGUE;
    let user = catalogue
        .rows
        .iter()
        .find(|row| catalogue.label(row.shape) == "Confluence event user")
        .unwrap()
        .shape;
    for name in [
        "accountId",
        "username",
        "email",
        "publicName",
        "displayName",
    ] {
        let (_, row) = catalogue.row(user, name).unwrap();
        assert_eq!(
            row.target,
            Target::Kind(PersonalDataKind::AccountId),
            "{name}"
        );
    }
}

#[test]
fn app_defined_rows_are_only_the_four_approved_names_and_never_text() {
    let catalogue = &*CATALOGUE;
    let mut names = BTreeSet::new();
    for row in catalogue.rows.iter().filter(|row| row.app_defined) {
        names.insert(row.name.as_str());
        assert!(
            matches!(
                row.target,
                Target::Kind(
                    PersonalDataKind::Name | PersonalDataKind::Email | PersonalDataKind::AccountId
                )
            ),
            "{}",
            row.name
        );
    }
    assert_eq!(
        names,
        BTreeSet::from(["accountId", "displayName", "email", "emailAddress"])
    );
}
