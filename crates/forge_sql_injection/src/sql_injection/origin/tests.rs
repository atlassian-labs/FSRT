use super::*;

#[test]
fn join_unions_origins_in_any_order() {
    let payload = Origins::of(Origin::ModulePayload);
    let fetch = Origins::of(Origin::Fetch);
    let both = payload.join(&fetch);
    assert_eq!(both, fetch.join(&payload));
    assert_eq!(both.labels(), ["module payload", "fetch response"]);
    assert_eq!(both.join(&payload), both);
    assert_eq!(both.join(&Origins::NONE), both);
    assert_eq!(Origins::NONE.join(&Origins::NONE), Origins::NONE);
}

#[test]
fn join_changed_reports_only_new_origins() {
    let mut origins = Origins::NONE;
    assert!(!origins.join_changed(&Origins::NONE));
    assert!(origins.join_changed(&Origins::of(Origin::StorageRead)));
    assert!(!origins.join_changed(&Origins::of(Origin::StorageRead)));
    assert!(origins.join_changed(&Origins::of(Origin::SqlResult)));
    assert_eq!(origins.labels(), ["storage read", "SQL result"]);
}

#[test]
fn every_origin_has_a_distinct_bit_and_label() {
    let mut all = Origins::NONE;
    for origin in Origin::ALL {
        let single = Origins::of(origin);
        assert!(!single.is_empty());
        assert_eq!(single.iter().collect::<Vec<_>>(), [origin]);
        assert!(!all.contains(origin), "{origin:?} reuses a bit");
        all = all.union(single);
    }
    let mut labels = all.labels();
    assert_eq!(labels.len(), Origin::ALL.len());
    labels.sort();
    labels.dedup();
    assert_eq!(labels.len(), Origin::ALL.len());
}

#[test]
fn only_a_yes_source_without_an_origin_is_unclassified() {
    assert_eq!(
        Origins::from_taint(Taint::Yes),
        Origins::of(Origin::Unclassified)
    );
    assert!(Origins::from_taint(Taint::No).is_empty());
    assert!(Origins::from_taint(Taint::Unknown).is_empty());
}
