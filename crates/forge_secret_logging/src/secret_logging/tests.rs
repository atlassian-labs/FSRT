use super::*;

#[test]
fn exposure_joins_preserve_alternatives_and_composition_is_distributive() {
    let public = SecretFacts::from_taint(Taint::No);
    let secret = SecretFacts::from_taint(Taint::Yes);
    assert!(public.join(&secret).reports());
    assert!(!public.join(&secret).definite_secret());
    assert!(public.combine(&secret).definite_secret());
    for a in (0..8).map(SecretFacts) {
        assert_eq!(a.join(&SecretFacts::BOTTOM), a);
        assert_eq!(a.join(&a), a);
        for b in (0..8).map(SecretFacts) {
            assert_eq!(a.join(&b), b.join(&a));
            for c in (0..8).map(SecretFacts) {
                assert_eq!(a.join(&b).join(&c), a.join(&b.join(&c)));
                assert_eq!(a.combine(&b.join(&c)), a.combine(&b).join(&a.combine(&c)));
            }
        }
    }
}

#[test]
fn secret_suffixes_match_normalized_names_by_longest_suffix() {
    let suffixes = SecretSuffixes::default();
    for name in [
        "password",
        "dbPassword",
        "client_secret",
        "API-KEY",
        "accessToken",
        "privateKey",
    ] {
        assert!(suffixes.matches(name), "{name}");
    }
    for name in [
        "host",
        "tokenType",
        "nextPageToken",
        "page_token",
        "issueKey",
    ] {
        assert!(!suffixes.matches(name), "{name}");
    }

    // An exclusion wins a tie, and empty entries match nothing.
    let suffixes = SecretSuffixes::new(["token", ""], ["token"]);
    assert!(!suffixes.matches("token"));
    assert!(!suffixes.matches("host"));
}
