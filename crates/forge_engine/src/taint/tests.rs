use super::*;

#[test]
fn taint_join_preserves_sources_and_reports_changes() {
    let mut taint = Taint::No;
    assert!(!taint.join_changed(&Taint::No));
    assert!(taint.join_changed(&Taint::Unknown));
    assert!(taint.join_changed(&Taint::Yes));
    assert!(!taint.join_changed(&Taint::Unknown));
    assert_eq!(taint, Taint::Yes);
}

#[test]
fn vector_join_preserves_unequal_lengths() {
    let left = vec![Taint::Yes];
    let right = vec![Taint::No, Taint::Yes];
    assert_eq!(left.join(&right), right.join(&left));
    let mut state = Vec::BOTTOM;
    assert!(state.join_changed(&right));
    assert_eq!(state, right);
    assert!(!state.join_changed(&right));
    assert!(state.join_changed(&left));
    assert_eq!(state, vec![Taint::Yes, Taint::Yes]);
}
