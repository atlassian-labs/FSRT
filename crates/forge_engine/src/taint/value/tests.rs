use super::*;

#[test]
fn absent_flow_is_distinct_from_a_returned_public_value() {
    let absent = FlowValue::<Taint>::BOTTOM;
    let public = FlowValue::<Taint>::default();
    let source = FlowValue::<Taint>::from_taint(Taint::Yes);
    assert_ne!(absent, public);
    assert_eq!(absent.join(&source), source);
    assert_eq!(source.join(&absent), source);
    assert_eq!(absent.combine(&source), absent);
    assert_eq!(source.combine(&absent), absent);
    assert_eq!(public.combine(&source), source);
}

#[test]
fn sanitization_preserves_provenance_independently_of_safety() {
    let source = FlowValue::<Taint>::from_taint(Taint::Yes);
    let safe = source.with_facts(Taint::No);
    assert_eq!(safe.provenance, Taint::Yes);
    assert_eq!(safe.facts, Taint::No);
    assert_eq!(safe.join(&source), source);
}
