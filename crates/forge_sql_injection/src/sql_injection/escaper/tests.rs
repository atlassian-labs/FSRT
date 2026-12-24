use super::*;

fn pattern(source: &str) -> Option<Vec<(char, char)>> {
    parse_pattern(source).map(|set| set.0)
}

#[test]
fn reads_single_characters_and_classes() {
    assert_eq!(pattern("\\\\"), Some(vec![('\\', '\\')]));
    assert_eq!(pattern("'"), Some(vec![('\'', '\'')]));
    assert_eq!(pattern("\\0"), Some(vec![('\0', '\0')]));
    assert_eq!(pattern("\\x1a"), Some(vec![('\u{1a}', '\u{1a}')]));
    assert_eq!(
        pattern("[\\x00-\\x1f\\x7f]"),
        Some(vec![('\0', '\u{1f}'), ('\u{7f}', '\u{7f}')])
    );
}

#[test]
fn does_not_read_what_it_cannot_bound() {
    for source in ["[^0-9]", "\\d", "a+", "(a)", ".", "a|b", "[a-", "\\1", "ab"] {
        assert_eq!(pattern(source), None, "{source}");
    }
}

fn run(steps: &[(&str, bool, &str)]) -> Result<Steps, Check> {
    steps
        .iter()
        .try_fold(Steps::default(), |text, (source, global, replacement)| {
            step(&text, &parse_pattern(source).unwrap(), *global, replacement)
        })
}

#[test]
fn accepts_the_order_that_keeps_every_backslash_and_quote_paired() {
    let text = run(&[
        ("\\\\", true, "\\\\"),
        ("\\0", true, "\\0"),
        ("'", true, "''"),
        ("\"", true, "\\\""),
        ("\\x1a", true, "\\Z"),
        ("[\\x00-\\x1f\\x7f]", true, ""),
    ])
    .unwrap();
    assert!(text.complete());
}

#[test]
fn names_the_first_check_a_chain_fails() {
    assert_eq!(
        run(&[("'", true, "''")]).map(|text| text.missing()),
        Ok(Check::BackslashesNotDoubled)
    );
    assert_eq!(run(&[("'", false, "''")]), Err(Check::NotGlobal));
    assert_eq!(
        run(&[("\\\\", true, "\\\\")]).map(|text| text.missing()),
        Ok(Check::QuotesNotDoubled)
    );
    assert_eq!(
        run(&[("\\0", true, "\\0"), ("\\\\", true, "\\\\")]),
        Err(Check::BackslashDoubledLate)
    );
    assert_eq!(
        run(&[("\\\\", true, "\\\\"), ("'", true, "\\'")]).map(|text| text.complete()),
        Ok(true)
    );
    assert_eq!(
        run(&[
            ("\\\\", true, "\\\\"),
            ("'", true, "\\'"),
            ("'", true, "''")
        ]),
        Err(Check::UndoesEscaping)
    );
    assert_eq!(
        run(&[("'", true, "\\'")]),
        Err(Check::BackslashesNotDoubled)
    );
    assert_eq!(
        run(&[
            ("\\\\", true, "\\\\"),
            ("\\0", true, "\\0"),
            ("0", true, "")
        ]),
        Err(Check::UndoesEscaping)
    );
    assert_eq!(
        run(&[("\\\\", true, "\\\\"), ("x", true, "'")]),
        Err(Check::UnsupportedStep)
    );
}
