//! A JS legacy octal escape is the leading 0 plus at most two more octal digits (ECMAScript Annex B); any further digit is literal text.
use crate::actions_kit_import::jsre::{compile_js, js_test};

fn m(pat: &str, s: &str) -> bool {
    js_test(&compile_js(pat).unwrap(), s)
}

#[test]
fn legacy_octal_is_the_leading_zero_plus_two_digits() {
    for (pat, s) in [
        ("^\\0123$", "\n3"),
        ("^\\0377$", "\x1f7"),
        ("^\\0777$", "?7"),
        ("^[\\0123]$", "3"),
        ("^\\012$", "\n"),
        ("^\\08$", "\x008"),
        ("^\\0$", "\x00"),
    ] {
        assert!(m(pat, s), "{pat}");
    }
    assert!(!m("^\\0123$", "S"));
    assert!(m("^[\\0123]$", "\n") && !m("^[\\0123]$", "S"));
}
