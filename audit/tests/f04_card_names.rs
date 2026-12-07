//! RW-AUDIT-04: card names may hold Unicode bidirectional overrides, invisible characters
//! and line/paragraph separators.
//!
//! SECURITY.md: "Names with control characters are refused, so a card can't rewrite what a
//! terminal shows." The check is `char::is_control`, which is only Unicode category Cc. The
//! characters below are in Cf, Zl and Zp, are accepted, signed into the card, and printed
//! by `ropework inspect` and `keygen`. In terminals and viewers with bidi support, U+202E
//! reverses the rest of the line; U+200B hides differences between two names.
//!
//! Names are self-asserted (anyone can call their card "Ana Silva"), so the impact is
//! limited to display confusion. Low severity.

use ropework_core::{Card, SecretKey};

#[test]
fn poc_bidi_invisible_and_separator_characters_are_accepted() {
    let key = SecretKey::generate().unwrap();
    let names = [
        "Ana Silva \u{202E}ffo-nmuter",   // RIGHT-TO-LEFT OVERRIDE
        "Ana\u{2066}Silva\u{2069}",       // LEFT-TO-RIGHT ISOLATE ... POP
        "Ana\u{200B}Silva",               // ZERO WIDTH SPACE
        "Ana\u{2028}Fingerprint: 0000",   // LINE SEPARATOR
        "Ana\u{FEFF}",                    // ZERO WIDTH NO-BREAK SPACE
    ];
    for name in names {
        let card = Card::new(&key, name, 1_000, None).expect("accepted");
        let read = Card::from_bytes(&card.to_bytes()).unwrap();
        assert_eq!(read.name(), Some(name), "{name:?}");
    }
}

#[test]
fn c0_c1_controls_are_refused_as_documented() {
    let key = SecretKey::generate().unwrap();
    for name in ["a\u{1b}[2J", "a\nb", "a\u{85}b", "a\u{9b}31m"] {
        assert!(Card::new(&key, name, 1, None).is_err(), "{name:?}");
    }
}

#[test]
fn regression_format_and_separator_characters_are_refused() {
    let key = SecretKey::generate().unwrap();
    for name in ["a\u{202E}b", "a\u{2066}b", "a\u{200B}b", "a\u{2028}b", "a\u{FEFF}"] {
        assert!(Card::new(&key, name, 1, None).is_err(), "{name:?}");
    }
}
