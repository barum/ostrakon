//! Regression tests for remediation task T4.5 in the Rust port (TMARK-00006): range checks,
//! constant-time tag verification, checked segment arithmetic, the false-match argument check,
//! the spec-v0 §7 text grammar and the error-code set.

use ostrakon_mark::*;

fn key() -> AssetKey {
    AssetKey::from_bytes([0x42; 32])
}

/// `mark-impl-4`: out-of-range codes and words are rejected, never truncated.
#[test]
fn out_of_range_codes_and_words_are_rejected() {
    let k = key();
    for p in Profile::ALL {
        let m = Mark::new(&k, p);
        let good = m.encode_index(12345).unwrap();
        let word = m.channel_word(good).unwrap();
        let wide = 1u128 << p.channel_bits();
        assert_eq!(
            m.split_word(word | wide),
            Err(MarkError::CodeRange),
            "{}",
            p.name()
        );
        assert_eq!(m.split_word(word), Ok((good, true)));
        if p == Profile::Tm64 {
            continue; // every u64 is a TM64 code
        }
        let twin = good + (1u64 << p.code_bits());
        assert_eq!(m.check(twin), Err(MarkError::CodeRange));
        assert_eq!(m.verify_check(twin, 0), Err(MarkError::CodeRange));
        assert_eq!(m.channel_word(twin), Err(MarkError::CodeRange));
        assert_eq!(m.binding(twin, b"s"), Err(MarkError::CodeRange));
        assert_eq!(
            m.verify_binding(twin, b"s", &[0; 32]),
            Err(MarkError::CodeRange)
        );
        assert_eq!(m.segment_variant(twin, 0), Err(MarkError::CodeRange));
        assert_eq!(m.sequence(twin, 0, 4), Err(MarkError::CodeRange));
        assert_eq!(
            m.score_candidates(&[(0, 0)], &[good, twin]),
            Err(MarkError::CodeRange)
        );
        assert_eq!(m.check(u64::MAX), Err(MarkError::CodeRange));
    }
}

/// `mark-design-5`: check and binding tags verify through constant-time APIs.
#[test]
fn verify_check_and_binding() {
    let k = key();
    for p in Profile::ALL {
        let m = Mark::new(&k, p);
        let code = m.encode_index(7).unwrap();
        let tag = m.check(code).unwrap();
        assert_eq!(m.verify_check(code, tag), Ok(true));
        assert_eq!(m.verify_check(code, tag ^ 1), Ok(false));
        assert_eq!(m.verify_check(code, tag | (1 << p.check_bits())), Ok(false));
        let (c2, ok) = m.split_word(m.channel_word(code).unwrap() ^ 1).unwrap();
        assert_eq!((c2, ok), (code, false));

        let sid = b"session ostrakon id";
        let bind = m.binding(code, sid).unwrap();
        assert_eq!(m.verify_binding(code, sid, &bind), Ok(true));
        for i in 0..32 {
            let mut bad = bind;
            bad[i] ^= 0x80;
            assert_eq!(m.verify_binding(code, sid, &bad), Ok(false));
        }
        assert_eq!(m.verify_binding(code, b"other session", &bind), Ok(false));
        let other = m.encode_index(8).unwrap();
        assert_eq!(m.verify_binding(other, sid, &bind), Ok(false));
    }
}

/// `mark-impl-5`: `sequence()` uses checked arithmetic at the top of the segment space.
#[test]
fn sequence_near_u64_max() {
    let m = Mark::new(&key(), Profile::Tm32);
    let code = m.encode_index(4242).unwrap();
    let tail = m.sequence(code, u64::MAX - 4, 5).unwrap();
    let each: Vec<u8> = (u64::MAX - 4..=u64::MAX)
        .map(|s| m.segment_variant(code, s).unwrap())
        .collect();
    assert_eq!(tail.len(), 5);
    assert_eq!(tail, each);
    assert_eq!(m.sequence(code, u64::MAX, 1).unwrap().len(), 1);
    assert_eq!(m.sequence(code, u64::MAX, 2), Err(MarkError::IndexRange));
    assert_eq!(m.sequence(code, 2, u64::MAX), Err(MarkError::IndexRange));
    assert_eq!(m.sequence(code, u64::MAX, 0), Ok(vec![]));
    assert_eq!(
        m.sequence(code, 0, 16).unwrap(),
        (0..16)
            .map(|s| m.segment_variant(code, s).unwrap())
            .collect::<Vec<_>>()
    );
}

/// `mark-design-9` / `mark-impl-5`: agreements above observations are rejected, not 0.
#[test]
fn false_match_probability_arguments() {
    assert_eq!(false_match_probability(1_000_000, 48, 143), None);
    assert_eq!(false_match_probability(1, 10, 12), None);
    assert_eq!(false_match_probability(1, 10, 11), None);
    assert_eq!(false_match_probability(1, 0, 1), None);
    assert_eq!(false_match_probability(1, 0, 0), Some(1.0));
    assert_eq!(false_match_probability(1, 10, 0), Some(1.0));
    let p = false_match_probability(1, 10, 10).unwrap();
    assert!((p - 1.0 / 1024.0).abs() < 1e-15, "{p}");
    assert_eq!(false_match_probability(0, 10, 10), Some(0.0));
    assert_eq!(false_match_probability(u64::MAX, 10, 10), Some(1.0));
}

/// `mark-impl-6` / `mark-design-10`: the spec-v0 §7 grammar is ASCII-only, trims SP/HT/LF/CR only,
/// and maps each malformed input to one error code.
#[test]
fn text_grammar() {
    let t = to_text(Profile::Tm24, 7_167_425).unwrap();
    assert_eq!(t, "TM24-DNEW2-H");
    let ok = Ok((Profile::Tm24, 7_167_425));
    assert_eq!(from_text(&t), ok);
    assert_eq!(from_text(" \t\r\nTM24-DNEW2-H\n\r\t "), ok);
    assert_eq!(from_text("tm24-dnew2-h"), ok);

    // Non-ASCII anywhere is BAD_TEXT: no Unicode whitespace, BOM or case mapping is honoured.
    for bad in [
        "\u{0085}TM24-DNEW2-H",
        "\u{feff}TM24-DNEW2-H",
        "\u{00a0}TM24-DNEW2-H",
        "TM24-DNEW2-H\u{2003}",
        "TM24-DNEW2-\u{0131}",
        "TM24-JTN\u{017f}T-5",
        "TM24-DNEW2-\u{00e9}",
        "\u{ff34}M24-DNEW2-H",
    ] {
        assert_eq!(from_text(bad), Err(MarkError::BadText), "{bad:?}");
    }
    // Only SP, HT, LF and CR are trimmed; other ASCII controls are BAD_TEXT.
    for bad in [
        "\u{1f}TM24-DNEW2-H",
        "\u{0b}TM24-DNEW2-H",
        "TM24-DNEW2-H\u{0c}",
        "\0TM24-DNEW2-H",
    ] {
        assert_eq!(from_text(bad), Err(MarkError::BadText), "{bad:?}");
    }
    // Structure, profile name, lengths and body symbols: BAD_TEXT.
    for bad in [
        "",
        "TM24-DNEW2",
        "TM24-DNEW2-H-",
        "TM24--DNEW2-H",
        "TM24 -DNEW2-H",
        "TM24-DNEW-H",
        "TM24-DNEW22-H",
        "TM24-DNEW2-",
        "TM24-DNEW2-HH",
        "TM24-DNEU2-H",
        "TM24-DNEW*-H",
        "TM99-DNEW2-H",
    ] {
        assert_eq!(from_text(bad), Err(MarkError::BadText), "{bad:?}");
    }
    // TM24 uses 5 symbols (25 bits): 1 pad bit, which must be zero.
    assert_eq!(from_text("TM24-00001-0"), Err(MarkError::Noncanonical));
    // Any single ASCII check character other than the expected symbol: BAD_CHECK.
    for c in ['#', 'Z', '*', 'U', '0'] {
        let s = format!("TM24-DNEW2-{c}");
        assert_eq!(from_text(&s), Err(MarkError::BadCheck), "{s:?}");
    }
}

/// `mark-impl-11`: the Rust error set is spec-v0 §10 minus `BAD_PROFILE`, which a closed `Profile`
/// enum cannot produce.
#[test]
fn error_codes_match_spec() {
    let all = [
        MarkError::ShortKey,
        MarkError::IndexRange,
        MarkError::CodeRange,
        MarkError::InvalidLen,
        MarkError::UnknownVariant,
        MarkError::UnknownProfile,
        MarkError::Noncanonical,
        MarkError::TooManyErasures,
        MarkError::CheckFailed,
        MarkError::Ambiguous,
        MarkError::BadText,
        MarkError::BadCheck,
    ];
    let codes: Vec<&str> = all.iter().map(|e| e.code()).collect();
    assert_eq!(
        codes,
        [
            "SHORT_KEY",
            "INDEX_RANGE",
            "CODE_RANGE",
            "INVALID_LEN",
            "UNKNOWN_VARIANT",
            "UNKNOWN_PROFILE",
            "NONCANONICAL",
            "TOO_MANY_ERASURES",
            "CHECK_FAILED",
            "AMBIGUOUS",
            "BAD_TEXT",
            "BAD_CHECK",
        ]
    );
    for e in all {
        assert_eq!(e.to_string(), e.code());
    }
}
