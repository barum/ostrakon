// SPDX-License-Identifier: Apache-2.0

//! SPEC v0.2 behaviour of the Rust port beyond the vectors: range checks, constant-time binding
//! verification, checked segment arithmetic, the §5 scoring contract, the §7 text grammar and the
//! §10 error set. Carries the TMARK-00006 hardening into v0.2 (TMARK-00010).

use ostrakon_mark::*;

fn key() -> AssetKey {
    AssetKey::from_bytes([0x42; 32])
}

fn ms40(mode: PrpMode, epoch: u16) -> Mark {
    Mark::new(&key(), Profile::Ms40, mode, epoch)
}

/// `mark-impl-4`: out-of-range codes and indices are rejected, never truncated.
#[test]
fn out_of_range_codes_are_rejected() {
    for mode in PrpMode::ALL {
        let m = ms40(mode, 1);
        let good = m.allocate(12345).unwrap();
        assert!(good <= MAX_CODE);
        assert_eq!(m.allocate(MAX_CODE + 1), Err(MarkError::IndexRange));
        assert_eq!(m.allocate(u64::MAX), Err(MarkError::IndexRange));
        let twin = good + (1 << CODE_BITS);
        assert_eq!(m.index_of(twin), Err(MarkError::CodeRange));
        assert_eq!(m.pattern_bit(twin, 0), Err(MarkError::CodeRange));
        assert_eq!(m.pattern(twin, 0, 4), Err(MarkError::CodeRange));
        assert_eq!(m.pattern_block(twin, 0), Err(MarkError::CodeRange));
        assert_eq!(
            m.pattern_block(good, MAX_BLOCK + 1),
            Err(MarkError::IndexRange)
        );
        assert_eq!(m.binding(twin, b"s"), Err(MarkError::CodeRange));
        assert_eq!(
            m.verify_binding(twin, b"s", &[0; 32]),
            Err(MarkError::CodeRange)
        );
        assert_eq!(
            m.score(&[(0, 0)], &[good, twin], 2),
            Err(MarkError::CodeRange)
        );
        assert_eq!(
            Record::new(b"a", Profile::Ms40, mode, 1, twin),
            Err(MarkError::CodeRange)
        );
        assert_eq!(
            to_text(Profile::Ms40, mode, 1, twin),
            Err(MarkError::CodeRange)
        );
        assert_eq!(m.index_of(MAX_CODE).map(|i| i <= MAX_CODE), Ok(true));
    }
}

#[test]
fn round_trip_both_modes_and_keyed() {
    for mode in PrpMode::ALL {
        let m = ms40(mode, 3);
        let mut seen = std::collections::HashSet::new();
        for i in (0..512u64).chain([MAX_CODE - 1, MAX_CODE]) {
            let c = m.allocate(i).unwrap();
            assert!(c <= MAX_CODE);
            assert!(seen.insert(c));
            assert_eq!(m.index_of(c).unwrap(), i);
        }
        let other = Mark::new(&AssetKey::from_bytes([7; 32]), Profile::Ms40, mode, 3);
        assert_ne!(other.allocate(5).unwrap(), m.allocate(5).unwrap());
    }
}

/// SPEC §3: `ctx` feeds every subkey, so profile, mode and epoch separate every output.
#[test]
fn mode_and_epoch_separate_every_output() {
    let marks = [
        ms40(PrpMode::Kmac, 0),
        ms40(PrpMode::Kmac, 1),
        ms40(PrpMode::Ff1, 0),
        ms40(PrpMode::Ff1, 1),
    ];
    let set = |f: &dyn Fn(&Mark) -> Vec<u8>| {
        marks
            .iter()
            .map(f)
            .collect::<std::collections::HashSet<_>>()
            .len()
    };
    assert_eq!(set(&|m| m.allocate(5).unwrap().to_be_bytes().to_vec()), 4);
    assert_eq!(set(&|m| m.pattern_block(5, 0).unwrap()), 4);
    assert_eq!(set(&|m| m.binding(5, b"s").unwrap().to_vec()), 4);
    let tag = marks[0].binding(5, b"s").unwrap();
    assert_eq!(marks[1].verify_binding(5, b"s", &tag), Ok(false));
    assert_eq!(
        context(Profile::Ms40, PrpMode::Ff1, 0x1234),
        [0x06, 0x02, 0x12, 0x34]
    );
}

/// `mark-design-5`: the binding tag verifies only through the constant-time API.
#[test]
fn verify_binding() {
    for mode in PrpMode::ALL {
        let m = ms40(mode, 1);
        let code = m.allocate(7).unwrap();
        let sid = b"session ostrakon id";
        let bind = m.binding(code, sid).unwrap();
        assert_eq!(bind.len(), BINDING_LEN);
        assert_eq!(m.verify_binding(code, sid, &bind), Ok(true));
        for i in 0..32 {
            let mut bad = bind;
            bad[i] ^= 0x80;
            assert_eq!(m.verify_binding(code, sid, &bad), Ok(false));
        }
        assert_eq!(m.verify_binding(code, sid, &bind[..31]), Ok(false));
        assert_eq!(
            m.verify_binding(code, sid, &[bind.as_slice(), &[0]].concat()),
            Ok(false)
        );
        assert_eq!(m.verify_binding(code, b"other session", &bind), Ok(false));
        assert_eq!(m.verify_binding(code ^ 1, sid, &bind), Ok(false));
    }
}

/// `mark-impl-5`: `pattern()` uses checked arithmetic at the top of the segment space.
#[test]
fn pattern_near_u64_max_and_block_layout() {
    let m = ms40(PrpMode::Kmac, 1);
    let code = m.allocate(4242).unwrap();
    let tail = m.pattern(code, u64::MAX - 4, 5).unwrap();
    let each: Vec<u8> = (u64::MAX - 4..=u64::MAX)
        .map(|s| m.pattern_bit(code, s).unwrap())
        .collect();
    assert_eq!(tail, each);
    assert_eq!(m.pattern(code, u64::MAX, 1).unwrap().len(), 1);
    assert_eq!(m.pattern(code, u64::MAX, 2), Err(MarkError::IndexRange));
    assert_eq!(m.pattern(code, 2, u64::MAX), Err(MarkError::IndexRange));
    assert_eq!(m.pattern(code, u64::MAX, 0), Ok(vec![]));
    assert!(m.pattern_block(code, MAX_BLOCK).is_ok());
    let x = m.pattern_block(code, 1).unwrap();
    assert_eq!(x.len(), PATTERN_BLOCK_BYTES);
    for o in [0usize, 1, 7, 8, 4095] {
        let bit = (x[o >> 3] >> (7 - (o & 7))) & 1;
        assert_eq!(m.pattern_bit(code, 4096 + o as u64).unwrap(), bit);
    }
    let across = m.pattern(code, 4090, 12).unwrap();
    let one: Vec<u8> = (4090..4102)
        .map(|s| m.pattern_bit(code, s).unwrap())
        .collect();
    assert_eq!(across, one);
}

#[test]
fn patterns_are_per_session_and_balanced() {
    let m = ms40(PrpMode::Kmac, 1);
    let a = m.pattern(m.allocate(1).unwrap(), 0, 4096).unwrap();
    let b = m.pattern(m.allocate(2).unwrap(), 0, 4096).unwrap();
    let ones: usize = a.iter().map(|v| *v as usize).sum();
    let agree = a.iter().zip(&b).filter(|(x, y)| x == y).count();
    assert!((1848..2248).contains(&ones), "{ones}");
    assert!((1848..2248).contains(&agree), "{agree}");
}

/// SPEC §5.1.
#[test]
fn observation_set_rules() {
    assert_eq!(
        observation_set(&[(5, 1), (3, 0), (5, 1), (4, 1), (4, 0)]),
        Ok(vec![(3, 0), (5, 1)])
    );
    assert_eq!(observation_set(&[(1, 2)]), Err(MarkError::BadObservation));
    assert_eq!(observation_set(&[]), Ok(vec![]));
    assert_eq!(observation_set(&[(u64::MAX, 1)]), Ok(vec![(u64::MAX, 1)]));
}

/// `mark-design-0`: repeating a cycle adds no evidence; `L_cov` counts distinct segments.
#[test]
fn repetition_does_not_add_evidence() {
    let m = ms40(PrpMode::Kmac, 1);
    let cands: Vec<u64> = (0..4).map(|i| m.allocate(i).unwrap()).collect();
    let src = cands[2];
    let once: Vec<(u64, u8)> = (0..40)
        .map(|s| (s, m.pattern_bit(src, s).unwrap()))
        .collect();
    let ten: Vec<(u64, u8)> = (0..10).flat_map(|_| once.iter().copied()).collect();
    let a = m.score(&once, &cands, 4).unwrap();
    let b = m.score(&ten, &cands, 4).unwrap();
    assert_eq!(a, b);
    assert_eq!((a[0].code, a[0].agreements, a[0].l_cov), (src, 40, 40));
}

#[test]
fn source_ranks_first_and_accusable_is_exact_at_the_section_9_boundary() {
    let m = ms40(PrpMode::Kmac, 1);
    let cands: Vec<u64> = (0..30).map(|i| m.allocate(i).unwrap()).collect();
    let src = cands[11];
    let obs: Vec<(u64, u8)> = (10_000..10_050)
        .map(|s| (s, m.pattern_bit(src, s).unwrap()))
        .collect();
    let s50 = m.score(&obs, &cands, 1_000_000).unwrap();
    assert_eq!(
        (s50[0].code, s50[0].agreements, s50[0].accusable),
        (src, 50, true)
    );
    assert!(s50[1..].iter().all(|s| !s.accusable));
    let bounds: Vec<f64> = s50.iter().map(|s| s.bound).collect();
    assert!(bounds.windows(2).all(|w| w[0] <= w[1]));
    let s49 = m.score(&obs[..49], &cands, 1_000_000).unwrap();
    assert_eq!(
        (s49[0].code, s49[0].agreements, s49[0].accusable),
        (src, 49, false)
    );
    assert!((s49[0].bound - 1.776e-9).abs() < 1e-12);
    assert_eq!(accusation_threshold(1_000_000, 49), Ok(None));
    assert_eq!(accusation_threshold(1_000_000, 50), Ok(Some(50)));
    assert_eq!(accusation_threshold(1_000_000, 93), Ok(Some(83)));
    assert_eq!(accusation_threshold(0, 50), Err(MarkError::BadCount));
}

#[test]
fn score_bad_count_and_empty_capture() {
    let m = ms40(PrpMode::Kmac, 1);
    let c = m.allocate(1).unwrap();
    let d = m.allocate(2).unwrap();
    let obs = [(0u64, 0u8)];
    assert_eq!(m.score(&obs, &[], 1), Err(MarkError::BadCount));
    assert_eq!(m.score(&obs, &[c, c], 2), Err(MarkError::BadCount));
    assert_eq!(m.score(&obs, &[c, d], 1), Err(MarkError::BadCount));
    assert_eq!(m.score(&obs, &[c], 0), Err(MarkError::BadCount));
    assert_eq!(m.score(&[(0, 2)], &[c], 0), Err(MarkError::BadObservation));
    let s = &m.score(&[], &[c], 1).unwrap()[0];
    assert_eq!(
        (s.agreements, s.l_cov, s.bound, s.accusable),
        (0, 0, 1.0, false)
    );
}

/// `mark-design-9`: impossible counts are `BAD_COUNT`, never a probability of 0.
/// SPEC §5.3 implementation limit `L_cov ≤ 2^14`: above it `BAD_COUNT` before any work, so an
/// `L_cov` near `u64::MAX` neither overflows nor allocates; at it every path stays fast.
#[test]
fn l_cov_limit() {
    assert_eq!(MAX_L_COV, 1 << 14);
    let l = MAX_L_COV;
    let f = false_match_fraction(1, l, 0).unwrap();
    assert_eq!((f.numerator(), f.denominator()), ("1".into(), "1".into()));
    assert_eq!(false_match_probability(1, l, 1), Ok(1.0)); // (2^L − 1) / 2^L rounds to 1
    assert_eq!(false_match_probability(2, l, l / 2), Ok(1.0));
    assert_eq!(false_match_probability(5, l, l), Ok(0.0));
    let j_star = accusation_threshold(1_000_000, l).unwrap().unwrap();
    assert!(
        false_match_fraction(1_000_000, l, j_star)
            .unwrap()
            .is_accusable()
    );
    assert!(
        !false_match_fraction(1_000_000, l, j_star - 1)
            .unwrap()
            .is_accusable()
    );
    for big in [l + 1, 1 << 20, u64::MAX - 1, u64::MAX] {
        for j in [0, 1, big] {
            assert_eq!(false_match_probability(1, big, j), Err(MarkError::BadCount));
            assert_eq!(
                false_match_fraction(1, big, j).err(),
                Some(MarkError::BadCount)
            );
        }
        assert_eq!(accusation_threshold(1, big), Err(MarkError::BadCount));
    }
    let m = ms40(PrpMode::Kmac, 1);
    let src = m.allocate(1).unwrap();
    let other = m.allocate(2).unwrap();
    let bits = m.pattern(src, 0, l + 1).unwrap();
    let all: Vec<(u64, u8)> = bits
        .iter()
        .enumerate()
        .map(|(s, &b)| (s as u64, b))
        .collect();
    let clean = &all[..l as usize];
    assert_eq!(m.score(&all, &[src], 1), Err(MarkError::BadCount));
    let at = m.score(clean, &[src, other], 1_000_000).unwrap();
    assert_eq!(
        (at[0].code, at[0].agreements, at[0].l_cov, at[0].accusable),
        (src, l, l, true)
    );
    // Duplicates straddling the limit: every segment read twice plus one conflicting extra
    // segment (dropped) is still L_cov = 2^14; one more distinct segment crosses it.
    let mut dup: Vec<(u64, u8)> = clean.iter().chain(clean.iter()).copied().collect();
    dup.extend([(l, 0), (l, 1)]);
    assert_eq!(m.score(&dup, &[src], 1).unwrap()[0].l_cov, l);
    let mut over: Vec<(u64, u8)> = clean.iter().chain(clean.iter()).copied().collect();
    over.push((l, 0));
    assert_eq!(m.score(&over, &[src], 1), Err(MarkError::BadCount));
}

#[test]
fn false_match_known_values_and_arguments() {
    assert_eq!(false_match_probability(1, 10, 0), Ok(1.0));
    assert_eq!(false_match_probability(1, 10, 10), Ok(2f64.powi(-10)));
    assert_eq!(false_match_probability(3, 2, 1), Ok(1.0));
    assert_eq!(false_match_probability(1, 0, 0), Ok(1.0));
    let f = false_match_fraction(1_000_000, 50, 50).unwrap();
    assert_eq!(
        (f.numerator(), f.denominator()),
        ("15625".into(), "17592186044416".into())
    );
    assert_eq!(false_match_probability(1, 10, 11), Err(MarkError::BadCount));
    assert_eq!(false_match_probability(0, 10, 5), Err(MarkError::BadCount));
    assert_eq!(false_match_probability(u64::MAX, 10, 10), Ok(1.0));
    // Deep tail: below the f64 normal range, still correctly rounded and never 0 too early.
    let p = false_match_probability(1, 1074, 1074).unwrap();
    assert_eq!(p, f64::from_bits(1));
    assert_eq!(false_match_probability(1, 1076, 1076), Ok(0.0));
    assert!(false_match_fraction(1, 1076, 1076).unwrap().is_accusable());
}

#[test]
fn record_layout_and_v0_rejected() {
    let r = Record::new(
        b"asset-1",
        Profile::Ms40,
        PrpMode::Ff1,
        0x0102,
        0xAB_CDEF_0123,
    )
    .unwrap();
    let raw = r.to_bytes();
    assert_eq!(
        raw[6..],
        hex::decode("050602 0102abcdef0123".replace(' ', "")).unwrap()[..]
    );
    assert_eq!(raw[..6], asset_tag(b"asset-1"));
    // A v0 record (TM32, 0x02 at offset 7) is never misread.
    let mut v0 = raw;
    v0[7] = 0x02;
    assert_eq!(Record::from_bytes(&v0), Err(MarkError::UnknownProfile));
    let mut bad_mode = raw;
    bad_mode[8] = 0x03;
    assert_eq!(Record::from_bytes(&bad_mode), Err(MarkError::UnknownMode));
    assert_eq!(Record::from_bytes(&raw[..15]), Err(MarkError::InvalidLen));
    let k = key();
    let (m, code) = mark_for_record(&raw, |e| (e == 0x0102).then_some(&k)).unwrap();
    assert_eq!(
        (m.profile(), m.mode(), m.epoch(), code),
        (Profile::Ms40, PrpMode::Ff1, 0x0102, 0xAB_CDEF_0123)
    );
    assert!(matches!(
        mark_for_record(&raw, |_| None),
        Err(MarkError::UnknownEpoch)
    ));
}

#[test]
fn record_strings() {
    let r = Record::new(b"asset-1", Profile::Ms40, PrpMode::Kmac, 9, MAX_CODE).unwrap();
    let (b64, b32) = (r.to_base64url(), r.to_crockford());
    assert_eq!((b64.len(), b32.len()), (RECORD_B64_LEN, RECORD_B32_LEN));
    assert_eq!(Record::from_base64url(&b64), Ok(r));
    assert_eq!(Record::from_crockford(&b32.to_lowercase()), Ok(r));
    assert_eq!(Record::from_base64url(&b64[..21]), Err(MarkError::BadText));
    assert_eq!(
        Record::from_base64url(&format!("{}=", &b64[..21])),
        Err(MarkError::BadText)
    );
    assert_eq!(
        Record::from_crockford(&format!("{} ", &b32[..25])),
        Err(MarkError::BadText)
    );
    assert_eq!(
        Record::from_crockford(&format!("{}-", &b32[..25])),
        Err(MarkError::BadText)
    );
}

/// SPEC §7: the example and the decoding grammar (`mark-impl-6`).
#[test]
fn text_grammar() {
    let t = to_text(Profile::Ms40, PrpMode::Kmac, 1, 0x12_3456_789A).unwrap();
    assert_eq!(t, "MS40-040024HMASW9M-3");
    let ok = Ok((Profile::Ms40, PrpMode::Kmac, 1, 0x12_3456_789A));
    assert_eq!(from_text(&t), ok);
    assert_eq!(from_text("ms40-o4oo24hmasw9m-3"), ok);
    assert_eq!(from_text(" \t\r\nMS40-040024HMASW9M-3\n\r\t "), ok);
    for bad in [
        "\u{0085}MS40-040024HMASW9M-3",
        "\u{feff}MS40-040024HMASW9M-3",
        "MS40-040024HMASW9M-3\u{2003}",
        "MS40-040024HMASW9M-\u{00e9}",
        "\u{0b}MS40-040024HMASW9M-3",
        "\0MS40-040024HMASW9M-3",
        "",
        "MS40-040024HMASW9M",
        "MS40-040024HMASW9M-3-",
        "MS40--040024HMASW9M-3",
        "MS40-040024HMASW9-3",
        "MS40-040024HMASW9MM-3",
        "MS40-040024HMASW9M-",
        "MS40-040024HMASW9M-33",
        "MS40-040024HMASWUM-3",
        "MS40-040024HMASW*M-3",
        "TM32-040024HMASW9M-3",
    ] {
        assert_eq!(from_text(bad), Err(MarkError::BadText), "{bad:?}");
    }
    // 13 symbols = 65 bits: the last bit is padding and must be zero.
    assert_eq!(
        from_text("MS40-040024HMASW9N-3"),
        Err(MarkError::Noncanonical)
    );
    for c in ['#', 'Z', '*', 'U', '0'] {
        let s = format!("MS40-040024HMASW9M-{c}");
        assert_eq!(from_text(&s), Err(MarkError::BadCheck), "{s:?}");
    }
    for mode in PrpMode::ALL {
        for (epoch, code) in [(0u16, 0u64), (0xFFFF, MAX_CODE), (77, 123_456_789)] {
            let t = to_text(Profile::Ms40, mode, epoch, code).unwrap();
            assert_eq!(t.len(), 20);
            assert_eq!(
                from_text(&t.to_lowercase()),
                Ok((Profile::Ms40, mode, epoch, code))
            );
        }
    }
}

#[test]
fn short_keys_and_unknown_bytes() {
    assert_eq!(
        AssetKey::derive(&[0; 31], b"t", b"a", b"").err(),
        Some(MarkError::ShortKey)
    );
    assert!(Mark::from_key_bytes(&[0; 31], 0x06, 0x01, 0).is_err_and(|e| e == MarkError::ShortKey));
    assert!(Mark::from_key_bytes(&[0; 64], 0x06, 0x01, 0).is_ok());
    for v0 in 0x01..=0x05 {
        assert!(
            Mark::from_key_bytes(&[0; 32], v0, 0x01, 0)
                .is_err_and(|e| e == MarkError::UnknownProfile)
        );
    }
    assert!(
        Mark::from_key_bytes(&[0; 32], 0x06, 0x03, 0).is_err_and(|e| e == MarkError::UnknownMode)
    );
    // SHORT_KEY is checked before the profile and mode, as in the Python reference.
    assert!(Mark::from_key_bytes(&[0; 8], 0xFF, 0xFF, 0).is_err_and(|e| e == MarkError::ShortKey));
}

/// `mark-impl-11`: the Rust error set is exactly SPEC v0.2 §10.
#[test]
fn error_codes_match_spec() {
    let codes: Vec<&str> = MarkError::ALL.iter().map(|e| e.code()).collect();
    assert_eq!(
        codes,
        [
            "SHORT_KEY",
            "INDEX_RANGE",
            "CODE_RANGE",
            "INVALID_LEN",
            "UNKNOWN_VARIANT",
            "UNKNOWN_PROFILE",
            "UNKNOWN_MODE",
            "UNKNOWN_EPOCH",
            "NONCANONICAL",
            "BAD_TEXT",
            "BAD_CHECK",
            "BAD_OBSERVATION",
            "BAD_COUNT",
        ]
    );
    for e in MarkError::ALL {
        assert_eq!(e.to_string(), e.code());
    }
}
