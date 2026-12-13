// SPDX-License-Identifier: Apache-2.0

//! OstrakonMark claims (C-MARK-*), including the exact recomputations (math claims).
//! KMAC256 is rebuilt here from SP 800-185 on the pinned sha3 0.10 cSHAKE256.

use std::collections::BTreeMap;

use ostrakon_mark::{
    AssetKey, Ff1, Mark, MarkError as ME, Profile, PrpMode, Record, accusation_threshold,
    asset_tag, false_match_fraction, false_match_probability, from_text, subkey, to_text,
};
use serde_json::Value;
use sha3_010::digest::{ExtendableOutput, Update, XofReader};

use crate::c_seal::shake;
use crate::util::*;

const CROCK37: &[u8; 37] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U";
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const LABEL: &[u8] = b"TesseraMark v1"; // frozen wire label (pre-rename name kept on purpose)
const ALPHA_DEN: u64 = 1_000_000_000;

// ---------------------------------------------------------------------------
// Independent SP 800-185 KMAC256
// ---------------------------------------------------------------------------

fn left_encode(x: u64) -> Vec<u8> {
    let mut b: Vec<u8> = x
        .to_be_bytes()
        .iter()
        .copied()
        .skip_while(|v| *v == 0)
        .collect();
    if b.is_empty() {
        b.push(0);
    }
    let mut o = vec![b.len() as u8];
    o.extend(b);
    o
}

fn right_encode(x: u64) -> Vec<u8> {
    let mut b: Vec<u8> = x
        .to_be_bytes()
        .iter()
        .copied()
        .skip_while(|v| *v == 0)
        .collect();
    if b.is_empty() {
        b.push(0);
    }
    let n = b.len() as u8;
    b.push(n);
    b
}

fn encode_string(s: &[u8]) -> Vec<u8> {
    let mut o = left_encode(8 * s.len() as u64);
    o.extend_from_slice(s);
    o
}

fn bytepad(x: &[u8], w: usize) -> Vec<u8> {
    let mut z = left_encode(w as u64);
    z.extend_from_slice(x);
    while !z.len().is_multiple_of(w) {
        z.push(0);
    }
    z
}

pub fn kmac256(key: &[u8], data: &[u8], out_len: usize, custom: &[u8]) -> Vec<u8> {
    let core = sha3_010::CShake256Core::new_with_function_name(b"KMAC", custom);
    let mut h = sha3_010::CShake256::from_core(core);
    h.update(&bytepad(&encode_string(key), 136));
    h.update(data);
    h.update(&right_encode(8 * out_len as u64));
    let mut o = vec![0u8; out_len];
    h.finalize_xof().read(&mut o);
    o
}

fn ctx(mode: u8, epoch: u16) -> [u8; 4] {
    let e = epoch.to_be_bytes();
    [0x06, mode, e[0], e[1]]
}

fn indep_subkey(asset_key: &[u8], label: &[u8], c: &[u8; 4]) -> Vec<u8> {
    let mut d = label.to_vec();
    d.extend_from_slice(c);
    kmac256(asset_key, &d, 32, &[LABEL, b" subkey"].concat())
}

fn indep_feistel(k_prp: &[u8], index: u64) -> u64 {
    let mask = (1u64 << 20) - 1;
    let (mut l, mut r) = (index >> 20, index & mask);
    for i in 0..12u64 {
        let mut x = left_encode(i);
        x.extend_from_slice(&r.to_be_bytes()[5..]);
        let f = kmac256(k_prp, &x, 3, b"prp")
            .iter()
            .fold(0u64, |a, b| (a << 8) | *b as u64)
            & mask;
        (l, r) = (r, l ^ f);
    }
    (l << 20) | r
}

// ---------------------------------------------------------------------------
// Vector context
// ---------------------------------------------------------------------------

struct Ctx {
    asset_key: AssetKey,
    asset_id: Vec<u8>,
}

fn vector_ctx() -> Ctx {
    let recs = records("ostrakon-mark/conformance/vectors/context.json");
    let r = recs.iter().find(|r| s(r, "name") == "asset_key").unwrap();
    let k = AssetKey::derive(
        &hexd(s(r, "master_key_hex")),
        s(r, "tenant").as_bytes(),
        &hexd(s(r, "asset_id_hex")),
        &hexd(s(r, "asset_hash_hex")),
    )
    .unwrap();
    assert_eq!(hexe(k.as_bytes()), s(&r["expected"], "asset_key_hex"));
    Ctx {
        asset_key: k,
        asset_id: hexd(s(r, "asset_id_hex")),
    }
}

fn mode_of(id: u8) -> PrpMode {
    if id == 1 { PrpMode::Kmac } else { PrpMode::Ff1 }
}

fn random_key(st: &mut Stream) -> AssetKey {
    AssetKey::from_bytes(st.bytes(32).try_into().unwrap())
}

/// Exact FM(N, L, j) = min(1, N * tail / 2^L) reduced: (numerator, exponent of 2 in the denominator).
fn fm_exact(n: u64, l: u64, tail: &Big) -> (Big, u64) {
    let mut num = tail.clone();
    num.mul_small(n);
    if num >= Big::pow2(l) {
        return (Big::from_u64(1), 0);
    }
    let tz = num.trailing_zeros().min(l);
    (num.shr(tz), l - tz)
}

/// Smallest j with N * tail(L, j) * 10^9 < 2^L (None if even j = L fails).
fn threshold_exact(n: u64, l: u64) -> Option<u64> {
    let lim = Big::pow2(l);
    let mut best = None;
    let mut acc = Big::zero();
    for j in (0..=l).rev() {
        acc.add(&binom(l, j));
        let mut x = acc.clone();
        x.mul_small(n);
        x.mul_small(ALPHA_DEN);
        if x < lim {
            best = Some(j);
        } else {
            break;
        }
    }
    best
}

// ---------------------------------------------------------------------------

pub fn c_mark_001() -> Outcome {
    let mut c = Checks::new();
    let mut st = Stream::new("C-MARK-001");
    for _ in 0..1000 {
        let aid = st.bytes(41);
        let mode = 1 + st.below(2) as u8;
        let epoch = st.below(65_536) as u16;
        let code = st.below(1 << 40);
        let r = Record::new(&aid, Profile::Ms40, mode_of(mode), epoch, code)
            .unwrap()
            .to_bytes();
        let atag = shake(&[&[LABEL, b" asset tag"].concat(), &encode_string(&aid)], 6);
        c.check(r.len() == 16, || "len".into());
        c.check(r[..6] == atag[..], || "ATAG".into());
        c.check(r[6] == 0x05 && r[7] == 0x06 && r[8] == mode, || {
            "VARIANT/PROFILE/MODE".into()
        });
        c.check(r[9..11] == epoch.to_be_bytes(), || "EPOCH".into());
        c.check(r[11..] == code.to_be_bytes()[3..], || "CODE".into());
    }
    let v = vector_ctx();
    c.check(hexe(&asset_tag(&v.asset_id)) == "666bdd0dd47c", || {
        "context asset tag".into()
    });
    let mut n = 0;
    for r in records("ostrakon-mark/conformance/vectors/allocate.json") {
        n += 1;
        let e = &r["expected"];
        let rec = Record::new(
            &v.asset_id,
            Profile::Ms40,
            mode_of(num(&r, "mode") as u8),
            num(&r, "epoch") as u16,
            num(e, "code"),
        )
        .unwrap();
        c.check(hexe(&rec.to_bytes()) == s(e, "record_hex"), || {
            format!("{} record", s(&r, "name"))
        });
        c.check(
            rec.to_base64url() == s(e, "record_base64url")
                && rec.to_crockford() == s(e, "record_crockford"),
            || format!("{} strings", s(&r, "name")),
        );
    }
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "1000 random records: 16 B, offsets as stated, ATAG = independent SHAKE256(label || encode_string(id), 48 bits); {n} allocate.json records reproduced"
        ),
        "c_mark::c_mark_001",
        c.summary(),
    )
}

pub fn c_mark_002() -> Outcome {
    let mut c = Checks::new();
    let mut st = Stream::new("C-MARK-002");
    let mut subs = 0;
    for i in 0..10_000 {
        let rec = Record::new(
            &st.bytes(41),
            Profile::Ms40,
            mode_of(1 + st.below(2) as u8),
            st.below(65_536) as u16,
            st.below(1 << 40),
        )
        .unwrap();
        let (b, k) = (rec.to_base64url(), rec.to_crockford());
        c.check(b.len() == 22 && k.len() == 26, || "lengths".into());
        c.check(
            Record::from_base64url(&b) == Ok(rec) && Record::from_crockford(&k) == Ok(rec),
            || "round trip".into(),
        );
        if i < 1000 {
            for (enc, alpha, pad) in [(b, &B64[..], 4u32), (k, &CROCK37[..32], 2u32)] {
                let last = *enc.as_bytes().last().unwrap();
                let v = alpha.iter().position(|x| *x == last).unwrap() as u32;
                c.check(v & ((1 << pad) - 1) == 0, || {
                    "canonical final char has pad bits".into()
                });
                for p in 1..(1u32 << pad) {
                    subs += 1;
                    let mut s2 = enc.clone();
                    s2.pop();
                    s2.push(alpha[((v & !((1 << pad) - 1)) | p) as usize] as char);
                    let r = if pad == 4 {
                        Record::from_base64url(&s2)
                    } else {
                        Record::from_crockford(&s2)
                    };
                    c.check(r == Err(ME::Noncanonical), || format!("{s2}: {r:?}"));
                }
            }
        }
    }
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "10^4 records round-trip at 22 / 26 chars; {subs} non-zero pad substitutions all NONCANONICAL"
        ),
        "c_mark::c_mark_002",
        c.summary(),
    )
}

pub fn c_mark_003() -> Outcome {
    let mut c = Checks::new();
    let t = to_text(Profile::Ms40, PrpMode::Kmac, 1, 0x12_3456_789A).unwrap();
    c.check(t == "MS40-040024HMASW9M-3", || format!("example {t}"));
    let body: u64 = (0x01u64 << 56) | (1u64 << 40) | 0x12_3456_789A;
    let v = ((0x06u128) << 64) | body as u128;
    let check = CROCK37[(v % 37) as usize] as char;
    c.check(t.ends_with(check), || format!("independent check {check}"));
    c.check(
        from_text(&t) == Ok((Profile::Ms40, PrpMode::Kmac, 1, 0x12_3456_789A)),
        || "decode".into(),
    );
    let wrong = format!(
        "{}{}",
        &t[..t.len() - 1],
        if check == '3' { '4' } else { '3' }
    );
    c.check(from_text(&wrong) == Err(ME::BadCheck), || {
        "wrong check".into()
    });
    // set the pad bit: the last body char's low bit
    let chars: Vec<char> = t.chars().collect();
    let last_body = chars[17];
    let idx = CROCK37
        .iter()
        .position(|x| *x as char == last_body)
        .unwrap();
    let mut padded = chars.clone();
    padded[17] = CROCK37[idx | 1] as char;
    let padded: String = padded.into_iter().collect();
    c.check(from_text(&padded) == Err(ME::Noncanonical), || {
        format!("pad {padded}: {:?}", from_text(&padded))
    });
    let lower = t.to_lowercase();
    let alias = lower.replace('0', "o").replace('1', "l");
    c.check(
        from_text(&lower).is_ok() && from_text(&alias) == from_text(&t),
        || format!("aliases {alias}"),
    );
    let mut n = 0;
    for r in records("ostrakon-mark/conformance/vectors/text.json") {
        if let Some(e) = r
            .get("expected")
            .filter(|e| e.is_object() && s(&r, "op") == "from_text")
        {
            n += 1;
            let got = from_text(s(&r, "input"));
            c.check(
                got.map(|(_, m, ep, code)| {
                    m.id() as u64 == num(e, "mode")
                        && ep as u64 == num(e, "epoch")
                        && code == num(e, "code")
                })
                .unwrap_or(false),
                || format!("text.json {}", s(&r, "name")),
            );
        }
    }
    for r in records("ostrakon-mark/conformance/vectors/text.json")
        .iter()
        .filter(|r| s(r, "op") == "record_from_crockford")
    {
        n += 1;
        let got = Record::from_crockford(s(r, "input"));
        c.check(
            got.map(|x| hexe(&x.to_bytes()) == s(&r["expected"], "record_hex"))
                .unwrap_or(false),
            || format!("text.json {}", s(r, "name")),
        );
    }
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "to_text example = {t}; independent mod-37 check '{check}'; wrong check BAD_CHECK; pad bit NONCANONICAL; lowercase/O/L aliases decode; {n} text.json records"
        ),
        "c_mark::c_mark_003",
        c.summary(),
    )
}

pub fn c_mark_004() -> Outcome {
    let mut lines = Vec::new();
    let mut ok = true;
    for mode in [PrpMode::Kmac, PrpMode::Ff1] {
        let key = AssetKey::from_bytes([0x24; 32]);
        let threads = 8u64;
        let (bad_rt, codes) = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..threads)
                .map(|t| {
                    let key = key.clone();
                    sc.spawn(move || {
                        let m = Mark::new(&key, Profile::Ms40, mode, 7);
                        let mut st = Stream::new(&format!("C-MARK-004 {} {t}", mode.name()));
                        let mut bad = 0u64;
                        for _ in 0..(1_000_000 / threads) {
                            let i = st.below(1 << 40);
                            if m.index_of(m.allocate(i).unwrap()).unwrap() != i {
                                bad += 1;
                            }
                        }
                        let lo = t * (1 << 20) / threads;
                        let hi = (t + 1) * (1 << 20) / threads;
                        let codes: Vec<u64> = (lo..hi).map(|i| m.allocate(i).unwrap()).collect();
                        (bad, codes)
                    })
                })
                .collect();
            let mut bad = 0;
            let mut all = Vec::with_capacity(1 << 20);
            for h in hs {
                let (b, c) = h.join().unwrap();
                bad += b;
                all.extend(c);
            }
            (bad, all)
        });
        let below = codes.iter().all(|c| *c < 1 << 40);
        let mut s2 = codes.clone();
        s2.sort_unstable();
        s2.dedup();
        let m = Mark::new(&key, Profile::Ms40, mode, 7);
        let e1 = m.allocate(1 << 40);
        let e2 = m.index_of(1 << 40);
        let e_ok = e1 == Err(ME::IndexRange) && e2 == Err(ME::CodeRange);
        ok &= bad_rt == 0 && s2.len() == 1 << 20 && below && e_ok;
        lines.push(format!("{}: index_of(allocate(i)) != i in {bad_rt}/10^6; {} distinct codes of 2^20, all < 2^40: {below}; allocate(2^40) {:?}, index_of(2^40) {:?}", mode.name(), s2.len(), e1.err(), e2.err()));
    }
    let measured = format!("{}; 2^40 = {:.4e}", lines.join("; "), (1u64 << 40) as f64);
    out(
        if ok {
            Verdict::Confirmed
        } else {
            Verdict::Refuted
        },
        measured,
        "c_mark::c_mark_004",
        "Negative inputs (-1) are unrepresentable in the Rust API (u64), so only the 2^40 bound is exercised.",
    )
}

pub fn c_mark_005() -> Outcome {
    let mut c = Checks::new();
    let v = vector_ctx();
    let mut n = 0;
    let mut ff1 = 0;
    for r in records("ostrakon-mark/conformance/vectors/allocate.json") {
        let mode = num(&r, "mode") as u8;
        let epoch = num(&r, "epoch") as u16;
        let idx = num(&r, "index");
        let want = num(&r["expected"], "code");
        let m = Mark::new(&v.asset_key, Profile::Ms40, mode_of(mode), epoch);
        c.check(m.allocate(idx) == Ok(want), || {
            format!("port {}", s(&r, "name"))
        });
        if mode == 1 {
            n += 1;
            let kp = indep_subkey(v.asset_key.as_bytes(), b"prp", &ctx(mode, epoch));
            c.check(indep_feistel(&kp, idx) == want, || {
                format!("independent Feistel {}", s(&r, "name"))
            });
        } else {
            ff1 += 1;
        }
    }
    // also on random keys and indices
    let mut st = Stream::new("C-MARK-005");
    for _ in 0..2000 {
        let k = random_key(&mut st);
        let e = st.below(65_536) as u16;
        let i = st.below(1 << 40);
        let kp = indep_subkey(k.as_bytes(), b"prp", &ctx(1, e));
        c.check(
            Mark::new(&k, Profile::Ms40, PrpMode::Kmac, e).allocate(i) == Ok(indep_feistel(&kp, i)),
            || "random key mismatch".into(),
        );
    }
    let kv = records("ostrakon-mark/conformance/vectors/kmac.json");
    for r in &kv {
        let got = kmac256(
            &hexd(s(r, "key_hex")),
            &hexd(s(r, "data_hex")),
            num(r, "out_len") as usize,
            s(r, "custom").as_bytes(),
        );
        c.check(hexe(&got) == s(r, "expected"), || {
            format!("independent KMAC {}", s(r, "name"))
        });
    }
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "independent 12-round KMAC256 Feistel (h = 20, B = 3) matches {n} KMAC-mode allocate.json codes and 2000 random (key, epoch, index); independent KMAC256 matches {} kmac.json records; {ff1} FF1-mode records checked via the port only",
            kv.len()
        ),
        "c_mark::c_mark_005",
        c.summary(),
    )
}

fn digits(s: &str, radix: u32) -> Vec<u32> {
    s.chars().map(|ch| ch.to_digit(radix).unwrap()).collect()
}

pub fn c_mark_006() -> Outcome {
    let mut c = Checks::new();
    let key = [7u8; 32];
    c.check(
        Ff1::new(&key, 1).is_err() && Ff1::new(&key, (1 << 16) + 1).is_err(),
        || "radix bounds".into(),
    );
    c.check(
        Ff1::new(&key, 2).is_ok() && Ff1::new(&key, 1 << 16).is_ok(),
        || "radix 2 / 2^16 rejected".into(),
    );
    let f = Ff1::new(&key, 2).unwrap();
    c.check(f.minlen() == 20, || format!("minlen {}", f.minlen()));
    c.check(f.encrypt(&[], &[0; 19]).is_err(), || {
        "len 19 accepted".into()
    });
    c.check(f.encrypt(&[], &[0; 20]).is_ok(), || {
        "len 20 rejected".into()
    });
    c.check(f.decrypt(&[], &[0; 19]).is_err(), || {
        "decrypt len 19 accepted".into()
    });
    let f10 = Ff1::new(&key, 10).unwrap();
    c.check(
        f10.minlen() == 6 && f10.encrypt(&[], &[0; 5]).is_err(),
        || "radix 10 minlen".into(),
    );
    let mut n = 0;
    for r in records("ostrakon-mark/conformance/vectors/ff1.json") {
        n += 1;
        let radix = num(&r, "radix") as u32;
        let k: [u8; 32] = hexd(s(&r, "key_hex")).try_into().unwrap();
        let f = Ff1::new(&k, radix).unwrap();
        let x = digits(s(&r, "plaintext"), radix);
        let y = f.encrypt(&hexd(s(&r, "tweak_hex")), &x).unwrap();
        let want = digits(s(&r, "expected"), radix);
        c.check(y == want, || format!("ff1 {}", s(&r, "name")));
        c.check(
            f.decrypt(&hexd(s(&r, "tweak_hex")), &y).unwrap() == x,
            || "ff1 decrypt".into(),
        );
    }
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "radix 1 and 2^16+1 rejected, 2 and 2^16 accepted; radix 2: len 19 rejected (2^19 < 10^6), len 20 accepted; {n} ff1.json records (NIST samples 7-9 + MS40) encrypt and decrypt"
        ),
        "c_mark::c_mark_006",
        c.summary(),
    )
}

pub fn c_mark_007() -> Outcome {
    let mut c = Checks::new();
    let k = AssetKey::from_bytes([3u8; 32]);
    let m = Mark::new(&k, Profile::Ms40, PrpMode::Kmac, 0);
    let blk = m.pattern_block(12345, 0).unwrap();
    c.check(blk.len() == 512, || "block length".into());
    let bits = m.pattern(12345, 0, 4096).unwrap();
    c.check(
        (0..4096).all(|i| bits[i] == (blk[i / 8] >> (7 - i % 8)) & 1),
        || "4096 segments of one block".into(),
    );
    // independent: the block is KMAC256(K_pattern, I2OSP(code,5) || I2OSP(block,8), 4096 bits, "pattern")
    let kp = indep_subkey(k.as_bytes(), b"pattern", &ctx(1, 0));
    let mut x = 12345u64.to_be_bytes()[3..].to_vec();
    x.extend_from_slice(&0u64.to_be_bytes());
    c.check(kmac256(&kp, &x, 512, b"pattern") == blk, || {
        "independent pattern block".into()
    });
    let obs_one: Vec<(u64, u8)> = (100..150).map(|sg| (sg, 0)).collect();
    let obs_two: Vec<(u64, u8)> = (4071..4121).map(|sg| (sg, 0)).collect();
    let c3 = [1u64, 2, 3];
    let c6 = [1u64, 2, 3, 4, 5, 6];
    let mut a = || {
        std::hint::black_box(m.score(&obs_one, &c3, 1000).unwrap());
    };
    let mut b = || {
        std::hint::black_box(m.score(&obs_two, &c3, 1000).unwrap());
    };
    let mut d = || {
        std::hint::black_box(m.score(&obs_one, &c6, 1000).unwrap());
    };
    let r = interleaved(7, 400, &mut [&mut a, &mut b, &mut d]);
    let (rb, rc) = (r[1] / r[0], r[2] / r[0]);
    c.check(
        (1.5..=2.6).contains(&rb) && (1.5..=2.6).contains(&rc),
        || format!("cost ratios {rb:.2} {rc:.2}"),
    );
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "pattern_block 512 B = 4096 segments, = independent KMAC256 output; score CPU: 3 cand x 1 block {:.1} us, 3 x 2 blocks {:.1} us (x{rb:.2}), 6 x 1 block {:.1} us (x{rc:.2})",
            r[0] / 1e3,
            r[1] / 1e3,
            r[2] / 1e3
        ),
        "c_mark::c_mark_007",
        format!(
            "The Rust port has no KMAC call counter; the count is inferred from CPU-time proportionality (doubling blocks or candidates doubles the cost) and from the source (Mark::score computes one block per candidate per touched block). {}",
            c.summary()
        ),
    )
}

pub fn c_mark_008() -> Outcome {
    let mut c = Checks::new();
    let mut cells = 0u64;
    for n in [1u64, 10_000, 1_000_000, 10_000_000] {
        for l in 0..=200u64 {
            let mut tail = Big::zero();
            for j in (0..=l).rev() {
                tail.add(&binom(l, j));
                let (num_, exp) = fm_exact(n, l, &tail);
                let b = false_match_fraction(n, l, j).unwrap();
                cells += 1;
                c.check(
                    b.numerator() == num_.to_decimal()
                        && b.denominator() == Big::pow2(exp).to_decimal(),
                    || format!("N={n} L={l} j={j}"),
                );
                if j == l {
                    // floor N / 2^L
                    let (fl, fe) = fm_exact(n, l, &Big::from_u64(1));
                    c.check(
                        b.numerator() == fl.to_decimal()
                            && b.denominator() == Big::pow2(fe).to_decimal(),
                        || "floor".into(),
                    );
                }
            }
            c.check(
                false_match_fraction(n, l, l + 1) == Err(ME::BadCount),
                || "j = L+1".into(),
            );
        }
    }
    c.check(false_match_fraction(0, 10, 5) == Err(ME::BadCount), || {
        "N = 0".into()
    });
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "{cells} (N, L, j) cells, N in {{1, 1e4, 1e6, 1e7}}, L 0..200, j 0..L: port numerator/denominator == independent exact value; floor at j = L; j = L+1 and N = 0 BAD_COUNT"
        ),
        "c_mark::c_mark_008",
        format!(
            "L = -1 is unrepresentable in the Rust API (u64). {}",
            c.summary()
        ),
    )
}

pub fn c_mark_009() -> Outcome {
    let mut c = Checks::new();
    let lmax = 1u64 << 14;
    c.check(
        false_match_probability(1_000_000, lmax, lmax / 2).is_ok(),
        || "2^14 rejected".into(),
    );
    c.check(accusation_threshold(1_000_000, lmax).is_ok(), || {
        "threshold 2^14".into()
    });
    for l in [lmax + 1, 1_000_000_000] {
        c.check(
            false_match_probability(1_000_000, l, 1) == Err(ME::BadCount),
            || format!("fmp L={l}"),
        );
        c.check(
            accusation_threshold(1_000_000, l) == Err(ME::BadCount),
            || format!("thr L={l}"),
        );
    }
    let t_ok = time_cpu(|| {
        std::hint::black_box(false_match_probability(1_000_000, lmax, lmax / 2).unwrap());
    }) as f64;
    let mut t_big = Vec::new();
    for _ in 0..5 {
        t_big.push(
            time_cpu(|| {
                for _ in 0..1000 {
                    std::hint::black_box(
                        false_match_probability(1_000_000, 1_000_000_000, 1).err(),
                    );
                    std::hint::black_box(accusation_threshold(1_000_000, 1_000_000_000).err());
                }
            }) as f64
                / 2000.0,
        );
    }
    let t_err = median(&mut t_big);
    c.check(t_err < 0.01 * t_ok, || "bound error path not early".into());
    // Mark.score: L_cov is only known after the observations are de-duplicated
    let k = AssetKey::from_bytes([5u8; 32]);
    let m = Mark::new(&k, Profile::Ms40, PrpMode::Kmac, 0);
    let obs_ok: Vec<(u64, u8)> = (0..lmax).map(|s| (s, 0)).collect();
    let obs_bad: Vec<(u64, u8)> = (0..=lmax).map(|s| (s, 0)).collect();
    let obs_huge: Vec<(u64, u8)> = (0..(1u64 << 20)).map(|s| (s, 0)).collect();
    let cand = [1u64, 2, 3];
    c.check(m.score(&obs_ok, &cand, 10).is_ok(), || "score 2^14".into());
    c.check(m.score(&obs_bad, &cand, 10) == Err(ME::BadCount), || {
        "score 2^14+1".into()
    });
    let ts_ok = time_cpu(|| {
        std::hint::black_box(m.score(&obs_ok, &cand, 10).ok());
    }) as f64;
    let ts_bad = time_cpu(|| {
        std::hint::black_box(m.score(&obs_bad, &cand, 10).err());
    }) as f64;
    let ts_huge = time_cpu(|| {
        std::hint::black_box(m.score(&obs_huge, &cand, 10).err());
    }) as f64;
    let score_early = ts_bad < 0.01 * ts_ok;
    let measured = format!(
        "bound functions: L = 2^14 ok, 2^14+1 and 10^9 BAD_COUNT; 10^9 error path {:.0} ns vs {:.2} ms for the L = 2^14 call ({:.4}%). Mark.score: 2^14 ok ({:.2} ms), 2^14+1 observations BAD_COUNT after {:.2} ms ({:.0}% of the success call), 2^20 observations BAD_COUNT after {:.2} ms",
        t_err,
        t_ok / 1e6,
        100.0 * t_err / t_ok,
        ts_ok / 1e6,
        ts_bad / 1e6,
        100.0 * ts_bad / ts_ok,
        ts_huge / 1e6
    );
    if !c.ok() {
        return out(
            Verdict::Refuted,
            measured,
            "c_mark::c_mark_009",
            c.summary(),
        );
    }
    if score_early {
        out(Verdict::Confirmed, measured, "c_mark::c_mark_009", "")
    } else {
        out(
            Verdict::Partial,
            measured,
            "c_mark::c_mark_009",
            "false_match_probability and accusation_threshold reject L > 2^14 before any work. Mark.score can only learn L_cov after de-duplicating the observations (SPEC 5.1), so its BAD_COUNT costs O(n log n) in the number of observations passed in (allocation of the de-duplicated set included); it does skip all KMAC and bound work. Rewrite: 'the bound functions reject L > 2^14 before any work; Mark.score rejects it before any keyed or bound computation, after de-duplicating the observations'.",
        )
    }
}

pub fn c_mark_010() -> Outcome {
    let mut c = Checks::new();
    // N / 2^L >= 2^-1074 iff L <= 1074 + log2 N (largest L whose float is not below the subnormal).
    let l_for = |n: u64| -> u64 {
        let mut l = 0u64;
        while ratio_pow2_to_f64(&Big::from_u64(n), l + 1) >= f64::from_bits(1) {
            l += 1;
        }
        l
    };
    let (l1, l7) = (l_for(1), l_for(10_000_000));
    // the first L at which the correctly rounded float becomes 0
    let zero_at = |n: u64| {
        (0..1200u64)
            .find(|&l| ratio_pow2_to_f64(&Big::from_u64(n), l) == 0.0)
            .unwrap()
    };
    let (z1, z7) = (zero_at(1), zero_at(10_000_000));
    c.check(l1 == 1074 && (1097..=1098).contains(&l7), || {
        format!("L {l1} {l7}")
    });
    c.check(
        false_match_probability(1, 1074, 1074) == Ok(f64::from_bits(1)),
        || "port at L=1074".into(),
    );
    let clean =
        threshold_exact(1_000_000, 50) == Some(50) && threshold_exact(1_000_000, 49).is_none();
    c.check(clean, || "clean capture at N=1e6 is not L=50".into());
    let hours: f64 = 16_384.0 * 2.0 / 3600.0;
    c.check((hours - 9.1).abs() < 0.05, || "hours".into());
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "largest L with float N/2^L >= 2^-1074: N=1 {l1}, N=1e7 {l7} (float is 0 from L = {z1} / {z7}); port fmp(1,1074,1074) = 2^-1074; clean capture at N=1e6 needs L = 50 (exact); 2^14 x 2 s = {hours:.2} h"
        ),
        "c_mark::c_mark_010",
        format!(
            "'L ~ 1100' covers 1074..1098. The 'largest figure 348' is checked by C-MARK-013. {}",
            c.summary()
        ),
    )
}

pub fn c_mark_011() -> Outcome {
    let lmax = 1u64 << 14;
    let med = |f: &mut dyn FnMut()| {
        let mut v: Vec<f64> = (0..5).map(|_| time_cpu(&mut *f) as f64 / 1e9).collect();
        median(&mut v)
    };
    let fmp1 = med(&mut || {
        std::hint::black_box(false_match_probability(1_000_000, lmax, 1).unwrap());
    });
    let fmph = med(&mut || {
        std::hint::black_box(false_match_probability(1_000_000, lmax, lmax / 2).unwrap());
    });
    let thr = med(&mut || {
        std::hint::black_box(accusation_threshold(1_000_000, lmax).unwrap());
    });
    let k = AssetKey::from_bytes([6u8; 32]);
    let m = Mark::new(&k, Profile::Ms40, PrpMode::Kmac, 0);
    let obs: Vec<(u64, u8)> = (0..lmax).map(|s| (s * 3, (s & 1) as u8)).collect();
    let sc = med(&mut || {
        std::hint::black_box(m.score(&obs, &[11, 22, 33], 1_000_000).unwrap());
    });
    let limits = [(fmp1, 0.025), (fmph, 0.05), (thr, 0.03), (sc, 0.02)];
    let within = limits.iter().all(|(t, s)| *t <= 4.0 * s);
    let measured = format!(
        "Rust CPU (median of 5) at L = 2^14: false_match_probability j=1 {fmp1:.4} s (stated 0.025, limit 0.1); j=L/2 {fmph:.4} s (stated 0.01-0.05); accusation_threshold {thr:.4} s (stated 0.01-0.03); Mark.score 2^14 segments x 3 candidates {sc:.4} s (stated 0.01-0.02 compiled)"
    );
    out(
        if within {
            Verdict::Partial
        } else {
            Verdict::Refuted
        },
        measured,
        "c_mark::c_mark_011",
        "The Rust figures are within 4x of the stated ones. The Python/Go ratios the plan asks for need the other legs' measurements; Rust cannot measure them.",
    )
}

pub fn c_mark_012() -> Outcome {
    let mut c = Checks::new();
    let mut cells = 0;
    for n in [10_000u64, 1_000_000, 10_000_000] {
        for l in 1..=400u64 {
            cells += 1;
            let want = threshold_exact(n, l);
            let got = accusation_threshold(n, l).unwrap();
            c.check(got == want, || {
                format!("N={n} L={l}: port {got:?} exact {want:?}")
            });
        }
    }
    // Borderline: N chosen so N / 2^L straddles 10^-9 by less than one ulp of the float.
    let alpha = 1e-9f64;
    let mut borderline = Vec::new();
    for l in 60..=93u64 {
        let mut q = Big::pow2(l);
        q.div_small(ALPHA_DEN); // floor(2^L / 10^9)
        let n_lo = q.low_u64();
        for n in [n_lo, n_lo + 1] {
            let b = false_match_fraction(n, l, l).unwrap();
            let exact_below = {
                let mut x = Big::from_u64(n);
                x.mul_small(ALPHA_DEN);
                x < Big::pow2(l)
            };
            let f = b.to_f64();
            c.check(b.is_accusable() == exact_below, || {
                format!(
                    "N={n} L={l}: accusable {} exact {exact_below}",
                    b.is_accusable()
                )
            });
            let sc_acc = {
                let m = Mark::new(
                    &AssetKey::from_bytes([1; 32]),
                    Profile::Ms40,
                    PrpMode::Kmac,
                    0,
                );
                let pat = m.pattern(9, 0, l).unwrap();
                let obs: Vec<(u64, u8)> = pat
                    .iter()
                    .enumerate()
                    .map(|(i, b)| (i as u64, *b))
                    .collect();
                m.score(&obs, &[9], n).unwrap()[0].accusable
            };
            c.check(sc_acc == exact_below, || "Mark.score accusable".into());
            if (f >= alpha) == exact_below {
                borderline.push(format!(
                    "N={n} L={l}: float {f:e} {} 1e-9 but exact {} 1e-9, accusable={}",
                    if f >= alpha { ">=" } else { "<" },
                    if exact_below { "<" } else { ">=" },
                    b.is_accusable()
                ));
            }
        }
    }
    c.check(!borderline.is_empty(), || {
        "no float/exact disagreement constructed".into()
    });
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "accusation_threshold == independent exact j* on {cells} (N, L) cells; {} borderline cases where the float and the exact value fall on opposite sides of 1e-9, e.g. {}; accusable followed the exact value in all",
            borderline.len(),
            borderline.first().cloned().unwrap_or_default()
        ),
        "c_mark::c_mark_012",
        c.summary(),
    )
}

/// P[Bin(L, q) >= j] >= 99/100 exactly, q = num/den.
fn binom_tail_ge_99(l: u64, j: u64, qn: u64, qd: u64) -> bool {
    let mut s = Big::zero();
    let mut pq = Big::from_u64(1); // qn^i, built upwards
    let mut pows_q = vec![Big::from_u64(1)];
    for _ in 0..l {
        pq.mul_small(qn);
        pows_q.push(pq.clone());
    }
    let mut pr = Big::from_u64(1); // (qd - qn)^(L - i)
    let mut pows_r = vec![Big::from_u64(1)];
    for _ in 0..l {
        pr.mul_small(qd - qn);
        pows_r.push(pr.clone());
    }
    for i in j..=l {
        let t = binom(l, i)
            .mul(&pows_q[i as usize])
            .mul(&pows_r[(l - i) as usize]);
        s.add(&t);
    }
    s.mul_small(100);
    let mut d = Big::from_u64(1);
    for _ in 0..l {
        d.mul_small(qd);
    }
    d.mul_small(99);
    s >= d
}

fn coverage(n: u64, err: Option<(u64, u64)>, colluders: bool) -> (u64, u64) {
    let mut l = 1;
    loop {
        if let Some(j) = threshold_exact(n, l) {
            let ok = if colluders {
                let lo = (2 * j).saturating_sub(l);
                let mut t = tail_count(l, lo);
                t.mul_small(100);
                let mut d = Big::pow2(l);
                d.mul_small(99);
                t >= d
            } else {
                match err {
                    None => true,
                    Some((en, ed)) => binom_tail_ge_99(l, j, ed - en, ed),
                }
            };
            if ok {
                return (l, j);
            }
        }
        l += 1;
    }
}

pub fn c_mark_013() -> Outcome {
    let table: [(u64, [(u64, u64); 4]); 3] = [
        (10_000, [(44, 44), (82, 73), (118, 98), (288, 206)]),
        (1_000_000, [(50, 50), (93, 83), (130, 109), (329, 236)]),
        (10_000_000, [(54, 54), (97, 87), (141, 118), (348, 250)]),
    ];
    let mut c = Checks::new();
    let mut got_all = Vec::new();
    for (n, want) in table {
        let got = [
            coverage(n, None, false),
            coverage(n, Some((1, 20)), false),
            coverage(n, Some((1, 10)), false),
            coverage(n, None, true),
        ];
        for k in 0..4 {
            c.check(got[k] == want[k], || {
                format!("N={n} col {k}: got {:?} want {:?}", got[k], want[k])
            });
            c.check(
                accusation_threshold(n, got[k].0).unwrap() == Some(got[k].1),
                || "port j* differs".into(),
            );
        }
        got_all.push(format!(
            "N={n}: {}",
            got.iter()
                .map(|(l, j)| format!("{l}/{j}"))
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    for (l, s2, m6) in [(44.0f64, 88.0, 4.4), (50.0, 100.0, 5.0)] {
        c.check(l * 2.0 == s2 && (l * 6.0 / 60.0 - m6).abs() < 1e-9, || {
            "time cells".into()
        });
    }
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "exact rationals (clean / 5% / 10% / 2 colluders, L/j*): {}; 44 x 2 s = 88 s, x 6 s = 4.4 min; 50 -> 100 s, 5.0 min",
            got_all.join("; ")
        ),
        "c_mark::c_mark_013",
        format!(
            "Recomputed with exact binomials (analysis.py uses floats for the power term). {}",
            c.summary()
        ),
    )
}

pub fn c_mark_014() -> Outcome {
    let a = ratio_pow2_to_f64(&Big::from_u64(1_000_000), 49);
    let b = ratio_pow2_to_f64(&Big::from_u64(1_000_000), 50);
    let pa = false_match_probability(1_000_000, 49, 49).unwrap();
    let pb = false_match_probability(1_000_000, 50, 50).unwrap();
    let acc49 = false_match_fraction(1_000_000, 49, 49)
        .unwrap()
        .is_accusable();
    let acc50 = false_match_fraction(1_000_000, 50, 50)
        .unwrap()
        .is_accusable();
    let ok = a == pa
        && b == pb
        && (a - 1.78e-9).abs() < 0.005e-9
        && (b - 8.88e-10).abs() < 0.005e-10
        && !acc49
        && acc50;
    out(
        if ok {
            Verdict::Confirmed
        } else {
            Verdict::Refuted
        },
        format!(
            "10^6/2^49 = {a:.4e} (port {pa:.4e}, accusable {acc49}); 10^6/2^50 = {b:.4e} (port {pb:.4e}, accusable {acc50})"
        ),
        "c_mark::c_mark_014",
        "",
    )
}

pub fn c_mark_015() -> Outcome {
    let mut c = Checks::new();
    let n_total = 1_000_000u64;
    let l = 329u64;
    let jstar = accusation_threshold(n_total, l).unwrap().unwrap();
    c.check(Some(jstar) == threshold_exact(n_total, l), || {
        "j* differs".into()
    });
    let lo = 2 * jstar - l;
    let bound = ratio_pow2_to_f64(&tail_count(l, lo), l);
    let k = AssetKey::from_bytes([0x15; 32]);
    let m = Mark::new(&k, Profile::Ms40, PrpMode::Kmac, 0);
    let mut st = Stream::new("C-MARK-015");
    const T: usize = 10_000;
    let mut traced = 0u64;
    let mut hist = vec![0f64; l as usize + 1];
    let mut outputs: Vec<Vec<u8>> = Vec::new();
    let mut via_score = 0;
    for t in 0..T {
        let c1 = st.below(1 << 40);
        let mut c2 = st.below(1 << 40);
        while c2 == c1 {
            c2 = st.below(1 << 40);
        }
        let p1 = m.pattern(c1, 0, l).unwrap();
        let p2 = m.pattern(c2, 0, l).unwrap();
        let strategy = t % 4;
        let mut o = Vec::with_capacity(l as usize);
        let mut k_dis = 0;
        for i in 0..l as usize {
            if p1[i] == p2[i] {
                o.push(p1[i]);
            } else {
                k_dis += 1;
                o.push(match strategy {
                    0 => st.bit(),
                    1 => p2[i],
                    2 => {
                        if k_dis % 2 == 0 {
                            p1[i]
                        } else {
                            p2[i]
                        }
                    }
                    _ => {
                        if i < l as usize / 2 {
                            p1[i]
                        } else {
                            p2[i]
                        }
                    }
                });
            }
        }
        let a = (0..l as usize).filter(|&i| p1[i] == p2[i]).count() as u64;
        let j1 = (0..l as usize).filter(|&i| o[i] == p1[i]).count() as u64;
        let j2 = (0..l as usize).filter(|&i| o[i] == p2[i]).count() as u64;
        c.check(j1 + j2 == l + a, || format!("identity fails at trial {t}"));
        hist[a as usize] += 1.0;
        if j1.max(j2) >= jstar {
            traced += 1;
        }
        if t < 200 {
            let obs: Vec<(u64, u8)> = o.iter().enumerate().map(|(i, b)| (i as u64, *b)).collect();
            let sc = m.score(&obs, &[c1, c2], n_total).unwrap();
            via_score += 1;
            c.check(
                sc.iter().any(|s| s.accusable) == (j1.max(j2) >= jstar),
                || "score disagrees".into(),
            );
        }
        if t < 20 {
            outputs.push(o);
        }
    }
    let pmf = binom_half_pmf(l);
    let expected: Vec<f64> = pmf.iter().map(|p| p * T as f64).collect();
    let (chi, dof) = chi2_pooled(&hist, &expected);
    let crit = chi2_crit(dof as f64, 3.719);
    c.check(chi < crit, || {
        format!("|A| chi-square {chi:.1} >= {crit:.1}")
    });
    let rate = traced as f64 / T as f64;
    let sigma = (bound * (1.0 - bound) / T as f64).sqrt();
    c.check(rate >= bound - 3.0 * sigma, || {
        format!("tracing rate {rate} < bound {bound}")
    });
    let mut innocent_max = 0u64;
    for _ in 0..1000 {
        let code = st.below(1 << 40);
        let p = m.pattern(code, 0, l).unwrap();
        for o in &outputs {
            let j = (0..l as usize).filter(|&i| o[i] == p[i]).count() as u64;
            innocent_max = innocent_max.max(j);
        }
    }
    c.check(innocent_max < jstar, || {
        format!("innocent reached {innocent_max}")
    });
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "N=1e6, L=329, j*={jstar}: identity j1+j2 = L+|A| held in {T}/{T} trials (4 strategies); |A| chi-square {chi:.1} on {dof} dof (crit {crit:.1}); tracing rate {rate:.4} vs bound P[Bin(329,1/2) >= {lo}] = {bound:.4}; {via_score} trials re-scored with Mark.score agree; 1000 innocents x 20 captures max agreement {innocent_max} < j*"
        ),
        "c_mark::c_mark_015",
        c.summary(),
    )
}

pub fn c_mark_016() -> Outcome {
    let k = AssetKey::from_bytes([0x16; 32]);
    let m = Mark::new(&k, Profile::Ms40, PrpMode::Kmac, 0);
    let mut st = Stream::new("C-MARK-016");
    let l = 1000usize;
    let mut sum = 0f64;
    let mut cnt = 0f64;
    for _ in 0..1000 {
        let codes = [st.below(1 << 40), st.below(1 << 40), st.below(1 << 40)];
        let p: Vec<Vec<u8>> = codes
            .iter()
            .map(|c| m.pattern(*c, 0, l as u64).unwrap())
            .collect();
        let o: Vec<u8> = (0..l)
            .map(|i| {
                let ones = p[0][i] + p[1][i] + p[2][i];
                match ones {
                    0 => 0,
                    3 => 1,
                    1 => 1, // minority is the single 1
                    _ => 0, // minority is the single 0
                }
            })
            .collect();
        for pk in &p {
            sum += (0..l).filter(|&i| o[i] == pk[i]).count() as f64 / l as f64;
            cnt += 1.0;
        }
    }
    let mean = sum / cnt;
    // 1/4 + 3/4 * 1/3 over the common denominator 12
    let exact_twelfths = 12 / 4 + (3 * 12) / (4 * 3);
    let ok = (mean - 0.5).abs() <= 0.01 && exact_twelfths * 2 == 12;
    out(
        if ok {
            Verdict::Confirmed
        } else {
            Verdict::Refuted
        },
        format!(
            "minority strategy, 10^3 triples x 1000 segments: mean colluder agreement {mean:.4}; exact 1/4 + 3/4 x 1/3 = 6/12 = 1/2"
        ),
        "c_mark::c_mark_016",
        "",
    )
}

pub fn c_mark_022() -> Outcome {
    let mut c = Checks::new();
    let v = vector_ctx();
    let mut n = 0;
    for r in records("ostrakon-mark/conformance/vectors/allocate.json") {
        n += 1;
        let mode = num(&r, "mode") as u8;
        let epoch = num(&r, "epoch") as u16;
        let code = num(&r["expected"], "code");
        let sid = hexd(s(&r, "session_id_hex"));
        let m = Mark::new(&v.asset_key, Profile::Ms40, mode_of(mode), epoch);
        let tag = m.binding(code, &sid).unwrap();
        let kb = indep_subkey(v.asset_key.as_bytes(), b"bind", &ctx(mode, epoch));
        let mut x = ctx(mode, epoch).to_vec();
        x.extend_from_slice(&code.to_be_bytes()[3..]);
        x.extend(encode_string(&sid));
        let ind = kmac256(&kb, &x, 32, b"bind");
        c.check(
            tag.len() == 32 && tag[..] == ind[..] && hexe(&tag) == s(&r["expected"], "binding_hex"),
            || format!("binding {}", s(&r, "name")),
        );
        c.check(m.verify_binding(code, &sid, &tag) == Ok(true), || {
            "verify true".into()
        });
        if n == 1 {
            for bit in 0..256 {
                let mut t2 = tag;
                t2[bit / 8] ^= 1 << (bit % 8);
                c.check(m.verify_binding(code, &sid, &t2) == Ok(false), || {
                    format!("bit {bit} flip verified")
                });
            }
            let mut sid2 = sid.clone();
            sid2[40] ^= 1;
            c.check(m.verify_binding(code, &sid2, &tag) == Ok(false), || {
                "other session".into()
            });
            let other_epoch = Mark::new(
                &v.asset_key,
                Profile::Ms40,
                mode_of(mode),
                epoch.wrapping_add(1),
            );
            c.check(
                other_epoch.verify_binding(code, &sid, &tag) == Ok(false),
                || "other epoch".into(),
            );
            let other_mode = Mark::new(&v.asset_key, Profile::Ms40, mode_of(3 - mode), epoch);
            c.check(
                other_mode.verify_binding(code, &sid, &tag) == Ok(false),
                || "other mode".into(),
            );
        }
    }
    // the comparison is constant-time: verify_binding -> ct_eq (XOR-fold with black_box), no `==` on tags
    let src = read_text("ostrakon-mark/rust/src/mark.rs");
    let vb = src
        .split("pub fn verify_binding")
        .nth(1)
        .unwrap_or("")
        .split("pub fn")
        .next()
        .unwrap_or("");
    let ce = src
        .split("fn ct_eq")
        .nth(1)
        .unwrap_or("")
        .split("\n}")
        .next()
        .unwrap_or("");
    c.check(vb.contains("ct_eq(") && !vb.contains("=="), || {
        "verify_binding does not use ct_eq".into()
    });
    c.check(ce.contains("black_box") && ce.contains("fold"), || {
        "ct_eq is not an XOR fold with black_box".into()
    });
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "{n} allocate.json bindings = independent KMAC256(K_bind, ctx || I2OSP(code,5) || encode_string(sid), 256, 'bind'); 256 single-bit flips, another session, epoch and MODE all false; verify_binding compares with ct_eq (XOR fold + black_box)"
        ),
        "c_mark::c_mark_022",
        format!(
            "The constant-time property is checked by source inspection, not by timing. {}",
            c.summary()
        ),
    )
}

pub fn c_mark_023() -> Outcome {
    let mut c = Checks::new();
    let master31 = [1u8; 31];
    let master32 = [1u8; 32];
    c.check(
        AssetKey::derive(&master31, b"t", b"a", b"").err() == Some(ME::ShortKey),
        || "derive 31".into(),
    );
    c.check(AssetKey::derive(&master32, b"t", b"a", b"").is_ok(), || {
        "derive 32".into()
    });
    c.check(
        Mark::from_key_bytes(&[2u8; 31], 6, 1, 0).err() == Some(ME::ShortKey),
        || "Mark 31".into(),
    );
    c.check(
        Mark::from_key_bytes(&[2u8; 32], 6, 1, 65_535).is_ok(),
        || "epoch 65535".into(),
    );
    let v = vector_ctx();
    let mut n = 0;
    for r in records("ostrakon-mark/conformance/vectors/context.json")
        .iter()
        .filter(|r| s(r, "op") == "subkeys")
    {
        n += 1;
        let cx = ctx(num(r, "mode") as u8, num(r, "epoch") as u16);
        let e = &r["expected"];
        c.check(hexe(&cx) == s(e, "ctx_hex"), || "ctx".into());
        if let Some(Value::Object(map)) = e.get("subkeys_hex") {
            for (label, want) in map {
                let port = subkey(v.asset_key.as_bytes(), label.as_bytes(), &cx);
                let ind = indep_subkey(v.asset_key.as_bytes(), label.as_bytes(), &cx);
                c.check(
                    hexe(&port[..]) == want.as_str().unwrap() && ind == port[..],
                    || format!("subkey {label}"),
                );
            }
        }
    }
    let mut all = BTreeMap::new();
    for mode in [1u8, 2] {
        for epoch in [0u16, 1, 2, 65_535] {
            for label in [&b"prp"[..], b"pattern", b"bind", b"ff1"] {
                let k = subkey(v.asset_key.as_bytes(), label, &ctx(mode, epoch));
                all.insert(k.to_vec(), (mode, epoch));
            }
        }
    }
    c.check(all.len() == 2 * 4 * 4, || {
        format!("{} distinct subkeys of 32", all.len())
    });
    let vv = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        vv,
        format!(
            "31-byte keys SHORT_KEY at derive_asset_key and Mark; 32 accepted; epoch 65535 accepted; {n} context.json subkey records (port == independent KMAC256); 32 subkeys over 2 modes x 4 epochs x 4 labels all distinct"
        ),
        "c_mark::c_mark_023",
        format!(
            "Epoch 65,536 cannot be passed: the Rust API types the epoch as u16, so the 16-bit limit is enforced at compile time, not by a runtime error. Only one PROFILE (0x06) exists to vary. {}",
            c.summary()
        ),
    )
}

pub fn c_mark_024() -> Outcome {
    let spec = read_text("ostrakon-mark/SPEC.md");
    let sec = spec
        .split("## 10. Errors")
        .nth(1)
        .unwrap_or("")
        .split("(13)")
        .next()
        .unwrap_or("");
    let spec_codes: Vec<String> = sec
        .split('`')
        .skip(1)
        .step_by(2)
        .map(String::from)
        .collect();
    let port: Vec<String> = ME::ALL.iter().map(|e| e.code().to_string()).collect();
    let inv = records("ostrakon-mark/conformance/vectors/invalid.json");
    let covered: std::collections::BTreeSet<String> = inv
        .iter()
        .filter_map(|r| r.get("error").and_then(Value::as_str).map(String::from))
        .collect();
    let missing: Vec<&String> = port.iter().filter(|c| !covered.contains(*c)).collect();
    let ok = spec_codes.len() == 13 && port == spec_codes && missing.is_empty();
    out(
        if ok {
            Verdict::Confirmed
        } else {
            Verdict::Refuted
        },
        format!(
            "SPEC section 10 lists {} codes; Rust MarkError::ALL has {} and matches in order: {}; invalid.json covers {} of them (missing {:?})",
            spec_codes.len(),
            port.len(),
            port == spec_codes,
            port.len() - missing.len(),
            missing
        ),
        "c_mark::c_mark_024",
        "",
    )
}

pub fn c_mark_025() -> Outcome {
    let mut c = Checks::new();
    let good = Record::new(b"asset", Profile::Ms40, PrpMode::Kmac, 3, 99)
        .unwrap()
        .to_bytes();
    let mut acc = [Vec::new(), Vec::new(), Vec::new()];
    for (k, off) in [6usize, 7, 8].iter().enumerate() {
        for v in 0..=255u8 {
            let mut b = good;
            b[*off] = v;
            let r = Record::from_bytes(&b);
            if r.is_ok() {
                acc[k].push(format!("0x{v:02x}"));
            } else {
                let want = match off {
                    6 => ME::UnknownVariant,
                    7 => ME::UnknownProfile,
                    _ => ME::UnknownMode,
                };
                c.check(r == Err(want), || format!("byte {off} = 0x{v:02x}: {r:?}"));
            }
        }
    }
    c.check(
        acc[0] == ["0x05"] && acc[1] == ["0x06"] && acc[2] == ["0x01", "0x02"],
        || format!("accepted {acc:?}"),
    );
    // check order: length, VARIANT, PROFILE, MODE
    let mut b = good.to_vec();
    b[6] = 0;
    b[7] = 0;
    b[8] = 0;
    c.check(Record::from_bytes(&b[..15]) == Err(ME::InvalidLen), || {
        "length first".into()
    });
    c.check(Record::from_bytes(&b) == Err(ME::UnknownVariant), || {
        "variant second".into()
    });
    b[6] = 5;
    c.check(Record::from_bytes(&b) == Err(ME::UnknownProfile), || {
        "profile third".into()
    });
    b[7] = 6;
    c.check(Record::from_bytes(&b) == Err(ME::UnknownMode), || {
        "mode fourth".into()
    });
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "accepted VARIANT {:?}, PROFILE {:?} (0x01-0x05 retired -> UNKNOWN_PROFILE), MODE {:?}; order length > VARIANT > PROFILE > MODE",
            acc[0], acc[1], acc[2]
        ),
        "c_mark::c_mark_025",
        c.summary(),
    )
}

pub fn c_mark_026() -> Outcome {
    let mut c = Checks::new();
    let k = AssetKey::from_bytes([0x26; 32]);
    let m = Mark::new(&k, Profile::Ms40, PrpMode::Kmac, 0);
    let mut st = Stream::new("C-MARK-026");
    let n = 100_000u64;
    let codes: Vec<u64> = (0..1000).map(|_| st.below(1 << 40)).collect();
    let pats: Vec<Vec<u8>> = std::thread::scope(|sc| {
        let hs: Vec<_> = codes
            .chunks(125)
            .map(|ch| {
                let m = &m;
                sc.spawn(move || {
                    ch.iter()
                        .map(|c| m.pattern(*c, 0, n).unwrap())
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    let sigma = (n as f64 * 0.25).sqrt();
    let zs: Vec<f64> = pats
        .iter()
        .map(|p| (p.iter().map(|b| *b as f64).sum::<f64>() - n as f64 / 2.0) / sigma)
        .collect();
    let out4 = zs.iter().filter(|z| z.abs() > 4.0).count();
    let maxz = zs.iter().fold(0f64, |a, z| a.max(z.abs()));
    c.check(out4 == 0, || format!("{out4} codes beyond 4 sigma"));
    // agreement between consecutive codes ~ Bin(n, 1/2)
    let az: Vec<f64> = pats
        .windows(2)
        .map(|w| {
            ((0..n as usize).filter(|&i| w[0][i] == w[1][i]).count() as f64 - n as f64 / 2.0)
                / sigma
        })
        .collect();
    let mean = az.iter().sum::<f64>() / az.len() as f64;
    let var = az.iter().map(|z| (z - mean).powi(2)).sum::<f64>() / (az.len() - 1) as f64;
    c.check(
        mean.abs() < 4.0 / (az.len() as f64).sqrt() && (var - 1.0).abs() < 0.2,
        || format!("agreement z mean {mean:.3} var {var:.3}"),
    );
    // predictors that see [0, 4096) and guess [4096, 8192)
    let (mut rep, mut xor, mut tot) = (0u64, 0u64, 0u64);
    for i in 0..pats.len() {
        let v = &pats[i];
        let own = &pats[(i + 1) % pats.len()];
        for sgm in 4096..8192 {
            rep += (v[sgm] == v[sgm - 4096]) as u64;
            xor += (v[sgm] == (v[sgm - 4096] ^ own[sgm - 4096] ^ own[sgm])) as u64;
            tot += 1;
        }
    }
    let (fr, fx) = (rep as f64 / tot as f64, xor as f64 / tot as f64);
    let s4 = 4.0 * (0.25 / tot as f64).sqrt();
    c.check((fr - 0.5).abs() < s4 && (fx - 0.5).abs() < s4, || {
        format!("predictors {fr} {fx}")
    });
    let vv = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        vv,
        format!(
            "1000 codes x 10^5 segments: max |z| of bit frequency {maxz:.2} (none > 4); pairwise agreement z mean {mean:.3}, var {var:.3}; predictors on unseen block: repeat-block {fr:.4}, XOR-with-own-pattern {fx:.4} (4 sigma = {s4:.4})"
        ),
        "c_mark::c_mark_026",
        format!(
            "Statistical evidence of a fair coin for the tested predictors only; the 'learns nothing' statement rests on KMAC256 as a PRF. {}",
            c.summary()
        ),
    )
}

pub fn c_mark_027() -> Outcome {
    let mut c = Checks::new();
    let k = AssetKey::from_bytes([0x27; 32]);
    let m = Mark::new(&k, Profile::Ms40, PrpMode::Kmac, 0);
    let l = 60u64;
    let src = 0x1234_5678u64;
    let pat = m.pattern(src, 0, l).unwrap();
    let obs: Vec<(u64, u8)> = pat
        .iter()
        .enumerate()
        .map(|(i, b)| (i as u64, *b))
        .collect();
    let mut st = Stream::new("C-MARK-027");
    let mut cands = std::collections::BTreeSet::new();
    while cands.len() < 100_000 {
        let x = st.below(1 << 40);
        if x != src {
            cands.insert(x);
        }
    }
    let cands: Vec<u64> = cands.into_iter().collect();
    let n_total = 100_000u64;
    let scores = m.score(&obs, &cands, n_total).unwrap();
    let jstar = accusation_threshold(n_total, l).unwrap();
    let mut hist = vec![0f64; l as usize + 1];
    let mut acc = 0;
    for sc in &scores {
        hist[sc.agreements as usize] += 1.0;
        if sc.accusable {
            acc += 1;
        }
    }
    let expected: Vec<f64> = binom_half_pmf(l)
        .iter()
        .map(|p| p * cands.len() as f64)
        .collect();
    let (chi, dof) = chi2_pooled(&hist, &expected);
    let crit = chi2_crit(dof as f64, 3.719);
    c.check(chi < crit, || format!("chi-square {chi:.1} >= {crit:.1}"));
    let at_or_above = jstar
        .map(|j| scores.iter().filter(|s| s.agreements >= j).count())
        .unwrap_or(0);
    c.check(acc == 0 && at_or_above == 0, || {
        format!("{acc} innocents accusable")
    });
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "L = 60, 10^5 innocent codes: agreement histogram chi-square {chi:.1} on {dof} dof vs Bin(60,1/2) (crit p=1e-4 {crit:.1}); j*(1e5, 60) = {jstar:?}; innocents >= j*: {at_or_above}; max agreement {}",
            scores.first().map(|s| s.agreements).unwrap_or(0)
        ),
        "c_mark::c_mark_027",
        c.summary(),
    )
}

pub fn c_mark_028() -> Outcome {
    let mut c = Checks::new();
    let mut cells = 0;
    for n in [1u64, 10_000, 1_000_000, 10_000_000] {
        for l in 0..=200u64 {
            let mut tail = Big::zero();
            for j in (0..=l).rev() {
                tail.add(&binom(l, j));
                let (num_, exp) = fm_exact(n, l, &tail);
                let want = if exp == 0 {
                    1.0
                } else {
                    ratio_pow2_to_f64(&num_, exp)
                };
                let got = false_match_probability(n, l, j).unwrap();
                cells += 1;
                c.check(got.to_bits() == want.to_bits(), || {
                    format!("N={n} L={l} j={j}: {got:e} vs {want:e}")
                });
            }
        }
    }
    // extreme exponents, including subnormals
    for (n, l, j) in [
        (1u64, 1074u64, 1074u64),
        (1, 1075, 1075),
        (3, 1075, 1075),
        (10_000_000, 1100, 1100),
        (1, 16_384, 16_000),
    ] {
        let b = false_match_fraction(n, l, j).unwrap();
        let mut num_ = tail_count(l, j);
        num_.mul_small(n);
        let want = ratio_pow2_to_f64(&num_, l);
        c.check(b.to_f64().to_bits() == want.to_bits(), || {
            format!("extreme N={n} L={l} j={j}")
        });
        cells += 1;
    }
    let mut nv = 0;
    for r in records("ostrakon-mark/conformance/vectors/false_match.json") {
        let e = &r["expected"];
        nv += 1;
        let got =
            false_match_probability(num(&r, "n_total"), num(&r, "l_cov"), num(&r, "agreements"));
        let want: f64 = s(e, "bound").parse().unwrap();
        c.check(
            got.map(|g| g.to_bits() == want.to_bits()).unwrap_or(false),
            || format!("false_match.json {}", s(&r, "name")),
        );
    }
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "{cells} cells: Rust float bound bit-identical to the round-half-even double of the exact rational (subnormal cases included); {nv} Python-produced false_match.json floats reproduced bit for bit"
        ),
        "c_mark::c_mark_028",
        format!(
            "Go agreement is the Go leg's to show; Rust agrees with the correctly rounded value and with Python's vectors. {}",
            c.summary()
        ),
    )
}

pub fn c_mark_017() -> Outcome {
    let ln = (1e15f64).ln();
    let k = ln.ceil() as u64;
    let m3 = 100 * 9 * k;
    let m4 = 100 * 16 * k;
    let (h3, h4) = (m3 as f64 * 2.0 / 3600.0, m4 as f64 * 2.0 / 3600.0);
    let ok = k == 35
        && m3 == 31_500
        && m4 == 56_000
        && (h3 - 17.5).abs() < 0.01
        && (h4 - 31.1).abs() < 0.06;
    out(
        if ok {
            Verdict::Partial
        } else {
            Verdict::Refuted
        },
        format!(
            "ln(10^15) = {ln:.4}, k = {k}; m = {m3} (c0 = 3), {m4} (c0 = 4); {h3:.2} h / {h4:.2} h at 2 s; Z = {} / {}",
            20 * 3 * k,
            20 * 4 * k
        ),
        "c_mark::c_mark_017",
        "The arithmetic is exact. That t = 1/(300 c0), m = 100 c0^2 k and Z = 20 c0 k are Tardos's (J. ACM 2008) constants is a citation this program cannot check; keep it as a cited statement, not a tested one.",
    )
}
