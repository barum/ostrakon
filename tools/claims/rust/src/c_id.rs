// SPDX-License-Identifier: Apache-2.0

//! OstrakonID claims (C-ID-*), plus the comparator formats (UUIDv4, UUIDv7, KSUID, NanoID)
//! implemented from their specifications with only the OS CSPRNG.

use std::collections::{BTreeMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostrakon_id::{
    Error as IdError, HlcGenerator, OstrakonId, StandardGenerator, set_now_ms_for_testing,
};

use crate::util::*;

pub const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn wall_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// Restores the real clock when dropped.
struct Clock;
impl Clock {
    fn set(ms: i64) -> Clock {
        set_now_ms_for_testing(ms);
        Clock
    }
}
impl Drop for Clock {
    fn drop(&mut self) {
        set_now_ms_for_testing(-1);
    }
}

pub fn id_bytes(ts: i64, variant: u8, counter: u16, tail: &[u8]) -> [u8; 41] {
    let mut b = [0u8; 41];
    b[..6].copy_from_slice(&ts.to_be_bytes()[2..]);
    b[6] = variant;
    b[7..9].copy_from_slice(&counter.to_be_bytes());
    b[9..].copy_from_slice(tail);
    b
}

/// Generic Crockford Base32 encoder (MSB first, zero pad bits), for any byte length.
pub fn crockford_encode(bytes: &[u8]) -> String {
    let bits = bytes.len() * 8;
    let n = bits.div_ceil(5);
    (0..n)
        .map(|i| {
            let mut v = 0u8;
            for k in 0..5 {
                let bit = i * 5 + k;
                let b = if bit < bits {
                    (bytes[bit / 8] >> (7 - bit % 8)) & 1
                } else {
                    0
                };
                v = (v << 1) | b;
            }
            CROCKFORD[v as usize] as char
        })
        .collect()
}

fn ts_of(b: &[u8]) -> i64 {
    b[..6].iter().fold(0i64, |a, x| (a << 8) | *x as i64)
}

fn uuid_v4() -> [u8; 16] {
    let mut b = [0u8; 16];
    os_random(&mut b);
    b[6] = (b[6] & 0x0F) | 0x40; // version 4
    b[8] = (b[8] & 0x3F) | 0x80; // variant 10
    b
}

fn uuid_string(b: &[u8; 16]) -> String {
    let h = hexe(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// RFC 9562 UUIDv7 with none of the section 6.2 methods: 48-bit ms, random rand_a / rand_b.
fn uuid_v7_minimal(ms: i64) -> [u8; 16] {
    let mut b = [0u8; 16];
    os_random(&mut b);
    b[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
    b[6] = (b[6] & 0x0F) | 0x70;
    b[8] = (b[8] & 0x3F) | 0x80;
    b
}

/// RFC 9562 section 6.2 Method 2 (monotonic random): within one millisecond the random field
/// (rand_a || rand_b, 74 bits) is incremented by a random positive amount.
struct UuidV7Method2 {
    last_ms: i64,
    rand: u128, // 74 bits
}
impl UuidV7Method2 {
    fn next(&mut self, ms: i64) -> [u8; 16] {
        let mut r = [0u8; 16];
        os_random(&mut r);
        let fresh = u128::from_be_bytes(r) & ((1u128 << 74) - 1);
        if ms > self.last_ms {
            self.last_ms = ms;
            self.rand = fresh >> 1; // leave headroom, as RFC 9562 6.2 suggests
        } else {
            let inc = 1
                + (u128::from(r[0]) << 24
                    | u128::from(r[1]) << 16
                    | u128::from(r[2]) << 8
                    | u128::from(r[3]));
            self.rand += inc;
            assert!(
                self.rand < 1u128 << 74,
                "method-2 rollover (not reached at 10^6 IDs)"
            );
        }
        let rand_a = (self.rand >> 62) as u16 & 0x0FFF;
        let rand_b = self.rand & ((1u128 << 62) - 1);
        let mut b = [0u8; 16];
        b[..6].copy_from_slice(&self.last_ms.to_be_bytes()[2..]);
        b[6] = 0x70 | (rand_a >> 8) as u8;
        b[7] = rand_a as u8;
        let rb = rand_b.to_be_bytes(); // 16 bytes, low 62 bits used
        b[8..16].copy_from_slice(&rb[8..16]);
        b[8] = (b[8] & 0x3F) | 0x80;
        b
    }
}

/// segmentio/ksuid: 4-byte big-endian seconds since 1400000000 || 16 random bytes.
fn ksuid(unix_s: i64) -> [u8; 20] {
    let mut b = [0u8; 20];
    b[..4].copy_from_slice(&((unix_s - 1_400_000_000) as u32).to_be_bytes());
    os_random(&mut b[4..]);
    b
}

fn base62_ksuid(b: &[u8; 20]) -> String {
    const A: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut big = Big::zero();
    for &x in b {
        big.mul_small(256);
        big.add(&Big::from_u64(x as u64));
    }
    let mut digits = Vec::new();
    while !big.is_zero() {
        digits.push(A[big.div_small(62) as usize]);
    }
    while digits.len() < 27 {
        digits.push(b'0');
    }
    digits.reverse();
    String::from_utf8(digits).unwrap()
}

// ---------------------------------------------------------------------------

pub fn c_id_001() -> Outcome {
    let mut c = Checks::new();
    let mut std_gen = StandardGenerator::new();
    let mut hlc_gen = HlcGenerator::new();
    for (name, variant) in [("standard", 0x01u8), ("hlc", 0x02u8)] {
        for _ in 0..10_000 {
            let before = wall_ms();
            let id = if variant == 1 {
                std_gen.new_id()
            } else {
                hlc_gen.new_id(None)
            }
            .unwrap();
            let after = wall_ms();
            let b = id.0;
            let ts = ts_of(&b);
            c.check(b.len() == 41, || format!("{name}: length {}", b.len()));
            // A generator may lead the clock after counter exhaustion; it never trails it.
            c.check(ts >= before && ts <= after.max(before) + 1, || {
                format!("{name}: ts {ts} outside [{before}, {after}]")
            });
            c.check(b[6] == variant, || format!("{name}: variant {}", b[6]));
            c.check(id.counter() == u16::from_be_bytes([b[7], b[8]]), || {
                "counter offset".into()
            });
            c.check(id.random()[..] == b[9..], || "tail offset".into());
            c.check(id.timestamp_ms() == ts, || "timestamp accessor".into());
        }
    }
    let recs = records("ostrakon-id/conformance/vectors/decode.json");
    for r in &recs {
        let raw = hexd(s(r, "input_hex"));
        let e = &r["expected"];
        let id = OstrakonId::from_bytes(&raw).expect("decode.json record decodes");
        c.check(id.variant() as u64 == num(e, "variant"), || {
            format!("{}: variant", s(r, "name"))
        });
        c.check(id.timestamp_ms() as u64 == num(e, "timestamp_ms"), || {
            format!("{}: ts", s(r, "name"))
        });
        c.check(id.counter() as u64 == num(e, "counter"), || {
            format!("{}: counter", s(r, "name"))
        });
        c.check(hexe(id.random()) == s(e, "random_hex"), || {
            format!("{}: tail", s(r, "name"))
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
            "2x10^4 generated IDs + {} decode.json records: {}",
            recs.len(),
            c.summary()
        ),
        "c_id::c_id_001",
        "layout TS(6)|VARIANT(1)|COUNTER(2)|RANDOM(32) holds for both generators and every decode record",
    )
}

pub fn c_id_002() -> Outcome {
    const N: usize = 1_000_000;
    let mut g = StandardGenerator::new();
    let mut seen: HashSet<[u8; 32]> = HashSet::with_capacity(N);
    let mut ones = [0u64; 256];
    let mut bytes = [0u64; 256];
    let mut dups = 0usize;
    for _ in 0..N {
        let id = g.new_id().unwrap();
        let t: [u8; 32] = *id.random();
        if !seen.insert(t) {
            dups += 1;
        }
        for (i, &x) in t.iter().enumerate() {
            bytes[x as usize] += 1;
            for k in 0..8 {
                ones[i * 8 + k] += ((x >> (7 - k)) & 1) as u64;
            }
        }
    }
    let sigma = (N as f64 * 0.25).sqrt();
    let max_z = ones
        .iter()
        .map(|&o| ((o as f64 - N as f64 / 2.0) / sigma).abs())
        .fold(0.0, f64::max);
    let expct = (N * 32) as f64 / 256.0;
    let chi: f64 = bytes
        .iter()
        .map(|&o| (o as f64 - expct).powi(2) / expct)
        .sum();
    let crit = chi2_crit(255.0, 3.719);
    let stats_ok = dups == 0 && max_z < 5.0 && chi < crit;
    let measured = format!(
        "10^6 tails: duplicates {dups}; max per-bit |z| {max_z:.2} (limit 5); byte chi-square {chi:.1} (255 dof, p=1e-4 critical {crit:.1})"
    );
    if !stats_ok {
        return out(
            Verdict::Refuted,
            measured,
            "c_id::c_id_002",
            "tail statistics failed",
        );
    }
    out(
        Verdict::Partial,
        measured,
        "c_id::c_id_002",
        "Statistics pass. The second half of the test plan (inject bytes through a CSPRNG test seam and see them verbatim in the tail) cannot run: the Rust port has no CSPRNG seam (only a clock hook). Source reading shows StandardGenerator::new_id copies getrandom::fill output to bytes 9..41 unchanged, but no program checks that here. Rewrite: 'Each OstrakonID carries 256 bits drawn from the OS CSPRNG; 10^6 tails showed no duplicate and no per-bit or per-byte bias.'",
    )
}

pub fn c_id_003() -> Outcome {
    let mut c = Checks::new();
    let mut g = StandardGenerator::new();
    for _ in 0..100_000 {
        let id = g.new_id().unwrap();
        let b = id.to_base64url();
        let k = id.to_crockford();
        c.check(b.len() == 55 && k.len() == 66, || {
            format!("lengths {} {}", b.len(), k.len())
        });
        c.check(
            OstrakonId::from_base64url(&b)
                .map(|x| x == id)
                .unwrap_or(false),
            || "b64 round trip".into(),
        );
        c.check(
            OstrakonId::from_crockford(&k)
                .map(|x| x == id)
                .unwrap_or(false),
            || "crockford round trip".into(),
        );
        // independent encoders
        c.check(URL_SAFE_NO_PAD.encode(id.0) == b, || {
            "b64 differs from base64 crate".into()
        });
        c.check(crockford_encode(&id.0) == k, || {
            "crockford differs from independent encoder".into()
        });
    }
    let mut nv = 0;
    for (file, is_b64, dec) in [
        ("encode_b64url.json", true, false),
        ("encode_crockford.json", false, false),
        ("decode_b64url.json", true, true),
        ("decode_crockford.json", false, true),
    ] {
        for r in records(&format!("ostrakon-id/conformance/vectors/{file}")) {
            nv += 1;
            if dec {
                let st = s(&r, "input_str");
                let got = if is_b64 {
                    OstrakonId::from_base64url(st)
                } else {
                    OstrakonId::from_crockford(st)
                };
                c.check(
                    got.map(|x| hexe(&x.0) == s(&r, "expected_hex"))
                        .unwrap_or(false),
                    || format!("{file}/{}", s(&r, "name")),
                );
            } else {
                let id = OstrakonId::from_bytes(&hexd(s(&r, "input_hex"))).unwrap();
                let got = if is_b64 {
                    id.to_base64url()
                } else {
                    id.to_crockford()
                };
                c.check(got == s(&r, "expected_str"), || {
                    format!("{file}/{}", s(&r, "name"))
                });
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
        format!("10^5 IDs + {nv} encode/decode vectors: {}", c.summary()),
        "c_id::c_id_003",
        "",
    )
}

fn alias_variants(s: &str) -> Vec<String> {
    let mut v = vec![s.to_lowercase()];
    for one in ['I', 'i', 'L', 'l'] {
        for zero in ['O', 'o'] {
            v.push(
                s.chars()
                    .map(|c| match c {
                        '1' => one,
                        '0' => zero,
                        x => x,
                    })
                    .collect(),
            );
        }
    }
    v
}

pub fn c_id_004() -> Outcome {
    let mut c = Checks::new();
    let mut g = StandardGenerator::new();
    for _ in 0..10_000 {
        let id = g.new_id().unwrap();
        let k = id.to_crockford();
        c.check(k.bytes().all(|b| CROCKFORD.contains(&b)), || {
            format!("non-canonical char in {k}")
        });
        for a in alias_variants(&k) {
            c.check(
                OstrakonId::from_crockford(&a)
                    .map(|x| x == id)
                    .unwrap_or(false),
                || format!("alias {a} did not decode to the same bytes"),
            );
        }
    }
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!("10^4 IDs x 9 alias/lowercase forms: {}", c.summary()),
        "c_id::c_id_004",
        "",
    )
}

/// Every alphabet character that differs from `last` only in the low `pad` bits.
fn pad_variants(alpha: &[u8], last: u8, pad: u32) -> Vec<u8> {
    let v = alpha.iter().position(|c| *c == last).unwrap() as u32;
    (1..(1u32 << pad))
        .map(|p| alpha[((v & !((1 << pad) - 1)) | p) as usize])
        .collect()
}

pub fn c_id_005() -> Outcome {
    let mut c = Checks::new();
    let mut g = StandardGenerator::new();
    let mut tried = 0;
    for _ in 0..1000 {
        let id = g.new_id().unwrap();
        for (enc, alpha) in [
            (id.to_base64url(), &B64[..]),
            (id.to_crockford(), &CROCKFORD[..]),
        ] {
            let last = *enc.as_bytes().last().unwrap();
            let lowbits = alpha.iter().position(|x| *x == last).unwrap() & 3;
            c.check(lowbits == 0, || {
                format!("canonical final char {} has pad bits", last as char)
            });
            for alt in pad_variants(alpha, last, 2) {
                tried += 1;
                let mut s2 = enc.clone();
                s2.pop();
                s2.push(alt as char);
                let r = if alpha.len() == 64 {
                    OstrakonId::from_base64url(&s2)
                } else {
                    OstrakonId::from_crockford(&s2)
                };
                c.check(matches!(r, Err(IdError::InvalidEncoding(_))), || {
                    format!("{s2}: {r:?}")
                });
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
            "{tried} non-zero pad substitutions over 1000 IDs x 2 alphabets: {}",
            c.summary()
        ),
        "c_id::c_id_005",
        "",
    )
}

pub fn c_id_006() -> Outcome {
    let mut c = Checks::new();
    let mut detail = Vec::new();
    for variant in [1u8, 2] {
        let mut sg = StandardGenerator::new();
        let mut hg = HlcGenerator::new();
        let mut ids = Vec::with_capacity(100_000);
        for batch in 0..200 {
            for _ in 0..500 {
                ids.push(
                    if variant == 1 {
                        sg.new_id()
                    } else {
                        hg.new_id(None)
                    }
                    .unwrap(),
                );
            }
            if batch % 2 == 0 {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        let span = ts_of(&ids.last().unwrap().0) - ts_of(&ids[0].0);
        let mut bin = ids.clone();
        bin.sort();
        let mut cro: Vec<(String, usize)> = ids
            .iter()
            .enumerate()
            .map(|(i, x)| (x.to_crockford(), i))
            .collect();
        cro.sort();
        let bin_ok = bin == ids;
        let cro_ok = cro.iter().enumerate().all(|(i, (_, j))| i == *j);
        c.check(span >= 100, || {
            format!("variant {variant}: span {span} ms < 100")
        });
        c.check(bin_ok, || {
            format!("variant {variant}: binary order != generation order")
        });
        c.check(cro_ok, || {
            format!("variant {variant}: Crockford order != generation order")
        });
        detail.push(format!(
            "variant 0x0{variant}: span {span} ms, binary {} crockford {}",
            bin_ok, cro_ok
        ));
    }
    // A Base64URL inversion: two IDs equal except one tail character, 'A' (value 0) vs '-' (62).
    let mut g = StandardGenerator::new();
    let base = g.new_id().unwrap().to_base64url();
    let pos = 30; // inside the tail, not the final character
    let mk = |ch: char| {
        let mut s: Vec<char> = base.chars().collect();
        s[pos] = ch;
        let s: String = s.into_iter().collect();
        (OstrakonId::from_base64url(&s).unwrap(), s)
    };
    let (xa, sa) = mk('A');
    let (xd, sd) = mk('-');
    let inverted = xa < xd && sa > sd;
    c.check(inverted, || "no Base64URL inversion exhibited".into());
    detail.push(format!(
        "inversion: bytes(A-variant) < bytes('-'-variant) = {}, string order reversed = {}",
        xa < xd,
        sa > sd
    ));
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!("{}; {}", detail.join("; "), c.summary()),
        "c_id::c_id_006",
        "",
    )
}

pub fn c_id_007() -> Outcome {
    const N: usize = 1_000_000;
    let mut sg = StandardGenerator::new();
    let mut hg = HlcGenerator::new();
    let std_ids: Vec<OstrakonId> = (0..N).map(|_| sg.new_id().unwrap()).collect();
    let hlc_ids: Vec<OstrakonId> = (0..N).map(|_| hg.new_id(None).unwrap()).collect();
    let v4: Vec<[u8; 16]> = (0..N).map(|_| uuid_v4()).collect();
    let ks: Vec<[u8; 20]> = (0..N).map(|_| ksuid(wall_ms() / 1000)).collect();
    let v7min: Vec<[u8; 16]> = (0..N).map(|_| uuid_v7_minimal(wall_ms())).collect();
    let mut m2 = UuidV7Method2 {
        last_ms: -1,
        rand: 0,
    };
    let v7m2: Vec<[u8; 16]> = (0..N).map(|_| m2.next(wall_ms())).collect();
    // ULID (ulid/spec): 48-bit ms + 80 random bits, plain (non-monotonic) factory.
    let ulid: Vec<[u8; 16]> = (0..N)
        .map(|_| {
            let mut b = [0u8; 16];
            os_random(&mut b);
            b[..6].copy_from_slice(&wall_ms().to_be_bytes()[2..]);
            b
        })
        .collect();
    let f = |x: f64| format!("{x:.4}");
    let (fs, fh, f4, fk, f7, f72, fu) = (
        sorted_fraction(&std_ids),
        sorted_fraction(&hlc_ids),
        sorted_fraction(&v4),
        sorted_fraction(&ks),
        sorted_fraction(&v7min),
        sorted_fraction(&v7m2),
        sorted_fraction(&ulid),
    );
    let measured = format!(
        "consecutive a<b over 10^6: OstrakonID std {} hlc {}; UUIDv4 {}; KSUID {}; UUIDv7 minimal {}; UUIDv7 RFC 9562 Method 2 {}; ULID non-monotonic {}",
        f(fs),
        f(fh),
        f(f4),
        f(fk),
        f(f7),
        f(f72),
        f(fu)
    );
    let plan_pass = fs == 1.0
        && fh == 1.0
        && (f4 - 0.5).abs() <= 0.02
        && (fk - 0.5).abs() <= 0.02
        && (f7 - 0.5).abs() <= 0.02;
    if !plan_pass {
        return out(
            Verdict::Refuted,
            measured,
            "c_id::c_id_007",
            "test-plan pass criterion failed",
        );
    }
    out(
        Verdict::Partial,
        measured,
        "c_id::c_id_007",
        "The plan's pass criterion holds (OstrakonID 1.0; UUIDv4, KSUID, minimal UUIDv7 ~0.5). As worded the claim over-reaches: 'beating UUIDv7' is false for an RFC 9562 section 6.2 Method 2 generator, which measured 1.0, and 'matching ULID' holds only for a monotonic ULID factory (a plain ULID measured ~0.5). Rewrite: the claims.json rewrite.",
    )
}

pub fn c_id_008() -> Outcome {
    let mut c = Checks::new();
    let t: i64 = 1_800_000_000_000;
    let _clk = Clock::set(t);
    let mut detail = Vec::new();
    // Standard
    let mut g = StandardGenerator::new();
    let t0 = cpu_ns();
    let ids: Vec<OstrakonId> = (0..70_000).map(|_| g.new_id().unwrap()).collect();
    let std_ns = cpu_ns() - t0;
    let mut steps = BTreeMap::new();
    let mut borrows = 0;
    for w in ids.windows(2) {
        c.check(w[0] < w[1], || "standard: not strictly increasing".into());
        let (a, b) = (w[0].timestamp_ms(), w[1].timestamp_ms());
        if a == b {
            *steps
                .entry(w[1].counter() as i64 - w[0].counter() as i64)
                .or_insert(0u64) += 1;
        } else {
            borrows += 1;
            c.check(b == a + 1, || {
                format!("standard: exhaustion moved ts {a} -> {b}")
            });
        }
    }
    let max_ts = ids.last().unwrap().timestamp_ms();
    detail.push(format!(
        "standard: 70000 IDs strictly increasing; counter step min {} max {} (random 1..16, not +1); {borrows} borrowed ms (ts {t}..{max_ts}); CPU {:.1} ms total",
        steps.keys().next().unwrap(), steps.keys().last().unwrap(), std_ns as f64 / 1e6
    ));
    // HLC
    let mut h = HlcGenerator::new();
    let t1 = cpu_ns();
    let hids: Vec<OstrakonId> = (0..70_000).map(|_| h.new_id(None).unwrap()).collect();
    let hlc_ns = cpu_ns() - t1;
    let mut hb = 0;
    for w in hids.windows(2) {
        c.check(w[0] < w[1], || "hlc: not strictly increasing".into());
        let (a, b) = (w[0].timestamp_ms(), w[1].timestamp_ms());
        if a == b {
            c.check(w[1].counter() == w[0].counter() + 1, || {
                "hlc: counter not +1".into()
            });
        } else {
            hb += 1;
            c.check(
                b == a + 1 && w[1].counter() == 0 && w[0].counter() == u16::MAX,
                || {
                    format!(
                        "hlc: rollover {a}/{} -> {b}/{}",
                        w[0].counter(),
                        w[1].counter()
                    )
                },
            );
        }
    }
    detail.push(format!("hlc: 70000 IDs strictly increasing, counter +1, {hb} rollover to l+1/c=0; CPU {:.1} ms total", hlc_ns as f64 / 1e6));
    // "No stall": the frozen clock never advances, yet 70,000 calls complete.
    c.check(std_ns < 2_000_000_000 && hlc_ns < 2_000_000_000, || {
        "a call stalled".into()
    });
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!("{}; {}", detail.join("; "), c.summary()),
        "c_id::c_id_008",
        "Clock frozen at one millisecond with the test hook. Note for the test plan: the Rust Standard generator steps its counter by a random 1..16 (by design, to keep counter values opaque), so it exhausts after ~7,700 IDs, not 65,536; the HLC generator steps +1.",
    )
}

pub fn c_id_009() -> Outcome {
    const ITERS: usize = 1_000_000;
    let mut g = StandardGenerator::new();
    let mut buf = [0u8; 32];
    let mut a = || {
        std::hint::black_box(g.new_id().unwrap());
    };
    let mut b = || {
        getrandom::fill(&mut buf).unwrap();
        std::hint::black_box(&buf);
    };
    let r = interleaved(5, ITERS, &mut [&mut a, &mut b]);
    let (gen_ns, rng_ns) = (r[0], r[1]);
    let ratio = gen_ns / rng_ns;
    let ok = ratio <= 1.5 && gen_ns <= 2200.0;
    let measured = format!(
        "{}: generate {:.0} ns/ID ({:.2} M IDs per CPU-second); getrandom 32 B {:.0} ns/call; ratio {:.3} (limit 1.5); per-ID limit 2200 ns",
        cpu_clock_name(),
        gen_ns,
        1e3 / gen_ns,
        rng_ns,
        ratio
    );
    out(
        if ok {
            Verdict::Confirmed
        } else {
            Verdict::Refuted
        },
        measured,
        "c_id::c_id_009",
        "5 interleaved repetitions of 10^6 calls, median. The Rust port reads 34 bytes per ID (2 counter bytes + 32 tail) in one getrandom call.",
    )
}

fn hlc_peer(ts: i64, c: u16) -> OstrakonId {
    OstrakonId(id_bytes(ts, 0x02, c, &[0x11; 32]))
}

pub fn c_id_010() -> Outcome {
    let mut c = Checks::new();
    let t: i64 = 1_800_000_000_000;
    let _clk = Clock::set(t);
    // accepted at exactly +60000
    let mut g = HlcGenerator::new();
    let r = g.new_id(Some(&hlc_peer(t + 60_000, 7)));
    c.check(
        matches!(&r, Ok(id) if id.timestamp_ms() == t + 60_000 && id.counter() == 8),
        || format!("+60000: {r:?}"),
    );
    // the state after the accepted merge, then a rejected one, must continue unchanged
    let r2 = g.new_id(Some(&hlc_peer(t + 60_001, 0)));
    c.check(
        matches!(r2, Err(IdError::HlcDrift { drift_ms: 60_001 })),
        || format!("+60001: {r2:?}"),
    );
    let r3 = g.new_id(None).unwrap();
    c.check(r3.timestamp_ms() == t + 60_000 && r3.counter() == 9, || {
        format!("state after error: {}/{}", r3.timestamp_ms(), r3.counter())
    });
    // fresh generator: the rejected peer is not clamped into the clock
    let mut f = HlcGenerator::new();
    let e = f.new_id(Some(&hlc_peer(t + 60_001, 0)));
    c.check(e.is_err(), || "fresh +60001 accepted".into());
    let n = f.new_id(None).unwrap();
    c.check(n.timestamp_ms() == t && n.counter() == 0, || {
        format!("next ID clamped: {}/{}", n.timestamp_ms(), n.counter())
    });
    // far ahead
    let e2 = HlcGenerator::new().new_id(Some(&hlc_peer(t + 10_000_000, 0)));
    c.check(matches!(e2, Err(IdError::HlcDrift { .. })), || {
        "far peer accepted".into()
    });
    c.check(ostrakon_id::HLC_MAX_DRIFT_MS == 60_000, || {
        "constant".into()
    });
    // hlc_drift.json
    let mut nv = 0;
    for r in records("ostrakon-id/conformance/vectors/hlc_drift.json")
        .iter()
        .filter(|r| r.get("start").is_some())
    {
        nv += 1;
        let (st, ob) = (&r["start"], &r["observe"]);
        let pt = num(r, "physical_time_ms") as i64;
        set_now_ms_for_testing(pt);
        let mut gg = HlcGenerator::new();
        gg.set_state_for_testing(num(st, "l_old") as i64, num(st, "c_old") as u16);
        let res = gg.new_id(Some(&hlc_peer(
            num(ob, "l_msg") as i64,
            num(ob, "c_msg") as u16,
        )));
        if r.get("expects_error").is_some() {
            c.check(matches!(res, Err(IdError::HlcDrift { .. })), || {
                format!("{}: {res:?}", s(r, "name"))
            });
        } else {
            let ex = &r["expected"];
            c.check(matches!(&res, Ok(id) if id.timestamp_ms() == num(ex, "l_new") as i64 && id.counter() as u64 == num(ex, "c_new")), || format!("{}: {res:?}", s(r, "name")));
        }
    }
    set_now_ms_for_testing(t);
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "T+60000 accepted, T+60001 HlcDrift, state unchanged, no clamp; {nv} hlc_drift.json records; {}",
            c.summary()
        ),
        "c_id::c_id_010",
        "The Rust port exposes no drift override (the spec makes a stricter override optional), so the override half of the plan does not apply.",
    )
}

pub fn c_id_014() -> Outcome {
    const N: usize = 1_000_000;
    let mut g = StandardGenerator::new();
    let ids: Vec<[u8; 41]> = (0..N).map(|_| g.new_id().unwrap().0).collect();
    let uu: Vec<[u8; 16]> = (0..N).map(|_| uuid_v4()).collect();
    fn analyse<K: Ord>(keys: &[K]) -> (f64, f64) {
        let mut order: Vec<usize> = (0..keys.len()).collect();
        order.sort_by(|&a, &b| keys[a].cmp(&keys[b]));
        let mut pos = vec![0usize; keys.len()];
        for (p, &i) in order.iter().enumerate() {
            pos[i] = p;
        }
        let mut fw = Fenwick::new(keys.len());
        let mut right = 0u64;
        let mut rel = 0.0f64;
        for (i, &p) in pos.iter().enumerate() {
            let below = fw.prefix(p);
            if below == i as u64 {
                right += 1;
            }
            if i > 0 {
                rel += below as f64 / i as f64;
            }
            fw.add(p);
        }
        (
            right as f64 / keys.len() as f64,
            rel / (keys.len() - 1) as f64,
        )
    }
    let (ri, mi) = analyse(&ids);
    let (ru, mu) = analyse(&uu);
    // B-tree insert cost, measured separately and interleaved
    let mut tid = Vec::new();
    let mut tuu = Vec::new();
    for _ in 0..3 {
        tid.push(time_cpu(|| {
            let mut m = BTreeMap::new();
            for k in &ids {
                m.insert(*k, ());
            }
            std::hint::black_box(&m);
        }) as f64);
        tuu.push(time_cpu(|| {
            let mut m = BTreeMap::new();
            for k in &uu {
                m.insert(*k, ());
            }
            std::hint::black_box(&m);
        }) as f64);
    }
    let (ti, tu) = (median(&mut tid), median(&mut tuu));
    let measured = format!(
        "10^6 keys in generation order: OstrakonID right-most appends {:.4}, mean relative insertion rank {:.4}; UUIDv4 right-most {:.6}, mean relative rank {:.4}; in-memory BTreeMap insert CPU {:.0} ms (OstrakonID, 41 B keys) vs {:.0} ms (UUIDv4, 16 B keys), UUIDv4/OstrakonID {:.2}",
        ri,
        mi,
        ru,
        mu,
        ti / 1e6,
        tu / 1e6,
        tu / ti
    );
    let ok = ri == 1.0 && ru < 0.001 && (mu - 0.5).abs() < 0.01;
    if !ok {
        return out(
            Verdict::Refuted,
            measured,
            "c_id::c_id_014",
            "locality criterion failed",
        );
    }
    out(
        Verdict::Partial,
        measured,
        "c_id::c_id_014",
        "Locality as planned is confirmed: every OstrakonID appends at the right-most key, UUIDv4 keys land at uniform positions (mean relative rank 0.5). 'Destroys B-tree performance' is not measured by this program: an in-memory BTreeMap is not a database B-tree, and its cost ratio above is reported for information only. Use the claims.json rewrite.",
    )
}

pub fn c_id_019() -> Outcome {
    let mut c = Checks::new();
    let mut tail = [0u8; 32];
    os_random(&mut tail);
    let forged = OstrakonId(id_bytes(1_700_000_000_000, 0x01, 0x1234, &tail));
    let copy = OstrakonId(StandardGenerator::new().new_id().unwrap().0);
    for (name, id) in [("forged", forged), ("copy", copy)] {
        let a = OstrakonId::from_bytes(&id.0);
        let b = OstrakonId::from_base64url(&id.to_base64url());
        let k = OstrakonId::from_crockford(&id.to_crockford());
        c.check(a == Ok(id) && b == Ok(id) && k == Ok(id), || {
            format!("{name} rejected")
        });
        if name == "forged" {
            c.check(
                a.map(|x| x.timestamp_ms() == 1_700_000_000_000 && x.counter() == 0x1234)
                    .unwrap_or(false),
                || "forged fields".into(),
            );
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
            "hand-built back-dated ID (ts 1700000000000, counter 0x1234) and a byte copy accepted at binary, Base64URL and Crockford: {}",
            c.summary()
        ),
        "c_id::c_id_019",
        "No authenticity: any 41 bytes with a valid variant decode.",
    )
}

pub fn c_id_020() -> Outcome {
    let mut c = Checks::new();
    let mut or = [0u8; 16];
    let mut and = [0xFFu8; 16];
    for _ in 0..100_000 {
        let u = uuid_v4();
        for i in 0..16 {
            or[i] |= u[i];
            and[i] &= u[i];
        }
    }
    let varying: u32 = (0..16).map(|i| (or[i] & !and[i]).count_ones()).sum();
    let u = uuid_v4();
    c.check(u.len() == 16, || "len".into());
    c.check(URL_SAFE_NO_PAD.encode(u).len() == 22, || "b64".into());
    c.check(uuid_string(&u).len() == 36, || "string".into());
    c.check(varying == 122, || format!("{varying} varying bits"));
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!("16 B, Base64URL 22, string 36; {varying} bit positions varied over 10^5 samples"),
        "c_id::c_id_020",
        "UUIDv4 built from 16 OS-CSPRNG bytes with the RFC 9562 version and variant bits (Rust std has no UUID type).",
    )
}

pub fn c_id_033() -> Outcome {
    let mut st = Stream::new("C-ID-033 delays");
    let t0: i64 = 1_800_000_000_000;
    let mut c = Checks::new();
    let (mut ha, mut hb) = (HlcGenerator::new(), HlcGenerator::new());
    let (mut sa, mut sb) = (StandardGenerator::new(), StandardGenerator::new());
    let mut t = t0;
    let mut std_violations = 0u64;
    let mut pairs = 0u64;
    let rounds = 10_000;
    for round in 0..rounds {
        let skew_b: i64 = if round < rounds / 2 { -5_000 } else { 59_000 };
        // A mints x1 at its clock
        set_now_ms_for_testing(t);
        let x1 = ha.new_id(None).unwrap();
        let s1 = sa.new_id().unwrap();
        t += 1 + st.below(20) as i64; // message delay
        set_now_ms_for_testing(t + skew_b);
        let x2 = hb.new_id(Some(&x1)).unwrap();
        let s2 = sb.new_id().unwrap();
        t += st.below(3) as i64;
        set_now_ms_for_testing(t + skew_b);
        let x3 = hb.new_id(None).unwrap();
        let s3 = sb.new_id().unwrap();
        t += 1 + st.below(20) as i64;
        set_now_ms_for_testing(t);
        let x4 = ha.new_id(Some(&x3)).unwrap();
        let s4 = sa.new_id().unwrap();
        for (a, b) in [(&x1, &x2), (&x2, &x3), (&x3, &x4), (&x1, &x4)] {
            pairs += 1;
            c.check(a < b, || format!("round {round}: causal pair out of order"));
        }
        for (a, b) in [(&s1, &s2), (&s2, &s3), (&s3, &s4)] {
            if a >= b {
                std_violations += 1;
            }
        }
        t += st.below(5) as i64;
    }
    set_now_ms_for_testing(-1);
    c.check(std_violations > 0, || {
        "Standard control showed no violation".into()
    });
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "{rounds} rounds (B skewed -5000 ms, then +59000 ms; random delays): HLC causal pairs ordered {pairs}/{pairs} checked; Standard-variant control violations {std_violations}; {}",
            c.summary()
        ),
        "c_id::c_id_033",
        "Both nodes share the process test clock, set to each node's skewed reading before each call.",
    )
}

pub fn c_id_037() -> Outcome {
    let mut c = Checks::new();
    let k = ksuid(1_800_000_000);
    c.check(k.len() == 20, || "len".into());
    c.check(base62_ksuid(&k).len() == 27, || "base62".into());
    c.check(URL_SAFE_NO_PAD.encode(k).len() == 27, || "b64".into());
    let max = base62_ksuid(&[0xFF; 20]);
    c.check(max.len() == 27, || format!("max base62 {max}"));
    let same_second: Vec<[u8; 20]> = (0..100_000).map(|_| ksuid(1_800_000_000)).collect();
    let f = sorted_fraction(&same_second);
    c.check((f - 0.5).abs() < 0.02, || format!("sortedness {f}"));
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "20 B, base62 27 (max value {max}), Base64URL 27; 10^5 KSUIDs in one second consecutive-sorted fraction {f:.4}"
        ),
        "c_id::c_id_037",
        "KSUID built per segmentio/ksuid layout from the OS CSPRNG.",
    )
}

pub fn c_id_042() -> Outcome {
    let mut c = Checks::new();
    let mut lens = Vec::new();
    for (n, want) in [(16usize, 22usize), (20, 27), (8, 11), (41, 55)] {
        let mut b = vec![0u8; n];
        os_random(&mut b);
        let l = URL_SAFE_NO_PAD.encode(&b).len();
        lens.push(format!("{n}B->{l}"));
        c.check(l == want, || format!("{n} bytes -> {l}, want {want}"));
    }
    let cro = crockford_encode(&0x0123_4567_89AB_CDEFu64.to_be_bytes()).len();
    c.check(cro == 13, || format!("64-bit crockford {cro}"));
    // NanoID default: 21 symbols from a 64-symbol alphabet = 126 bits.
    let nanoid_len = 21usize;
    let nanoid_bits = nanoid_len * 6;
    c.check(nanoid_bits == 126, || "nanoid bits".into());
    let bits = [128, 128, 128, 160, 64, 64, 126, 328];
    let bytes = [16, 16, 16, 20, 8, 8, 0, 41];
    for (b, y) in bits.iter().zip(bytes) {
        if y > 0 {
            c.check(*b == y * 8, || format!("{b} bits vs {y} bytes"));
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
            "Base64URL {}; 64-bit Crockford {cro}; NanoID 21 x 6 = {nanoid_bits} bits (15.75 bytes of entropy, 21 ASCII bytes)",
            lens.join(", ")
        ),
        "c_id::c_id_042",
        "Every tabulated length reproduces. The 'Bytes ~16' NanoID cell is entropy, not storage: the string form is 21 bytes. UUIDv4/UUIDv7 'Total bits 128' counts version/variant bits (122/74 random).",
    )
}

pub fn c_id_048() -> Outcome {
    let mut c = Checks::new();
    let u = uuid_v4();
    let foreign = [
        uuid_string(&u),
        hexe(&u),
        URL_SAFE_NO_PAD.encode(u),
        crockford_encode(&u).chars().take(26).collect::<String>(), // ULID canonical 26 chars
        base62_ksuid(&ksuid(1_800_000_000)),
        "1541815603606036480".to_string(), // a Snowflake decimal
    ];
    for f in &foreign {
        c.check(OstrakonId::from_base64url(f).is_err(), || {
            format!("b64 decoder accepted {f}")
        });
        c.check(OstrakonId::from_crockford(f).is_err(), || {
            format!("crockford decoder accepted {f}")
        });
    }
    let id = StandardGenerator::new().new_id().unwrap();
    c.check(
        OstrakonId::from_base64url(&id.to_base64url()).is_ok(),
        || "55-char rejected".into(),
    );
    c.check(
        OstrakonId::from_crockford(&id.to_crockford()).is_ok(),
        || "66-char rejected".into(),
    );
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "UUID (36/32/22), ULID (26), KSUID (27), Snowflake decimal rejected by both text decoders; 55/66-char OstrakonIDs accepted: {}",
            c.summary()
        ),
        "c_id::c_id_048",
        "",
    )
}

pub fn c_id_049() -> Outcome {
    let mut c = Checks::new();
    let mut accepted = Vec::new();
    let mut tail = [0u8; 32];
    os_random(&mut tail);
    for v in 0..=255u8 {
        let b = id_bytes(1_800_000_000_000, v, 7, &tail);
        let r1 = OstrakonId::from_bytes(&b);
        let r2 = OstrakonId::from_base64url(&URL_SAFE_NO_PAD.encode(b));
        let r3 = OstrakonId::from_crockford(&crockford_encode(&b));
        let own = v == 1 || v == 2;
        for (surf, r) in [("binary", &r1), ("b64", &r2), ("crockford", &r3)] {
            if own {
                c.check(r.is_ok(), || format!("{surf} rejected 0x{v:02x}"));
            } else {
                c.check(
                    matches!(r, Err(IdError::UnknownVariant(x)) if *x == v),
                    || format!("{surf} 0x{v:02x}: {r:?}"),
                );
            }
        }
        if r1.is_ok() && r2.is_ok() && r3.is_ok() {
            accepted.push(format!("0x{v:02x}"));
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
            "accepted at all 3 surfaces: {}; the other 254 values UnknownVariant at binary, Base64URL and Crockford",
            accepted.join(",")
        ),
        "c_id::c_id_049",
        c.summary(),
    )
}

pub fn c_id_054() -> Outcome {
    let ms = 1_800_000_000_000i64;
    let minimal: Vec<[u8; 16]> = (0..1_000_000).map(|_| uuid_v7_minimal(ms)).collect();
    let mut m2 = UuidV7Method2 {
        last_ms: -1,
        rand: 0,
    };
    let method2: Vec<[u8; 16]> = (0..1_000_000).map(|_| m2.next(ms)).collect();
    let (a, b) = (sorted_fraction(&minimal), sorted_fraction(&method2));
    // the throughput arithmetic: 10^9 IDs/s, 1000 ms per second
    let per_ms: f64 = 1e9 / 1e3;
    let consecutive_pairs_sharing_ms = 1e9 - 1e3; // per second
    let all_pairs_sharing_ms = 1e3 * per_ms * (per_ms - 1.0) / 2.0;
    let measured = format!(
        "frozen ms, 10^6 each: UUIDv7 with no 6.2 method sorted {a:.4}; RFC 9562 Method 2 (monotonic random) sorted {b:.4}. At 10^9 IDs/s: {consecutive_pairs_sharing_ms:.3e} consecutive pairs/s share a millisecond, {all_pairs_sharing_ms:.3e} unordered pairs/s"
    );
    if (a - 0.5).abs() < 0.02 && b == 1.0 {
        out(
            Verdict::Refuted,
            measured,
            "c_id::c_id_054",
            "As worded the claim is false: a Method-2 generator is 100% ordered within a millisecond; the ~50% figure belongs to a generator that uses no section 6.2 method. 'Hundreds of millions of pairs' is also off by orders of magnitude (~10^9 consecutive pairs, ~5x10^14 pairs). Rewrite: the claims.json rewrite.",
        )
    } else {
        out(
            Verdict::Partial,
            measured,
            "c_id::c_id_054",
            "unexpected measurement",
        )
    }
}

pub fn c_id_057() -> Outcome {
    const ITERS: usize = 1_000_000;
    let mut g = StandardGenerator::new();
    let mut f = || {
        std::hint::black_box(g.new_id().unwrap());
    };
    let r = interleaved(5, ITERS, &mut [&mut f]);
    let rate = 1e9 / r[0];
    let cap = read_text("ostrakon-id/benchmarks/rust.txt");
    let cap_rate: f64 = cap
        .lines()
        .find(|l| l.contains("Standard generator (raw)"))
        .and_then(|l| {
            l.split_whitespace()
                .find_map(|w| w.parse::<f64>().ok().filter(|x| *x > 1000.0))
        })
        .unwrap_or(f64::NAN);
    let threads = 1e9 / 4.6e6;
    let frac = 640.0 / 1e6 * 100.0;
    let within = rate / cap_rate > 0.5 && rate / cap_rate < 2.0;
    let measured = format!(
        "Rust Standard generate: {:.0} ns/ID = {:.2} M IDs per CPU-second (capture ostrakon-id/benchmarks/rust.txt: {:.2} M/s, ratio {:.2}); 1e9/4.6e6 = {threads:.1} threads; 640/1e6 = {frac:.3}%",
        r[0],
        rate / 1e6,
        cap_rate / 1e6,
        rate / cap_rate
    );
    let v = if within {
        Verdict::Partial
    } else {
        Verdict::Refuted
    };
    out(
        v,
        measured,
        "c_id::c_id_057",
        "The arithmetic reproduces (217 threads; 0.064%, which assumes one core per node). The quoted rates are C (2.3M/s) and Go (4.6M/s); this leg can only measure Rust, which runs at about a quarter of the Go figure (its cost is one getrandom syscall per ID), so the thread count depends on the port. Use the claims.json rewrite.",
    )
}
