// SPDX-License-Identifier: Apache-2.0

//! OstrakonHash claims (C-HASH-*).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostrakon_hash::{
    OstrakonHash, OstrakonHashError as HErr, OstrakonHashGenerator, hash_at, hash_only,
    same_content,
};
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

use crate::c_id::{CROCKFORD, crockford_encode};
use crate::util::*;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn shake64(x: &[u8]) -> [u8; 64] {
    let mut h = Shake256::default();
    h.update(x);
    let mut o = [0u8; 64];
    h.finalize_xof().read(&mut o);
    o
}

fn hash_bytes(ts: u64, v: u8, counter: u16, tail: &[u8; 64]) -> [u8; 73] {
    let mut b = [0u8; 73];
    b[..6].copy_from_slice(&ts.to_be_bytes()[2..]);
    b[6] = v;
    b[7..9].copy_from_slice(&counter.to_be_bytes());
    b[9..].copy_from_slice(tail);
    b
}

pub fn c_hash_001() -> Outcome {
    let mut c = Checks::new();
    let mut st = Stream::new("C-HASH-001 contents");
    let g = OstrakonHashGenerator::new();
    for i in 0..1000 {
        let len = match i {
            0 => 0,
            1 => 65_536,
            _ => st.below(65_537) as usize,
        };
        let content = st.bytes(len);
        let h = g.new_id(&content).unwrap();
        c.check(h.0.len() == 73 && h.0[6] == 0x03, || {
            "length/variant".into()
        });
        c.check(h.0[9..] == shake64(&content), || {
            format!("tail mismatch at len {len}")
        });
    }
    let mut nv = 0;
    for r in records("ostrakon-hash/conformance/vectors/tessera_hash_hash_only.json")
        .iter()
        .filter(|r| r.get("input_hex").is_some())
    {
        nv += 1;
        let x = hexd(s(r, "input_hex"));
        c.check(hexe(&hash_only(&x)) == s(r, "expected_tail_hex"), || {
            format!("hash_only {}", s(r, "name"))
        });
        c.check(hexe(&shake64(&x)) == s(r, "expected_tail_hex"), || {
            format!("independent {}", s(r, "name"))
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
            "1000 contents (0 B..64 KiB, incl. empty) + {nv} hash_only vectors: {}",
            c.summary()
        ),
        "c_hash::c_hash_001",
        "Independent SHAKE-256 from the pinned RustCrypto sha3 0.11.",
    )
}

pub fn c_hash_002() -> Outcome {
    let mut c = Checks::new();
    let g = OstrakonHashGenerator::new();
    let mut st = Stream::new("C-HASH-002");
    for _ in 0..10_000 {
        let h = g.new_id(&st.bytes(32)).unwrap();
        let (b, k) = (h.to_base64url(), h.to_crockford());
        c.check(b.len() == 98 && k.len() == 117, || "lengths".into());
        c.check(
            OstrakonHash::from_base64url(&b)
                .map(|x| x.0 == h.0)
                .unwrap_or(false),
            || "b64 rt".into(),
        );
        c.check(
            OstrakonHash::from_crockford(&k)
                .map(|x| x.0 == h.0)
                .unwrap_or(false),
            || "crockford rt".into(),
        );
        c.check(
            URL_SAFE_NO_PAD.encode(h.0) == b && crockford_encode(&h.0) == k,
            || "independent encoders differ".into(),
        );
    }
    let mut nv = 0;
    let dir = "ostrakon-hash/conformance/vectors";
    for f in ["tessera_hash_encode_b64", "tessera_hash_encode_crockford"] {
        for r in records(&format!("{dir}/{f}.json")) {
            nv += 1;
            let h = OstrakonHash::from_bytes(&hexd(s(&r, "input_hex"))).unwrap();
            let got = if f.ends_with("b64") {
                h.to_base64url()
            } else {
                h.to_crockford()
            };
            c.check(got == s(&r, "expected_str"), || {
                format!("{f}/{}", s(&r, "name"))
            });
        }
    }
    for f in ["tessera_hash_decode_b64", "tessera_hash_decode_crockford"] {
        for r in records(&format!("{dir}/{f}.json")) {
            nv += 1;
            let st = s(&r, "input_str");
            let got = if f.ends_with("b64") {
                OstrakonHash::from_base64url(st)
            } else {
                OstrakonHash::from_crockford(st)
            };
            c.check(
                got.map(|x| hexe(&x.0) == s(&r, "expected_hex"))
                    .unwrap_or(false),
                || format!("{f}/{}", s(&r, "name")),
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
        format!("10^4 hashes + {nv} encode/decode vectors: {}", c.summary()),
        "c_hash::c_hash_002",
        "",
    )
}

pub fn c_hash_003() -> Outcome {
    let mut c = Checks::new();
    let g = OstrakonHashGenerator::new();
    let mut st = Stream::new("C-HASH-003");
    let mut finals = std::collections::BTreeSet::new();
    let mut tried = 0;
    for i in 0..10_000 {
        let h = g.new_id(&st.bytes(16)).unwrap();
        let b = h.to_base64url();
        finals.insert(*b.as_bytes().last().unwrap() as char);
        if i >= 1000 {
            continue;
        }
        let k = h.to_crockford();
        for (enc, alpha, pad) in [(b, &B64[..], 4u32), (k, &CROCKFORD[..], 1u32)] {
            let last = *enc.as_bytes().last().unwrap();
            let v = alpha.iter().position(|x| *x == last).unwrap() as u32;
            for p in 1..(1u32 << pad) {
                tried += 1;
                let alt = alpha[((v & !((1 << pad) - 1)) | p) as usize] as char;
                let mut s2 = enc.clone();
                s2.pop();
                s2.push(alt);
                let r = if pad == 4 {
                    OstrakonHash::from_base64url(&s2)
                } else {
                    OstrakonHash::from_crockford(&s2)
                };
                c.check(matches!(r, Err(HErr::InvalidEncoding(_))), || {
                    format!("{s2}: {r:?}")
                });
            }
        }
    }
    let set: String = finals.iter().collect();
    c.check(finals.iter().all(|ch| "AQgw".contains(*ch)), || {
        format!("final chars {set}")
    });
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "{tried} non-zero pad substitutions (15 per Base64URL, 1 per Crockford, 1000 hashes); final Base64URL characters over 10^4 hashes: {{{set}}}"
        ),
        "c_hash::c_hash_003",
        c.summary(),
    )
}

pub fn c_hash_004() -> Outcome {
    let mut c = Checks::new();
    let g = OstrakonHashGenerator::new();
    let mut st = Stream::new("C-HASH-004");
    for _ in 0..10_000 {
        let h = g.new_id(&st.bytes(8)).unwrap();
        let k = h.to_crockford();
        c.check(k.bytes().all(|b| CROCKFORD.contains(&b)), || {
            "non-canonical encode".into()
        });
        let mut forms = vec![k.to_lowercase()];
        for one in ['I', 'i', 'L', 'l'] {
            for zero in ['O', 'o'] {
                forms.push(
                    k.chars()
                        .map(|ch| match ch {
                            '1' => one,
                            '0' => zero,
                            x => x,
                        })
                        .collect(),
                );
            }
        }
        for f in forms {
            c.check(
                OstrakonHash::from_crockford(&f)
                    .map(|x| x.0 == h.0)
                    .unwrap_or(false),
                || format!("alias {f}"),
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
        format!("10^4 hashes x 9 forms: {}", c.summary()),
        "c_hash::c_hash_004",
        "",
    )
}

pub fn c_hash_005() -> Outcome {
    let mut c = Checks::new();
    let g = OstrakonHashGenerator::new();
    let mut hs = Vec::with_capacity(100_000);
    for batch in 0..200 {
        for i in 0..500u32 {
            hs.push(g.new_id(&(batch * 500 + i).to_be_bytes()).unwrap());
        }
        if batch % 2 == 0 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    let span = hs.last().unwrap().timestamp_ms() - hs[0].timestamp_ms();
    c.check(span >= 100, || format!("span {span}"));
    let mut bin: Vec<[u8; 73]> = hs.iter().map(|h| h.0).collect();
    bin.sort();
    c.check(bin.iter().zip(&hs).all(|(a, b)| *a == b.0), || {
        "binary order".into()
    });
    let mut cro: Vec<(String, usize)> = hs
        .iter()
        .enumerate()
        .map(|(i, h)| (h.to_crockford(), i))
        .collect();
    cro.sort();
    c.check(cro.iter().enumerate().all(|(i, (_, j))| i == *j), || {
        "crockford order".into()
    });
    let (mut same, mut newms) = (0, 0);
    for w in hs.windows(2) {
        if w[0].timestamp_ms() == w[1].timestamp_ms() {
            same += 1;
            c.check(w[1].counter() == w[0].counter() + 1, || {
                "counter not +1 within ms".into()
            });
        } else {
            newms += 1;
            c.check(w[1].counter() == 0, || "counter not reset at new ms".into());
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
            "10^5 hashes over {span} ms: binary and Crockford order = generation order; {same} same-ms steps all +1, {newms} new-ms steps all reset to 0"
        ),
        "c_hash::c_hash_005",
        c.summary(),
    )
}

pub fn c_hash_006() -> Outcome {
    let mut c = Checks::new();
    let content = b"the same content, hashed twice";
    let g1 = OstrakonHashGenerator::new();
    let a = g1.new_id(content).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(3));
    let g2 = OstrakonHashGenerator::new();
    let b = g2.new_id(content).unwrap();
    c.check(a.tail() == b.tail(), || "tails differ".into());
    c.check(a.0[..9] != b.0[..9], || "headers equal".into());
    c.check(a.0 != b.0, || "whole values equal".into());
    c.check(
        a.same_content(&b) && same_content(&a.0, &b.0) == Ok(true),
        || "same_content false".into(),
    );
    let d = g2.new_id(b"other content").unwrap();
    c.check(
        !a.same_content(&d) && same_content(&a.0, &d.0) == Ok(false),
        || "same_content true for different content".into(),
    );
    // the other language: Python-produced vectors carry the same tails
    let mut nv = 0;
    for r in records("ostrakon-hash/conformance/vectors/tessera_hash_hash_only.json")
        .iter()
        .filter(|r| r.get("input_hex").is_some())
    {
        nv += 1;
        let x = hexd(s(r, "input_hex"));
        let ours = g1.new_id(&x).unwrap();
        c.check(hexe(ours.tail()) == s(r, "expected_tail_hex"), || {
            "tail differs from Python vector".into()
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
            "two generators 3 ms apart: tails equal, headers differ, values differ, same_content true; different content false; {nv} Python-produced tails reproduced"
        ),
        "c_hash::c_hash_006",
        c.summary(),
    )
}

pub fn c_hash_013() -> Outcome {
    let mut c = Checks::new();
    let content = b"real content";
    let forged = hash_bytes(1_000_000_000_000, 0x03, 0xBEEF, &shake64(content));
    let a = OstrakonHash::from_bytes(&forged);
    let b = OstrakonHash::from_base64url(&URL_SAFE_NO_PAD.encode(forged));
    let k = OstrakonHash::from_crockford(&crockford_encode(&forged));
    c.check(a.is_ok() && b.is_ok() && k.is_ok(), || {
        "forged header rejected".into()
    });
    c.check(
        a.as_ref()
            .map(|h| h.verify(content) && h.timestamp_ms() == 1_000_000_000_000)
            .unwrap_or(false),
        || "verify false".into(),
    );
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        "hand-built header (ts 1000000000000, counter 0xBEEF) over a real tail: accepted by binary, Base64URL and Crockford decoders; verify true",
        "c_hash::c_hash_013",
        c.summary(),
    )
}

pub fn c_hash_014() -> Outcome {
    let mut c = Checks::new();
    let tail = shake64(b"x");
    let mut acc = Vec::new();
    for v in 0..=255u8 {
        let b = hash_bytes(1_800_000_000_000, v, 1, &tail);
        let r1 = OstrakonHash::from_bytes(&b);
        let r2 = OstrakonHash::from_base64url(&URL_SAFE_NO_PAD.encode(b));
        let r3 = OstrakonHash::from_crockford(&crockford_encode(&b));
        let r4 = OstrakonHash(b).verify(b"x");
        for r in [&r1, &r2, &r3] {
            if v == 3 {
                c.check(r.is_ok(), || "0x03 rejected".into());
            } else {
                c.check(matches!(r, Err(HErr::UnknownVariant(x)) if *x == v), || {
                    format!("0x{v:02x}: {r:?}")
                });
            }
        }
        c.check(r4 == (v == 3), || format!("verify 0x{v:02x}"));
        if r1.is_ok() {
            acc.push(format!("0x{v:02x}"));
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
            "accepted: {}; 255 others UnknownVariant at binary, Base64URL, Crockford (verify false)",
            acc.join(",")
        ),
        "c_hash::c_hash_014",
        c.summary(),
    )
}

pub fn c_hash_017() -> Outcome {
    let mut c = Checks::new();
    let mut st = Stream::new("C-HASH-017");
    for _ in 0..1000 {
        let len = st.below(4096) as usize;
        let x = st.bytes(len);
        let t = hash_only(&x);
        c.check(t.len() == 64 && t == shake64(&x), || {
            "hash_only != SHAKE-256(x, 64)".into()
        });
        c.check(
            hash_at(&x, 1_800_000_000_000, 5).unwrap().0[9..] == t,
            || "not equal to bytes 9..72".into(),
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
            "1000 contents: hash_only 64 B == SHAKE-256(x,64) == bytes 9..72: {}",
            c.summary()
        ),
        "c_hash::c_hash_017",
        "",
    )
}

pub fn c_hash_018() -> Outcome {
    let src = read_text("ostrakon-hash/rust/src/lib.rs");
    let has_api = src
        .lines()
        .any(|l| l.trim_start().starts_with("pub fn") && l.contains("multihash"));
    let mh: Vec<u8> = [0x19u8, 0x40]
        .iter()
        .copied()
        .chain(hash_only(b"x"))
        .collect();
    out(
        Verdict::Untestable,
        format!(
            "Rust port multihash API present: {has_api}; a hand-built 0x19 0x40 || tail is {} bytes; 64 < 128 so its unsigned varint is the single byte 0x40",
            mh.len()
        ),
        "c_hash::c_hash_018",
        "The Rust port exposes no multihash form, so there is no port output to check; that 0x19 is shake-256 in the multicodec table is a citation, not a program check.",
    )
}

pub fn c_hash_019() -> Outcome {
    let mut c = Checks::new();
    let pin = b"4271";
    let target = hash_only(pin);
    let mut found = None;
    let t = time_cpu(|| {
        for n in 0..10_000u32 {
            let cand = format!("{n:04}");
            if hash_only(cand.as_bytes()) == target {
                found = Some(cand);
                break;
            }
        }
    });
    c.check(found.as_deref() == Some("4271"), || {
        format!("recovered {found:?}")
    });
    // a second process computes the same tail (no salt)
    let exe = std::env::current_exe().unwrap();
    let outp = std::process::Command::new(exe)
        .args(["--hash-only-hex", "34323731"])
        .output();
    let other = outp
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    c.check(other == hexe(&target), || {
        format!("other process tail {other}")
    });
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "PIN {:?} recovered from its tail in {:.2} ms CPU over <= 10^4 candidates; a second process produced the identical tail",
            found,
            t as f64 / 1e6
        ),
        "c_hash::c_hash_019",
        c.summary(),
    )
}

pub fn c_hash_020() -> Outcome {
    let mut c = Checks::new();
    let x = b"any chosen content";
    let h = hash_at(x, 1_800_000_000_000, 0).unwrap();
    c.check(h.verify(x), || "verify false".into());
    let g = OstrakonHashGenerator::new().new_id(x).unwrap();
    c.check(
        g.verify(x) && OstrakonHash::from_bytes(&g.0).is_ok(),
        || "generator output rejected".into(),
    );
    // signatures take no key: hash_at(content, ts, counter), new_id(content), verify(content)
    let src = read_text("ostrakon-hash/rust/src/lib.rs");
    let keyword = src
        .lines()
        .filter(|l| l.trim_start().starts_with("pub fn"))
        .any(|l| l.contains("key"));
    c.check(!keyword, || "a public function takes a key".into());
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        "hash_at / new_id / verify take no secret input; a third party's hash of chosen content verifies; no public fn names a key",
        "c_hash::c_hash_020",
        c.summary(),
    )
}
