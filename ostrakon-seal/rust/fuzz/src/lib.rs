// SPDX-License-Identifier: Apache-2.0

//! Harness bodies for the OstrakonSeal fuzz targets (TESS-00016 / TP-096).
//!
//! The `fuzz_targets/*.rs` binaries call these functions under libFuzzer
//! (nightly + cargo-fuzz). The same bodies run on STABLE as unit tests:
//! `cargo test --lib` feeds each harness 10 000 deterministic pseudo-random
//! inputs (plus structure-aware mutants) as a no-nightly smoke check.
//!
//! Contract asserted on every input:
//!   - the decoder never panics (any panic aborts the fuzzer / fails the test);
//!   - accepts satisfy the structural postconditions (variant 0x04, allocated
//!     suite, length caps, plaintext strictly shorter than envelope);
//!   - the structural inspectors agree with each other (validate/peek_ad
//!     never accept what peek_header rejects).

use std::sync::OnceLock;

use ostrakon_seal::{
    AEAD_NONCE_BYTES, AEAD_TAG_BYTES, COMMIT_BYTES, HEADER_BYTES, HYBRID_SEED_BYTES, MAX_AD_LEN,
    MAX_KEM_CT_LEN, MLKEM1024_SEED_BYTES, PrivateKey, SUITE_HYBRID_X25519_MLKEM1024_AESGCM,
    SUITE_MLKEM1024_AESGCM, SUITE_MLKEM1024_CHACHA, VARIANT_OSTRAKON_SEAL, decrypt,
    generate_keypair_from_seed, peek_ad, peek_header, validate,
};

/// Fixed test key (deterministic seed) for the decrypt target: corpus entries
/// keep their meaning across runs and machines.
fn fuzz_key() -> &'static PrivateKey {
    static KEY: OnceLock<PrivateKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let seed: Vec<u8> = (0..MLKEM1024_SEED_BYTES as u8).collect();
        let (priv_key, _pub_key) = generate_keypair_from_seed(&seed, SUITE_MLKEM1024_AESGCM)
            .expect("fixed fuzz keypair");
        priv_key
    })
}

/// fuzz_decrypt body: random bytes -> decrypt with a fixed test key.
/// Must never panic; only `Err` (or a legitimately authenticated `Ok`).
pub fn run_decrypt(data: &[u8]) {
    let key = fuzz_key();
    if let Ok(pt) = decrypt(data, key, &[]) {
        assert!(
            pt.len() < data.len(),
            "decrypt accepted with plaintext ({} B) not shorter than envelope ({} B)",
            pt.len(),
            data.len()
        );
    }
    // Pin variant/suite so the fuzzer spends its budget past the cheap
    // structural checks, inside the KEM_CT_LEN/AD_LEN offset arithmetic and
    // the authentication checks that feed the single decrypt verdict
    // (whitepaper §9, TSEAL-00064).
    if data.len() >= HEADER_BYTES {
        let mut mutant = data.to_vec();
        mutant[6] = VARIANT_OSTRAKON_SEAL;
        mutant[7] = SUITE_MLKEM1024_AESGCM;
        if let Ok(pt) = decrypt(&mutant, key, &[]) {
            assert!(pt.len() < mutant.len());
        }
    }
}

/// Layout of a fuzz_decrypt_known_key input (TSEAL-00060), shared with the
/// C harness `c/fuzz_decrypt.c` so one seed corpus serves both:
///
/// `ctrl (1 B) || seed (64 B, or 96 B when ctrl bit 0 is set) || envelope`
///
/// * ctrl bit 0: 1 = hybrid 0x06 key (96-byte seed), 0 = 0x01/0x02 key.
/// * ctrl bits 1-2: expected-AD mode. 0 = the envelope's own AD, 1 = empty,
///   2 = own AD with its first byte flipped, 3 = own AD minus its last byte.
///   Modes 2 and 3 always differ from the bound AD and MUST NOT decrypt.
///
/// Seed corpus: `python3 ../conformance/scripts/fuzz_seed_corpus.py
/// fuzz/corpus/fuzz_decrypt_known_key` (frozen records under their own keys,
/// so the fuzzer starts on successful 0x01, 0x02 and 0x06 decrypts).
pub const CTRL_HYBRID: u8 = 0x01;

thread_local! {
    /// One-entry key cache: mutations rarely touch the seed bytes, so most
    /// inputs skip ML-KEM KeyGen.
    static KNOWN_KEY: std::cell::RefCell<Option<(Vec<u8>, Option<PrivateKey>)>> =
        const { std::cell::RefCell::new(None) };
}

/// fuzz_decrypt_known_key body. Returns whether the envelope decrypted, so
/// the stable smoke tests can assert that the success path is reached.
pub fn run_decrypt_known_key(data: &[u8]) -> bool {
    let Some((&ctrl, rest)) = data.split_first() else { return false };
    let hybrid = ctrl & CTRL_HYBRID != 0;
    let ad_mode = (ctrl >> 1) & 0x03;
    let seed_len = if hybrid { HYBRID_SEED_BYTES } else { MLKEM1024_SEED_BYTES };
    if rest.len() < seed_len {
        run_peek_header(data);
        return false;
    }
    let (seed, env) = rest.split_at(seed_len);
    run_peek_header(env);

    let own_ad = peek_ad(env).ok();
    let own = own_ad.as_deref().unwrap_or(&[]);
    let expected: Vec<u8> = match ad_mode {
        0 => own.to_vec(),
        1 => Vec::new(),
        2 if own.is_empty() => vec![0],
        2 => {
            let mut ad = own.to_vec();
            ad[0] ^= 0x01;
            ad
        }
        _ if own.is_empty() => vec![0],
        _ => own[..own.len() - 1].to_vec(),
    };

    // The 0x01/0x02 key material is suite-independent; build the key under
    // the header's suite so decrypt passes the suite check (key suites are
    // read-only since TSEAL-00092, so the key is rebuilt, not retagged).
    let suite = if hybrid {
        SUITE_HYBRID_X25519_MLKEM1024_AESGCM
    } else if env.len() > 7 && (env[7] == SUITE_MLKEM1024_AESGCM || env[7] == SUITE_MLKEM1024_CHACHA) {
        env[7]
    } else {
        SUITE_MLKEM1024_AESGCM
    };
    KNOWN_KEY.with(|cell| {
        let mut cache = cell.borrow_mut();
        let stale = !matches!(&*cache, Some((s, Some(k))) if s.as_slice() == seed && k.suite() == suite);
        if stale {
            let key = generate_keypair_from_seed(seed, suite).ok().map(|(k, _)| k);
            *cache = Some((seed.to_vec(), key));
        }
        let Some((_, Some(key))) = cache.as_mut() else { return false };
        let Ok(pt) = decrypt(env, key, &expected) else { return false };

        let h = peek_header(env).expect("decrypt accepted what peek_header rejects");
        let fixed = HEADER_BYTES + h.kem_ct_len as usize + h.ad_len as usize
            + AEAD_NONCE_BYTES + AEAD_TAG_BYTES + COMMIT_BYTES;
        assert_eq!(pt.len(), env.len() - fixed, "plaintext length != header-implied length");
        assert!(
            ad_mode == 0 || (ad_mode == 1 && h.ad_len == 0),
            "decrypt accepted expected AD that differs from the bound AD (mode {ad_mode})"
        );
        let again = decrypt(env, key, &expected).expect("decrypt is not deterministic");
        assert_eq!(again, pt, "decrypt is not deterministic");
        // Under libFuzzer, report the first success per suite once so a short
        // run shows the success path is covered (mirrors the C harness).
        #[cfg(fuzzing)]
        {
            use std::sync::atomic::{AtomicU8, Ordering};
            static SEEN: AtomicU8 = AtomicU8::new(0);
            let bit = 1u8 << (h.suite & 7);
            if SEEN.fetch_or(bit, Ordering::Relaxed) & bit == 0 {
                eprintln!("fuzz_decrypt_known_key: reached successful decrypt, suite 0x{:02x} \
                           (ad_len {}, pt_len {})", h.suite, h.ad_len, pt.len());
            }
        }
        true
    })
}

/// fuzz_peek_header body: random bytes -> structural inspectors.
pub fn run_peek_header(data: &[u8]) {
    match peek_header(data) {
        Ok(h) => {
            assert!(data.len() >= HEADER_BYTES);
            assert_eq!(h.variant, VARIANT_OSTRAKON_SEAL, "accepted bad variant");
            assert!(
                h.suite == SUITE_MLKEM1024_AESGCM
                    || h.suite == SUITE_MLKEM1024_CHACHA
                    || h.suite == SUITE_HYBRID_X25519_MLKEM1024_AESGCM,
                "accepted unallocated suite 0x{:02x}",
                h.suite
            );
            assert!(h.kem_ct_len as usize <= MAX_KEM_CT_LEN, "kem_ct_len over cap");
            assert!(h.ad_len as usize <= MAX_AD_LEN, "ad_len over cap");
            if let Ok(ad) = peek_ad(data) {
                assert_eq!(ad.len(), h.ad_len as usize, "peek_ad length != header ad_len");
                assert!(
                    HEADER_BYTES + h.kem_ct_len as usize + ad.len() <= data.len(),
                    "peek_ad read past envelope end"
                );
            }
        }
        Err(_) => {
            assert!(!validate(data), "validate accepted what peek_header rejected");
            assert!(peek_ad(data).is_err(), "peek_ad accepted what peek_header rejected");
        }
    }
}

#[cfg(test)]
mod smoke {
    use super::*;

    /// xorshift64* — deterministic, dependency-free PRNG for the smoke loop.
    /// (Test-input generation only; production randomness is OS-CSPRNG-only
    /// per the umbrella security invariants.)
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn fill(&mut self, buf: &mut [u8]) {
            for chunk in buf.chunks_mut(8) {
                let v = self.next().to_le_bytes();
                chunk.copy_from_slice(&v[..chunk.len()]);
            }
        }
    }

    /// Generates the i-th smoke input: random length (biased short, up to
    /// 4 KiB), random bytes, and every 4th input gets a plausible header
    /// (variant/suite valid, in-cap lengths) to reach deeper paths.
    fn smoke_input(rng: &mut Rng, i: usize) -> Vec<u8> {
        let len = match rng.next() % 4 {
            0 => (rng.next() % 24) as usize,                       // sub-header
            1 => HEADER_BYTES + (rng.next() % 64) as usize,        // header + small body
            2 => (rng.next() % 512) as usize,                      // mid
            _ => (rng.next() % 4096) as usize,                     // large
        };
        let mut buf = vec![0u8; len];
        rng.fill(&mut buf);
        if i % 4 == 0 && len >= HEADER_BYTES {
            buf[6] = VARIANT_OSTRAKON_SEAL;
            buf[7] = SUITE_MLKEM1024_AESGCM;
            let kem_ct_len = (rng.next() % (MAX_KEM_CT_LEN as u64 + 1)) as u16;
            buf[10..12].copy_from_slice(&kem_ct_len.to_be_bytes());
            let ad_len = (rng.next() % (MAX_AD_LEN as u64 + 1)) as u32;
            buf[12..16].copy_from_slice(&ad_len.to_be_bytes());
        }
        buf
    }

    #[test]
    fn smoke_run_decrypt_10k_random_inputs() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for i in 0..10_000 {
            run_decrypt(&smoke_input(&mut rng, i));
        }
    }

    /// Value of `"key": "..."` inside one JSON record chunk (test-only, flat
    /// string fields; avoids a JSON-parser dependency in the fuzz crate).
    fn json_str<'a>(chunk: &'a str, key: &str) -> Option<&'a str> {
        let pat = format!("\"{key}\": \"");
        let start = chunk.find(&pat)? + pat.len();
        let len = chunk[start..].find('"')?;
        Some(&chunk[start..start + len])
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Known-key seed corpus straight from the frozen vectors (same
    /// selection as conformance/scripts/fuzz_seed_corpus.py).
    fn known_key_seeds() -> Vec<(String, Vec<u8>)> {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/vectors/");
        let mut out = Vec::new();
        for file in ["decrypt.json", "ad_binding.json", "hybrid_decrypt.json", "hybrid_ad_binding.json"] {
            let text = std::fs::read_to_string(format!("{dir}{file}")).expect("read vectors");
            for chunk in text.split("\"name\": ").skip(1) {
                let (Some(seed), Some(env)) =
                    (json_str(chunk, "private_key_seed_hex"), json_str(chunk, "envelope_hex"))
                else {
                    continue;
                };
                if env.len() / 2 > 8192 {
                    continue;
                }
                let seed = unhex(seed);
                let ctrl = if seed.len() == HYBRID_SEED_BYTES { CTRL_HYBRID } else { 0 };
                let mut input = vec![ctrl];
                input.extend_from_slice(&seed);
                input.extend_from_slice(&unhex(env));
                out.push((format!("{file}/{}", &chunk[1..chunk[1..].find('"').unwrap() + 1]), input));
            }
        }
        assert!(!out.is_empty(), "no known-key seeds");
        out
    }

    /// The seeds reach a successful decrypt for every suite, and the
    /// mismatched AD modes never decrypt.
    #[test]
    fn known_key_seeds_reach_successful_decrypt() {
        let mut ok = std::collections::BTreeMap::<u8, usize>::new();
        for (name, input) in known_key_seeds() {
            let seed_len = if input[0] & CTRL_HYBRID != 0 { HYBRID_SEED_BYTES } else { MLKEM1024_SEED_BYTES };
            let suite = input[1 + seed_len + 7];
            if run_decrypt_known_key(&input) {
                *ok.entry(suite).or_default() += 1;
            }
            for mode in [2u8, 3] {
                let mut m = input.clone();
                m[0] |= mode << 1;
                assert!(!run_decrypt_known_key(&m), "{name}: AD mode {mode} decrypted");
            }
        }
        for suite in [SUITE_MLKEM1024_AESGCM, SUITE_MLKEM1024_CHACHA, SUITE_HYBRID_X25519_MLKEM1024_AESGCM] {
            assert!(ok.get(&suite).copied().unwrap_or(0) > 0, "no seed decrypts under suite 0x{suite:02x}");
        }
    }

    /// Stable stand-in for a cargo-fuzz run: byte-flip / truncate / ctrl
    /// mutations of the known-key seeds through the harness.
    #[test]
    fn smoke_run_decrypt_known_key_mutations() {
        let seeds = known_key_seeds();
        let mut rng = Rng(0xA076_1D64_78BD_642F);
        for i in 0..2_000 {
            let mut input = seeds[i % seeds.len()].1.clone();
            match rng.next() % 4 {
                0 => {
                    let at = (rng.next() as usize) % input.len();
                    input[at] ^= 1 << (rng.next() % 8);
                }
                1 => {
                    let keep = (rng.next() as usize) % input.len();
                    input.truncate(keep);
                }
                2 => input[0] = rng.next() as u8,
                _ => {}
            }
            run_decrypt_known_key(&input);
        }
    }

    #[test]
    fn smoke_run_peek_header_10k_random_inputs() {
        let mut rng = Rng(0xD1B5_4A32_D192_ED03);
        for i in 0..10_000 {
            run_peek_header(&smoke_input(&mut rng, i));
        }
    }
}
