// SPDX-License-Identifier: Apache-2.0

//! Custom-time benchmarks for the Rust OstrakonSeal reference.
//!
//! Methodology shared by every OstrakonSeal bench harness (TSEAL-00089,
//! `ostrakon-seal/benchmarks/README.md`): fixed warm-up, then 5 trials of a
//! fixed iteration count; each trial records wall-clock time (`Instant`) and
//! CPU time; the row reports the median trial of each:
//!
//! ```text
//! <operation, left 40c> <ops/sec> ops/sec  (<wall ns/op> ns/op wall, <cpu ns/op> ns/op cpu)
//! ```
//!
//! CPU time is the on-CPU time of this (single-threaded) process's main
//! thread from `/proc/self/schedstat`; where that file does not exist (not
//! Linux) the column reads `n/a`. std has no portable CPU clock and the crate
//! forbids `unsafe`, so no libc call is made.
//!
//! The two `part_1MB` rows time the two whole-message passes of a 1 MiB
//! envelope on their own (the AEAD, and the HMAC-SHA3-256 UtC commitment
//! over the ciphertext) with the same pinned crates the library uses, so the
//! 1 MiB cost can be attributed.
//!
//! Run with:
//!     cd ostrakon-seal/rust && cargo run --release --bin ostrakon-seal-bench
//! Capture:
//!     bash ostrakon-seal/benchmarks/capture.sh rust

use std::hint::black_box;
use std::time::Instant;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use hmac::{Hmac, KeyInit as MacKeyInit, Mac};
use sha3::Sha3_256;

use ostrakon_seal::{
    decrypt, encrypt, generate_keypair, peek_header,
    SUITE_MLKEM1024_AESGCM, SUITE_MLKEM1024_CHACHA,
    SUITE_HYBRID_X25519_MLKEM1024_AESGCM,
};

const TRIALS: usize = 5;

/// On-CPU nanoseconds of the main thread (first field of
/// `/proc/self/schedstat`), or `None` where the file is absent.
fn cpu_ns() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/schedstat").ok()?;
    s.split_whitespace().next()?.parse().ok()
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).expect("finite timings"));
    v[v.len() / 2]
}

fn bench<F: FnMut()>(name: &str, n: u64, warmup: u64, mut f: F) {
    for _ in 0..warmup { f(); }
    let mut wall = [0.0f64; TRIALS];
    let mut cpu = [0.0f64; TRIALS];
    let mut have_cpu = true;
    for t in 0..TRIALS {
        let c0 = cpu_ns();
        let t0 = Instant::now();
        for _ in 0..n { f(); }
        wall[t] = t0.elapsed().as_secs_f64();
        match (c0, cpu_ns()) {
            (Some(a), Some(b)) => cpu[t] = (b - a) as f64 * 1e-9,
            _ => have_cpu = false,
        }
    }
    let w = median(&mut wall) / n as f64;
    let cpu_col = if have_cpu {
        format!("{:>10.0}", median(&mut cpu) / n as f64 * 1e9)
    } else {
        format!("{:>10}", "n/a")
    };
    println!("{:<40} {:>12.0} ops/sec  ({:>10.0} ns/op wall, {} ns/op cpu)",
             name, 1.0 / w, w * 1e9, cpu_col);
}

fn main() {
    println!("OstrakonSeal Rust benchmarks (release build; RustCrypto ml-kem 0.3, aes-gcm 0.11, sha3 0.11, hmac 0.13)");
    println!("median of {TRIALS} trials; wall = Instant, cpu = /proc/self/schedstat (n/a off Linux)");
    println!("{:-<70}", "");

    let (priv_k, pub_k) = generate_keypair(SUITE_MLKEM1024_AESGCM).unwrap();
    let pt_1kb = vec![0u8; 1024];
    let pt_1mb = vec![0u8; 1024 * 1024];
    let env_1kb = encrypt(&pt_1kb, &pub_k, SUITE_MLKEM1024_AESGCM, &[], None, 0).unwrap();
    let env_1mb = encrypt(&pt_1mb, &pub_k, SUITE_MLKEM1024_AESGCM, &[], None, 0).unwrap();

    bench("keygen (ML-KEM-1024)", 2_000, 100, || {
        black_box(generate_keypair(SUITE_MLKEM1024_AESGCM).unwrap());
    });
    bench("encrypt_1KB (AES-256-GCM)", 5_000, 200, || {
        black_box(encrypt(&pt_1kb, &pub_k, SUITE_MLKEM1024_AESGCM, &[], None, 0).unwrap());
    });
    bench("decrypt_1KB (AES-256-GCM)", 5_000, 200, || {
        black_box(decrypt(&env_1kb, &priv_k, &[]).unwrap());
    });
    bench("encrypt_1MB (AES-256-GCM)", 200, 20, || {
        black_box(encrypt(&pt_1mb, &pub_k, SUITE_MLKEM1024_AESGCM, &[], None, 0).unwrap());
    });
    bench("decrypt_1MB (AES-256-GCM)", 200, 20, || {
        black_box(decrypt(&env_1mb, &priv_k, &[]).unwrap());
    });

    // The two whole-message passes of the 1 MiB envelope, on their own.
    let part_key = [1u8; 32];
    let part_nonce = [2u8; 12];
    let commit_input = &env_1mb[..env_1mb.len() - 32]; // header || KEM_CT || AD || AEAD_CT
    bench("part_1MB: AES-256-GCM pass only", 200, 20, || {
        let cipher = Aes256Gcm::new_from_slice(&part_key).unwrap();
        let nonce = aes_gcm::Nonce::try_from(&part_nonce[..]).unwrap();
        black_box(cipher.encrypt(&nonce, Payload { msg: &pt_1mb, aad: &[] }).unwrap());
    });
    bench("part_1MB: HMAC-SHA3-256 commit only", 200, 20, || {
        let mut mac = <Hmac<Sha3_256> as MacKeyInit>::new_from_slice(&part_key).unwrap();
        mac.update(commit_input);
        black_box(mac.finalize().into_bytes());
    });

    bench("peek_header", 5_000_000, 1_000, || {
        black_box(peek_header(&env_1kb).unwrap());
    });

    let (priv_c, pub_c) = generate_keypair(SUITE_MLKEM1024_CHACHA).unwrap();
    let env_1kb_c = encrypt(&pt_1kb, &pub_c, SUITE_MLKEM1024_CHACHA, &[], None, 0).unwrap();
    bench("encrypt_1KB (ChaCha20-Poly1305)", 5_000, 200, || {
        black_box(encrypt(&pt_1kb, &pub_c, SUITE_MLKEM1024_CHACHA, &[], None, 0).unwrap());
    });
    bench("decrypt_1KB (ChaCha20-Poly1305)", 5_000, 200, || {
        black_box(decrypt(&env_1kb_c, &priv_c, &[]).unwrap());
    });

    // Hybrid suite 0x06 (X25519 + ML-KEM-1024 + AES-256-GCM + UtC): the
    // ML-KEM baseline plus one X25519 keygen and one DH per envelope.
    let (priv_h, pub_h) = generate_keypair(SUITE_HYBRID_X25519_MLKEM1024_AESGCM).unwrap();
    let env_1kb_h = encrypt(&pt_1kb, &pub_h, SUITE_HYBRID_X25519_MLKEM1024_AESGCM, &[], None, 0).unwrap();
    bench("keygen (hybrid X25519+ML-KEM-1024)", 2_000, 100, || {
        black_box(generate_keypair(SUITE_HYBRID_X25519_MLKEM1024_AESGCM).unwrap());
    });
    bench("encrypt_1KB (hybrid suite 0x06)", 5_000, 200, || {
        black_box(encrypt(&pt_1kb, &pub_h, SUITE_HYBRID_X25519_MLKEM1024_AESGCM, &[], None, 0).unwrap());
    });
    bench("decrypt_1KB (hybrid suite 0x06)", 5_000, 200, || {
        black_box(decrypt(&env_1kb_h, &priv_h, &[]).unwrap());
    });
}
