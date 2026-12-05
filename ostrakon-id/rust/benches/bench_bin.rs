// SPDX-License-Identifier: Apache-2.0

// Methodology shared by every OstrakonID and OstrakonHash harness
// (../benchmarks/methodology.md): single thread; per row, N/10 warm-up calls,
// then 5 timed trials of N calls on the monotonic wall clock; the row reports
// the median trial. Capture with tools/bench/capture.sh. Built with the
// workspace-root release profile (opt-level 3, lto, codegen-units 1).

use std::time::Instant;
use ostrakon_id::{OstrakonId, StandardGenerator, HlcGenerator};

const TRIALS: usize = 5;

fn bench<F: FnMut()>(name: &str, n: u64, mut f: F) {
    for _ in 0..n / 10 { f(); }
    let mut rates = [0.0f64; TRIALS];
    for rate in rates.iter_mut() {
        let t0 = Instant::now();
        for _ in 0..n { f(); }
        *rate = n as f64 / t0.elapsed().as_secs_f64();
    }
    rates.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let ops = rates[TRIALS / 2];
    println!("  {:<40} {:>14.0} ops/sec  {:>10.1} ns/op", name, ops, 1e9 / ops);
}

fn main() {
    println!("OstrakonID Rust benchmarks (release build, single thread, median of 5 trials)");
    println!("{:-<78}", "");

    // Standard generator (raw, no lock).
    {
        let mut g = StandardGenerator::new();
        bench("Standard generator (raw)", 1_000_000, || {
            std::hint::black_box(g.new_id().unwrap());
        });
    }

    // Standard via thread-local default (locked).
    bench("Standard via OstrakonId::new()", 1_000_000, || {
        std::hint::black_box(OstrakonId::new());
    });

    // HLC raw.
    {
        let mut g = HlcGenerator::new();
        bench("HLC generator (raw)", 1_000_000, || {
            std::hint::black_box(g.new_id(None).unwrap());
        });
    }

    // HLC via thread-local.
    bench("HLC via OstrakonId::new_hlc()", 1_000_000, || {
        std::hint::black_box(OstrakonId::new_hlc(None).unwrap());
    });

    // Encoding.
    let id = OstrakonId::new();
    bench("encode Base64URL", 5_000_000, || {
        std::hint::black_box(id.to_base64url());
    });
    bench("encode Crockford Base32", 5_000_000, || {
        std::hint::black_box(id.to_crockford());
    });

    let s64 = id.to_base64url();
    let s32 = id.to_crockford();
    bench("decode Base64URL", 5_000_000, || {
        std::hint::black_box(OstrakonId::from_base64url(&s64).unwrap());
    });
    bench("decode Crockford Base32", 5_000_000, || {
        std::hint::black_box(OstrakonId::from_crockford(&s32).unwrap());
    });
}
