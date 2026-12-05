// SPDX-License-Identifier: Apache-2.0

//! libFuzzer target: random bytes -> OstrakonHash decoders (binary + both
//! text forms). Must never panic (TESS-00016 / TP-096).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    ostrakon_hash_fuzz::run_decode(data);
});
