// SPDX-License-Identifier: Apache-2.0

//! libFuzzer target: random bytes -> OstrakonID decoders (binary + both text
//! forms). Must never panic (TESS-00016 / TP-096).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    ostrakon_id_fuzz::run_decode(data);
});
