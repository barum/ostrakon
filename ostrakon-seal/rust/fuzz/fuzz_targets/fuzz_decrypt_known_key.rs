// SPDX-License-Identifier: Apache-2.0

//! libFuzzer target: `ctrl || seed || envelope` -> ostrakon_seal::decrypt
//! under the key the input carries (TSEAL-00060). Seeded from the frozen
//! conformance records, so successful 0x01/0x02/0x06 decrypts and the AD
//! comparison are reachable. Input layout: see
//! `ostrakon_seal_fuzz::run_decrypt_known_key`.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    ostrakon_seal_fuzz::run_decrypt_known_key(data);
});
