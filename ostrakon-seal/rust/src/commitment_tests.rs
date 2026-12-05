// SPDX-License-Identifier: Apache-2.0

//! `commitment.json` through the library's own commitment code (TSEAL-00067,
//! remediation T7.2, finding `harness-seal-scripts-11`).
//!
//! The Rust conformance runner recomputes HMAC-SHA3-256 itself for the
//! `utc_commit` op, so `commitment.json` used to test the runner, not this
//! crate: `utc_commit` could return zeros and the file stayed green. This
//! `cfg(test)` module feeds every record to the private `utc_commit`, the
//! function `encrypt` and `decrypt` call. No public API is added.

use super::*;

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../conformance/vectors/commitment.json");

fn unhex(r: &serde_json::Value, k: &str) -> Vec<u8> {
    hex::decode(r[k].as_str().unwrap_or_else(|| panic!("missing {k}"))).expect("hex")
}

#[test]
fn commitment_json_through_library() {
    let recs: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(VECTORS).expect("commitment.json")).expect("json");
    assert!(recs.len() >= 6, "only {} commitment records", recs.len());
    for r in &recs {
        let name = r["name"].as_str().unwrap();
        assert_eq!(r["op"], "utc_commit", "{name}");
        let got = utc_commit(
            &unhex(r, "k_commit_hex"),
            &unhex(r, "header_hex"),
            &unhex(r, "kem_ct_hex"),
            &unhex(r, "ad_hex"),
            &unhex(r, "aead_ct_hex"),
        );
        assert_eq!(got.to_vec(), unhex(r, "expected_commit_hex"), "{name}: utc_commit mismatch");
    }
}
