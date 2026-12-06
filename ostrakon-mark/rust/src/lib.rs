// SPDX-License-Identifier: Apache-2.0

//! OstrakonMark — keyed forensic mark (variant byte `0x05`), spec v0.2. Experimental, pre-1.0.
//!
//! A decoded or scored mark MUST NOT be used as the basis of an accusation: the accusation policy
//! (SPEC §5.5) is suspended until the Phase 4 exit (T4.11), and a [`Score`] with
//! `accusable == true` is not an accusation.
//!
//! v0.2 in one paragraph: each session is allocated a 40-bit code, a keyed permutation of a
//! per-asset allocation index (MODE `0x01` KMAC256 Feistel, MODE `0x02` FF1-AES-256). The code seeds
//! a per-session KMAC256 pattern (profile MS40, `0x06`) that chooses variant A or B of every
//! segment. A leaked copy is attributed only by scoring a fixed candidate set against the observed
//! segments, with the false-match bound `min(1, N · P[Bin(L_cov, 1/2) ≥ j])` over distinct
//! segments (SPEC §5.3). There is no keyless direct decode, no channel word, no check tag and no
//! whitening. The 16-byte [`Record`] is `ATAG(6) ‖ VARIANT ‖ PROFILE ‖ MODE ‖ EPOCH(2) ‖ CODE(5)`.
//!
//! Normative text: `ostrakon-mark/SPEC.md` (v0.2); `SPEC §` references point there. The Python
//! reference (`ostrakon-mark/python/ostrakon_mark.py`) generates every conformance vector; this
//! crate decodes them byte-identically. The v0 codec is gone (SPEC §11).

#![forbid(unsafe_code)]

mod big;
mod bound;
mod error;
mod ff1;
pub mod kmac;
mod mark;
mod profile;
mod record;

pub use bound::{
    Bound, MAX_L_COV, accusation_threshold, false_match_fraction, false_match_probability,
};
pub use error::MarkError;
pub use ff1::Ff1;
pub use mark::{
    AssetKey, BINDING_LEN, CODE_BITS, FEISTEL_ROUNDS, MAX_BLOCK, MAX_CODE, MIN_KEY_LEN, Mark,
    PATTERN_BLOCK_BITS, PATTERN_BLOCK_BYTES, Score, observation_set, subkey,
};
pub use profile::{Profile, PrpMode, context};
pub use record::{
    RECORD_B32_LEN, RECORD_B64_LEN, RECORD_LEN, Record, VARIANT_MARK, asset_tag, from_text,
    mark_for_record, to_text,
};
