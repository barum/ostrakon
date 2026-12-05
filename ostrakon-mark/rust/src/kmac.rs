// SPDX-License-Identifier: Apache-2.0

//! KMAC256 and SHAKE256 helpers (NIST SP 800-185 / FIPS 202) built on the `sha3` crate's cSHAKE.

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{CShake256, CShake256Core, Shake256};
use zeroize::Zeroizing;

const RATE: usize = 136;

/// SP 800-185 §2.3.1 left_encode.
pub fn left_encode(x: u64) -> Vec<u8> {
    let be = x.to_be_bytes();
    let skip = be.iter().take(7).take_while(|b| **b == 0).count();
    let mut out = vec![(8 - skip) as u8];
    out.extend_from_slice(&be[skip..]);
    out
}

/// SP 800-185 §2.3.1 right_encode.
pub fn right_encode(x: u64) -> Vec<u8> {
    let be = x.to_be_bytes();
    let skip = be.iter().take(7).take_while(|b| **b == 0).count();
    let mut out = be[skip..].to_vec();
    out.push((8 - skip) as u8);
    out
}

/// SP 800-185 §2.3.2 encode_string.
pub fn encode_string(s: &[u8]) -> Vec<u8> {
    let mut out = left_encode(8 * s.len() as u64);
    out.extend_from_slice(s);
    out
}

/// `bytepad(encode_string(key), RATE)` in one zeroize-on-drop buffer allocated at its final size,
/// so no reallocation leaves an unwiped copy of the key on the heap (`mark-impl-7`).
fn bytepad_key(key: &[u8]) -> Zeroizing<Vec<u8>> {
    let w = left_encode(RATE as u64);
    let k = left_encode(8 * key.len() as u64);
    let total = (w.len() + k.len() + key.len()).div_ceil(RATE) * RATE;
    let mut z = Zeroizing::new(Vec::with_capacity(total));
    z.extend_from_slice(&w);
    z.extend_from_slice(&k);
    z.extend_from_slice(key);
    z.resize(total, 0);
    debug_assert_eq!(z.capacity(), total);
    z
}

/// KMAC256(K, X, L = 8*out.len(), S) written into `out`.
///
/// The key is copied only into a zeroize-on-drop buffer, and the sponge state is wiped on drop
/// (`sha3` feature `zeroize`). Writing into a caller buffer lets derived keys go straight into a
/// `Zeroizing` container with no intermediate heap copy.
pub fn kmac256_into(key: &[u8], data: &[u8], custom: &[u8], out: &mut [u8]) {
    let mut h = CShake256::from_core(CShake256Core::new_with_function_name(b"KMAC", custom));
    h.update(&bytepad_key(key));
    h.update(data);
    h.update(&right_encode(8 * out.len() as u64));
    h.finalize_xof().read(out);
}

/// KMAC256(K, X, L = 8*out_len, S). For tags and other non-secret outputs; derive keys with
/// [`kmac256_into`].
pub fn kmac256(key: &[u8], data: &[u8], out_len: usize, custom: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; out_len];
    kmac256_into(key, data, custom, &mut out);
    out
}

/// SHAKE256(data, out_len).
pub fn shake256(data: &[u8], out_len: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    h.update(data);
    let mut out = vec![0u8; out_len];
    h.finalize_xof().read(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_kmac256_sample4() {
        let key: Vec<u8> = (0x40u8..0x60).collect();
        let out = kmac256(&key, &[0, 1, 2, 3], 64, b"My Tagged Application");
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7\
             f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd"
        );
    }

    #[test]
    fn encodings() {
        assert_eq!(left_encode(0), vec![1, 0]);
        assert_eq!(left_encode(256), vec![2, 1, 0]);
        assert_eq!(right_encode(0), vec![0, 1]);
        assert_eq!(right_encode(512), vec![2, 0, 2]);
    }
}
