// SPDX-License-Identifier: Apache-2.0

//! Key identifier helper (TSEAL-00058, remediation T6.4). Whitepaper §8
//! "Routing by key identifier"; mirrors `key_id()` in
//! python/ostrakon_seal.py. Not a wire change: v1 envelopes carry no
//! recipient field.

use sha2::{Digest, Sha384};

use crate::{Error, PublicKey, check_suite};

/// Length of a key identifier (SHA-384 output).
pub const KEY_ID_BYTES: usize = 48;
/// Length of the routing hint: the first 8 bytes of the key identifier,
/// placed at the start of the associated data.
pub const KEY_ID_HINT_BYTES: usize = 8;

/// Domain-separation label of the key identifier. Pinned by
/// conformance/vectors/key_id.json; frozen from TSEAL-00058 on.
const KEY_ID_LABEL: &[u8] = b"ostrakon key id v1";

/// Returns the 48-byte key identifier of a recipient public key:
///
/// `key_id = SHA-384("ostrakon key id v1" || suite (1 byte) || public_key)`
///
/// The public key is the full encoding (1568 B for suites 0x01/0x02, 1600 B
/// for hybrid 0x06), so the same ML-KEM-1024 key under two suites has two
/// identifiers. The key id is public data.
///
/// Routing recipe: the sender puts `key_id(pub)[..KEY_ID_HINT_BYTES]` at the
/// start of the associated data; the recipient reads it back with
/// [`crate::peek_ad`], selects the private key without trial decryption, then
/// calls [`crate::decrypt`] with the full AD. The hint is unauthenticated
/// until decryption succeeds, and a static hint links every envelope sealed
/// to that key to one recipient: do not use it where recipient unlinkability
/// matters.
pub fn key_id(public_key: &PublicKey) -> Result<[u8; KEY_ID_BYTES], Error> {
    check_suite(public_key.suite)?;
    let mut h = Sha384::new();
    h.update(KEY_ID_LABEL);
    h.update([public_key.suite]);
    h.update(public_key.to_bytes());
    let mut out = [0u8; KEY_ID_BYTES];
    out.copy_from_slice(&h.finalize());
    Ok(out)
}
