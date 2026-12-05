// SPDX-License-Identifier: Apache-2.0

//! Random-access opening (SPEC-v2.md 11, "Random access"; TSEAL-00099).
//! Mirrors `open_random_access` / `RandomAccessReader` in
//! `../../python/ostrakon_seal_v2.py` and `OpenRandomAccess` in
//! `../../go/v2/random_access.go`.

use std::io::{Read, Seek, SeekFrom};

use aes_gcm::{Aes256Gcm, aead::{Aead, Payload}};
use zeroize::Zeroize;

use super::{
    AEAD_TAG_LEN, CHUNK_SIZE, COMMITMENT_LEN, Error, FLAG_PADDED, FLAG_SIGNED, Identity, KEY_ID_LEN, MAX_CHUNKS,
    MAX_RECIPIENTS, MLDSA87_SIG_LEN, SALT_LEN, SEALED_CHUNK, TRAILER_FIXED_LEN, TRAILER_MIN_LEN, aes, chunk_nonce,
    cobblestone_keys, ct_eq, invalid, open_header, padme, payload_context, read_up_to,
};

/// The most bytes one [`RandomAccessReader::read_at`] call may request
/// (16 MiB; TSEAL-00102, review B12): a larger `len` is refused with
/// `InvalidFormat` before any chunk is read (the reader stays usable), so one
/// call never allocates more than this.
pub const MAX_RANDOM_ACCESS_READ: usize = 1 << 24;

/// Options of [`open_random_access`]. There is deliberately no
/// `trusted_signers`, `require_signer` or `recipient_kid`: a random-access
/// reader cannot honour them (SPEC-v2.md 11).
pub struct RandomAccessOptions {
    /// `max_anonymous_stanzas` (SPEC-v2.md 6.3), as
    /// [`super::OpenOptions::max_anonymous_stanzas`]: default 1 024 (the
    /// format maximum), `0` refuses every anonymous envelope.
    pub max_anonymous_stanzas: usize,
}

impl Default for RandomAccessOptions {
    fn default() -> Self { Self { max_anonymous_stanzas: MAX_RECIPIENTS } }
}

/// A message opened for random access (SPEC-v2.md 11, "Random access").
///
/// [`open_random_access`] has already run opening steps 1-7 (header MAC,
/// AD, payload commitment), verified the final chunk (which fixes the
/// payload length) and located the message `M` inside the payload plaintext
/// (padding prefix, signer trailer length). [`RandomAccessReader::read_at`]
/// verifies and decrypts only the chunks a byte range touches.
///
/// What it does NOT check, by design: the signer trailer (no signature, no
/// recipient binding, no kid order; no signer is reported and
/// [`RandomAccessReader::signed`] only says the flag is set: use
/// [`super::open_stream`], [`super::open`] or [`super::open_file`] for sender
/// authentication or forwarding detection), and padding bytes in chunks it
/// never decrypts. After a failed read the reader is spent: every later read
/// returns `DecryptionError`, and the caller must treat the envelope as
/// invalid. Bytes already returned came from chunks whose tags verified.
pub struct RandomAccessReader<R: Read + Seek> {
    src: R,
    aead: Aes256Gcm,
    base: [u8; 12],
    chunks_start: u64,
    n_chunks: u64,
    final_len: usize,
    pad_start: Option<u64>,
    msg_start: u64,
    msg_len: u64,
    failed: bool,
    profile: u8,
    flags: u16,
    ts_ms: u64,
    ad: Vec<u8>,
    nrecip: usize,
    recipient_kid: [u8; KEY_ID_LEN],
}

impl<R: Read + Seek> Drop for RandomAccessReader<R> {
    fn drop(&mut self) {
        // The AES key schedule is wiped by aes-gcm's `zeroize` feature.
        self.base.zeroize();
    }
}

/// Whether chunk `i`'s plaintext bytes at payload offsets >= `pad_start` are
/// all zero.
fn padding_zero(pt: &[u8], i: u64, pad_start: u64) -> bool {
    let base = i * CHUNK_SIZE as u64;
    let lo = pad_start.saturating_sub(base).min(pt.len() as u64) as usize;
    pt[lo..].iter().all(|&b| b == 0)
}

impl<R: Read + Seek> RandomAccessReader<R> {
    /// The envelope's profile (authenticated by the header MAC).
    pub fn profile(&self) -> u8 { self.profile }
    /// FLAGS (authenticated by the header MAC).
    pub fn flags(&self) -> u16 { self.flags }
    /// TS as the sender wrote it; not a trusted time.
    pub fn ts_ms(&self) -> u64 { self.ts_ms }
    /// The envelope's AD (equal to the expected AD).
    pub fn ad(&self) -> &[u8] { &self.ad }
    /// NRECIP.
    pub fn nrecip(&self) -> usize { self.nrecip }
    /// The recipient kid of the identity that opened the stanza
    /// ([`Identity::recipient_kid`]). Informational: no recipient binding is
    /// checked on this path.
    pub fn recipient_kid(&self) -> [u8; KEY_ID_LEN] { self.recipient_kid }
    /// `len(M)`: padding prefix, padding and signer trailer excluded.
    pub fn message_length(&self) -> u64 { self.msg_len }
    /// FLAGS.SIGNED only; the signature is never verified here.
    pub fn signed(&self) -> bool { self.flags & FLAG_SIGNED != 0 }

    /// Verifies and decrypts chunk `i`; padding bytes in it must be zero once
    /// the padding start is known.
    fn chunk(&mut self, i: u64) -> Result<Vec<u8>, Error> {
        let n = if i == self.n_chunks - 1 { self.final_len } else { SEALED_CHUNK };
        self.src.seek(SeekFrom::Start(self.chunks_start + i * SEALED_CHUNK as u64)).map_err(Error::Io)?;
        let buf = read_up_to(&mut self.src, n)?;
        if buf.len() != n {
            return Err(Error::DecryptionError); // the source shrank since it was opened
        }
        let mut pt = self.aead.decrypt(&chunk_nonce(&self.base, i), Payload { msg: &buf, aad: b"" })
            .map_err(|_| Error::DecryptionError)?;
        if let Some(ps) = self.pad_start
            && !padding_zero(&pt, i, ps)
        {
            pt.zeroize();
            return Err(Error::DecryptionError);
        }
        Ok(pt)
    }

    /// Payload plaintext bytes `[start, end)`, every touched chunk verified.
    /// Callers keep `end - start` at most [`MAX_RANDOM_ACCESS_READ`].
    fn read_p(&mut self, start: u64, end: u64) -> Result<Vec<u8>, Error> {
        // No truncating `as usize` (32-bit targets): every length is checked.
        let cap = usize::try_from(end.saturating_sub(start)).map_err(|_| invalid("range too large"))?;
        let mut out = Vec::with_capacity(cap);
        if start >= end {
            return Ok(out);
        }
        let cs = CHUNK_SIZE as u64;
        for i in start / cs..=(end - 1) / cs {
            let mut pt = self.chunk(i)?;
            let base = i * cs;
            // Both bounds are within this chunk (< CHUNK_SIZE), so they fit.
            let lo = usize::try_from(start.saturating_sub(base).min(pt.len() as u64)).map_err(|_| invalid("range"))?;
            let hi = usize::try_from((end - base).min(pt.len() as u64)).map_err(|_| invalid("range"))?;
            out.extend_from_slice(&pt[lo..hi]);
            pt.zeroize();
        }
        Ok(out)
    }

    /// Message bytes `[offset, offset + len)`, clamped to the end of the
    /// message (an offset at or past the end returns an empty vector).
    /// `len` above [`MAX_RANDOM_ACCESS_READ`] is `InvalidFormat`, refused
    /// before any chunk is read; it does not spend the reader.
    pub fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, Error> {
        if self.failed {
            return Err(Error::DecryptionError);
        }
        if len > MAX_RANDOM_ACCESS_READ {
            return Err(invalid(format!("read_at length above the {MAX_RANDOM_ACCESS_READ}-byte cap")));
        }
        let len = len as u64;
        let start = offset.min(self.msg_len);
        let end = offset.saturating_add(len).min(self.msg_len);
        let r = self.read_p(self.msg_start + start, self.msg_start + end);
        if matches!(r, Err(Error::DecryptionError)) {
            self.failed = true;
        }
        r
    }
}

/// Opens the envelope in `src` (starting at offset 0, its end found by
/// seeking) for random access (SPEC-v2.md 11, "Random access"). `src` must
/// stay unchanged while the reader is used.
///
/// Before returning it runs opening steps 1-7 (structure, stanza, header
/// MAC, AD, payload commitment), verifies the final chunk at the position
/// the envelope length gives (which fixes the payload length and rejects
/// truncation and extension), and locates the message: with FLAGS.PADDED the
/// length prefix in chunk 0 and the Padmé length rule; with FLAGS.SIGNED the
/// trailer's recipient count, read from the end of the body so the message
/// length excludes the trailer (a malformed count is `SignerError`). The
/// signature itself is NOT verified and no signer is reported.
///
/// Errors: as [`super::open_stream`] steps 1-8 (`InvalidFormat`, `BadKey`,
/// `NoMatchingRecipient`, `DecryptionError`), plus `SignerError` for a
/// malformed trailer length.
pub fn open_random_access<R: Read + Seek>(
    mut src: R,
    identities: &[&Identity],
    expected_ad: &[u8],
    opts: &RandomAccessOptions,
) -> Result<RandomAccessReader<R>, Error> {
    let total = src.seek(SeekFrom::End(0)).map_err(Error::Io)?;
    src.seek(SeekFrom::Start(0)).map_err(Error::Io)?;
    let (h, mut file_key, who) = open_header(&mut src, identities, opts.max_anonymous_stanzas)?; // steps 1-5
    // Step 6: lengths are public; bytes compared in constant time.
    if !ct_eq(&h.ad, expected_ad) {
        file_key.zeroize();
        return Err(Error::DecryptionError);
    }
    let head = read_up_to(&mut src, SALT_LEN + COMMITMENT_LEN)?; // step 7
    if head.len() != SALT_LEN + COMMITMENT_LEN {
        file_key.zeroize();
        return Err(Error::DecryptionError);
    }
    let keys = cobblestone_keys(&file_key, &head[..SALT_LEN], &payload_context(h.prefix(), &h.ad));
    file_key.zeroize();
    if !ct_eq(&head[SALT_LEN..], &keys.commitment) {
        return Err(Error::DecryptionError);
    }
    let chunks_start = (h.length() + SALT_LEN + COMMITMENT_LEN) as u64;
    let c_len = total.checked_sub(chunks_start).ok_or(Error::DecryptionError)?;
    let full = c_len / SEALED_CHUNK as u64;
    let final_len = (c_len % SEALED_CHUNK as u64) as usize;
    if final_len < AEAD_TAG_LEN || full >= MAX_CHUNKS {
        // No valid final chunk: empty chunk area, a cut at a chunk boundary,
        // or a cut inside the final tag.
        return Err(Error::DecryptionError);
    }
    let p_len = full * CHUNK_SIZE as u64 + (final_len - AEAD_TAG_LEN) as u64;
    let mut r = RandomAccessReader {
        src, aead: aes(&keys.key), base: keys.base_nonce, chunks_start, n_chunks: full + 1, final_len,
        pad_start: None, msg_start: 0, msg_len: 0, failed: false,
        profile: h.profile, flags: h.flags, ts_ms: h.ts_ms, ad: h.ad.clone(), nrecip: h.nrecip,
        recipient_kid: identities[who].recipient_kid(),
    };
    drop(keys);
    let mut final_pt = r.chunk(full)?; // the final chunk, first
    let (mut body_start, mut body_len) = (0u64, p_len);
    if h.flags & FLAG_PADDED != 0 {
        let res = (|| {
            if p_len < 8 {
                return Err(Error::DecryptionError);
            }
            let mut first = if full == 0 { final_pt.clone() } else { r.chunk(0)? };
            let mut b = [0u8; 8];
            b.copy_from_slice(&first[..8]);
            let blen = u64::from_be_bytes(b);
            let ok = blen <= p_len - 8 && padme(8 + blen) == Some(p_len)
                && padding_zero(&first, 0, 8 + blen) && padding_zero(&final_pt, full, 8 + blen);
            first.zeroize();
            if ok { Ok(blen) } else { Err(Error::DecryptionError) }
        })();
        final_pt.zeroize();
        let blen = res?;
        body_start = 8;
        body_len = blen;
        r.pad_start = Some(8 + blen);
    }
    final_pt.zeroize();
    let mut msg_len = body_len;
    if h.flags & FLAG_SIGNED != 0 {
        if body_len < TRAILER_MIN_LEN as u64 {
            return Err(Error::SignerError("signer trailer too short".into()));
        }
        let n_at = body_start + body_len - MLDSA87_SIG_LEN as u64 - 2;
        let nb = r.read_p(n_at, n_at + 2)?;
        let n = u16::from_be_bytes([nb[0], nb[1]]) as usize;
        if !(1..=MAX_RECIPIENTS).contains(&n) {
            return Err(Error::SignerError("signer trailer recipient count outside 1..1 024".into()));
        }
        let tlen = (TRAILER_FIXED_LEN + KEY_ID_LEN * n) as u64;
        if body_len < tlen {
            return Err(Error::SignerError("signer trailer too short".into()));
        }
        msg_len = body_len - tlen;
    }
    r.msg_start = body_start;
    r.msg_len = msg_len;
    Ok(r)
}
