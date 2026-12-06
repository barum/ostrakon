// SPDX-License-Identifier: Apache-2.0

//! Killer tests for OstrakonSeal v2 canary mutants (TSEAL-00103,
//! `tools/invariants/canaries.toml`): properties no draft vector can express.
//!
//! SPEC-v2.md 11 step 8: after a short (final) chunk, "one more byte read
//! returns nothing" before that chunk's plaintext is released. With an
//! in-memory envelope trailing bytes are always read as part of the final
//! chunk (and fail its tag), so the extra one-byte read only matters for a
//! source whose end of input is not sticky, such as a file still being
//! appended to: it returns `Ok(0)` once and then yields more bytes.
//!
//! TSEAL-00109 adds the random-access path (SPEC-v2.md 11, "Random access"):
//! `open_random_access` must verify the header MAC before it reads any byte
//! past the header. A failing MAC alone does not show that, because the open
//! fails either way; a source that records how far it was read does.

use std::io::{self, Cursor, Read, Seek, SeekFrom};

use ostrakon_seal::v2::{
    self, AEAD_TAG_LEN, COMMITMENT_LEN, Error, Identity, OpenOptions, PROFILE_MLKEM1024, RandomAccessOptions, SALT_LEN,
    SealOptions,
};

const AD: &[u8] = b"canary-killer";
const CHUNK: usize = 16 * 1024;

/// Serves `data`, reports end of input (`Ok(0)`) once, then serves `extra`.
struct GrowingSource {
    data: Vec<u8>,
    pos: usize,
    eof_reported: bool,
    extra: Vec<u8>,
}

impl Read for GrowingSource {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.data.len() {
            let n = buf.len().min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        if !self.eof_reported {
            self.eof_reported = true;
            return Ok(0);
        }
        let n = buf.len().min(self.extra.len());
        buf[..n].copy_from_slice(&self.extra[..n]);
        self.extra.drain(..n);
        Ok(n)
    }
}

fn source(env: &[u8], extra: &[u8]) -> GrowingSource {
    GrowingSource { data: env.to_vec(), pos: 0, eof_reported: false, extra: extra.to_vec() }
}

#[test]
fn data_after_reported_end_of_input_is_decryption_error() {
    let id = Identity::generate(PROFILE_MLKEM1024).unwrap();
    for n in [0usize, 5, CHUNK + 5] {
        let m: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
        let env = v2::seal(&m, &[id.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
        // Control: nothing after the reported end of input opens.
        let mut out = Vec::new();
        v2::open_stream(&mut source(&env, b""), &mut out, &[&id], AD, &OpenOptions::default()).unwrap();
        assert_eq!(out, m, "{n}: control open");
        let mut out = Vec::new();
        let r = v2::open_stream(&mut source(&env, &[0]), &mut out, &[&id], AD, &OpenOptions::default());
        assert!(matches!(r, Err(Error::DecryptionError)), "{n}: byte after reported EOF must be DecryptionError");
        // Nothing of the final chunk is released (full chunks before it may be).
        assert_eq!(out.len(), (n / CHUNK) * CHUNK, "{n}: released bytes");
    }
}

/// A seekable envelope that records the furthest offset ever read.
struct Tracking {
    inner: Cursor<Vec<u8>>,
    max_end: std::rc::Rc<std::cell::Cell<u64>>,
}

impl Read for Tracking {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.max_end.set(self.max_end.get().max(self.inner.position()));
        }
        Ok(n)
    }
}

impl Seek for Tracking {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> { self.inner.seek(to) }
}

fn tracking(env: &[u8]) -> (Tracking, std::rc::Rc<std::cell::Cell<u64>>) {
    let max_end = std::rc::Rc::new(std::cell::Cell::new(0));
    (Tracking { inner: Cursor::new(env.to_vec()), max_end: max_end.clone() }, max_end)
}

#[test]
fn random_access_reads_no_payload_byte_before_the_header_mac() {
    let id = Identity::generate(PROFILE_MLKEM1024).unwrap();
    let m: Vec<u8> = (0..100).map(|i| (i * 7 + 3) as u8).collect(); // one short chunk
    let env = v2::seal(&m, &[id.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    let header_end = (env.len() - (SALT_LEN + COMMITMENT_LEN) - (m.len() + AEAD_TAG_LEN)) as u64;
    // Control: a good open reads the payload.
    let (src, seen) = tracking(&env);
    let mut r = v2::open_random_access(src, &[&id], AD, &RandomAccessOptions::default()).unwrap();
    assert_eq!(r.read_at(0, m.len()).unwrap(), m, "control read");
    assert_eq!(seen.get(), env.len() as u64, "control: the whole envelope is read");
    let mut bad = env.clone();
    bad[header_end as usize - AD.len() - 1] ^= 0x80; // last HEADER_MAC byte (the AD follows it)
    let (src, seen) = tracking(&bad);
    let res = v2::open_random_access(src, &[&id], AD, &RandomAccessOptions::default());
    assert!(matches!(res, Err(Error::DecryptionError)), "MAC flip must be DecryptionError");
    assert!(seen.get() <= header_end, "MAC flip: read up to {}, header ends at {header_end}", seen.get());
}
