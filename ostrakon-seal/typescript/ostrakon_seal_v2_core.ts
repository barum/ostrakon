// SPDX-License-Identifier: Apache-2.0

/**
 * OstrakonSeal v2 DRAFT — internal primitive layer of the TypeScript port
 * (TSEAL-00095, remediation V2.13).
 *
 * NOT part of the public API. Like clock.ts this file is not in the
 * package's "exports" map; ostrakon_seal_v2.ts re-exports the error classes
 * and the constants, and the unit suite imports the primitives below by path
 * to check them against Wycheproof (hpke_mlkem1024_decrypt,
 * c2sp_chunked_encryption_aes_256_gcm).
 *
 * Nothing here takes caller-supplied randomness: the HPKE sealing function
 * draws its ML-KEM encapsulation randomness inside @noble/post-quantum
 * (crypto.getRandomValues, the OS CSPRNG) and there is no derandomised
 * variant, so no import path can fix the KEM randomness, file key or salt
 * (the TSEAL-00063 rule).
 *
 * Primitives (SPEC-v2.md 3.3), all from the four already-pinned @noble
 * packages, no new dependency:
 *   - ML-KEM-1024           @noble/post-quantum 0.7.1 (ml_kem1024)
 *   - ML-DSA-87             @noble/post-quantum 0.7.1 (ml_dsa87; used by ostrakon_seal_v2.ts)
 *   - SHA-384/512, HMAC     @noble/hashes 2.4.0
 *   - AES-256-GCM           @noble/ciphers 2.4.0
 *   - P-384                 @noble/curves 2.4.0 (profile 0x02, TSEAL-00115)
 *   - SHAKE-256, SHA3-256   @noble/hashes 2.4.0 (MLKEM1024-P384 seed expansion and combiner)
 *
 * HKDF-Expand is written here over HMAC rather than taken from
 * @noble/hashes/hkdf: the v2 schedule expands 32-byte file keys under
 * SHA-512 (RFC 5869 permits it; cryptography, Go and RustCrypto accept it),
 * and @noble's expand() refuses a PRK shorter than HashLen.
 *
 * NOT verified constant-time: pure JavaScript makes no timing guarantee and
 * @noble/post-quantum says so itself (../docs/side-channel-disclaimer.md).
 * Secret-derived values are nevertheless compared with ctEqual().
 */

import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { gcm } from "@noble/ciphers/aes.js";
import { sha384, sha512 } from "@noble/hashes/sha2.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha3_256, shake256 } from "@noble/hashes/sha3.js";
import { p384 } from "@noble/curves/nist.js";

// ---------------------------------------------------------------------------
// Constants (SPEC-v2.md sections 3, 4, 16, 17)
// ---------------------------------------------------------------------------

export const VARIANT = 0x06 as const;
export const PROFILE_MLKEM1024 = 0x01 as const;       // KEM 0x0042, KDF 0x0002, AEAD 0x0002
export const PROFILE_MLKEM1024_P384 = 0x02 as const;  // KEM 0x0051 MLKEM1024-P384, KDF 0x0002, AEAD 0x0002 (TSEAL-00115)

export const FLAG_SIGNED = 0x0001 as const;
export const FLAG_ANONYMOUS = 0x0002 as const;
export const FLAG_PADDED = 0x0004 as const;
export const RESERVED_FLAGS = 0xffff & ~(FLAG_SIGNED | FLAG_ANONYMOUS | FLAG_PADDED);

export const FIXED_LEN = 16 as const;
export const PREFIX_LEN = 14 as const;
export const TAG_LEN = 4 as const;
export const HPKE_CT_LEN = 48 as const;
export const HEADER_MAC_LEN = 64 as const;
export const FILE_KEY_LEN = 32 as const;

export const SALT_LEN = 24 as const;
export const COMMITMENT_LEN = 32 as const;
export const CHUNK_SIZE = 16 * 1024;
export const AEAD_TAG_LEN = 16 as const;
export const SEALED_CHUNK = CHUNK_SIZE + AEAD_TAG_LEN;

export const MAX_AD_LEN = 65_536 as const;
export const MAX_RECIPIENTS = 1_024 as const;
/** c2sp.org/chunked-encryption chunk limit (2^38); also this port's limit. */
export const MAX_CHUNKS = 2 ** 38;
/** Largest payload plaintext P in bytes, (2^38 - 1) * 16 384 < 2^53 (SPEC-v2.md 10 step 1, 16). */
export const MAX_PAYLOAD_PLAINTEXT = (MAX_CHUNKS - 1) * CHUNK_SIZE;
/** Tagged-mode opener bound (SPEC-v2.md 6.5): at most this many tag-matching
 * stanzas are attempted per identity; a constant of the format (TSEAL-00102). */
export const MAX_TAGGED_CANDIDATES = 4 as const;

export const KEY_ID_LEN = 48 as const;
export const KEY_ID_ALG_ML_DSA_87 = 0x81 as const;
export const MLDSA87_SEED_LEN = 32 as const;
export const MLDSA87_PK_LEN = 2_592 as const;
export const MLDSA87_SIG_LEN = 4_627 as const;

export const TRAILER_FIXED_LEN = KEY_ID_LEN + 2 + MLDSA87_SIG_LEN;                 // 4 677
export const TRAILER_MIN_LEN = TRAILER_FIXED_LEN + KEY_ID_LEN;                      // 4 725
export const TRAILER_MAX_LEN = TRAILER_FIXED_LEN + KEY_ID_LEN * MAX_RECIPIENTS;     // 53 829

export const MLKEM1024_PK_LEN = 1_568 as const;
export const MLKEM1024_SEED_LEN = 64 as const;
export const MLKEM1024_CT_LEN = 1_568 as const;
export const P384_POINT_LEN = 97 as const;

/** Per-profile sizes (SPEC-v2.md 3.2). */
export interface ProfileSizes {
    readonly npk: number;
    readonly nenc: number;
    readonly stanzaLen: number;
}
export const PROFILES: ReadonlyMap<number, ProfileSizes> = new Map([
    [PROFILE_MLKEM1024, { npk: 1_568, nenc: 1_568, stanzaLen: TAG_LEN + 1_568 + HPKE_CT_LEN }],
    [PROFILE_MLKEM1024_P384, { npk: 1_665, nenc: 1_665, stanzaLen: TAG_LEN + 1_665 + HPKE_CT_LEN }],
]);

// Labels (SPEC-v2.md 17). New v2 labels; none is a frozen v1 "pqcrypt v1" tag.
const te = new TextEncoder();
export const KEY_ID_LABEL = te.encode("ostrakon key id v1");
export const WRAP_INFO = te.encode("ostrakon-seal v2 wrap\x00");
export const TAG_INFO = te.encode("ostrakon-seal v2 tag");
export const HEADER_INFO = te.encode("ostrakon-seal v2 header");
export const CTX_LABEL = te.encode("ostrakon-seal v2 ctx\x00");
export const SIG_LABEL = te.encode("ostrakon-seal v2 sig\x00");
export const EPOCH_LABEL = te.encode("ostrakon-seal v2 epoch\x00");
// c2sp.org/chunked-encryption@v1 key-derivation prefix for Cobblestone-256.
const C2SP_INFO = te.encode("c2sp.org/chunked-encryption@v1+AEAD_AES_256_GCM\x00");
const HPKE_V1 = te.encode("HPKE-v1");

// ---------------------------------------------------------------------------
// Errors (SPEC-v2.md 15). Precedence: InvalidFormat -> BadKey ->
// NoMatchingRecipient -> CustodyError -> DecryptionError -> SignerError.
// ---------------------------------------------------------------------------

/** Base class of every OstrakonSeal v2 error. */
export class SealV2Error extends Error {
    constructor(message: string) {
        super(message);
        this.name = "SealV2Error";
    }
}
/** Header structure or limits; unknown profile; invalid sealing arguments. */
export class InvalidFormat extends SealV2Error {
    constructor(message: string) {
        super(message);
        this.name = "InvalidFormat";
    }
}
/** No identity of the envelope's profile; on sealing, a wrong-profile,
 * malformed or duplicate recipient key; an invalid, expired or unpinned
 * epoch bundle. */
export class BadKey extends SealV2Error {
    constructor(message: string) {
        super(message);
        this.name = "BadKey";
    }
}
/** Tagged envelope: no stanza tag matches any identity (public data only). */
export class NoMatchingRecipient extends SealV2Error {
    constructor() {
        super("no stanza tag matches any identity");
        this.name = "NoMatchingRecipient";
    }
}
/** Every authentication failure. One class, one message: the message never
 * names the failing check. */
export class DecryptionError extends SealV2Error {
    constructor() {
        super("envelope failed authentication");
        this.name = "DecryptionError";
    }
}
/** Signed-envelope failure after the payload authenticated, or
 * requireSigner unmet. */
export class SignerError extends SealV2Error {
    constructor(message: string) {
        super(message);
        this.name = "SignerError";
    }
}
/** A feature this port does not implement. Since TSEAL-00115 (profile
 * 0x02) nothing in the v2 API throws it; kept exported so callers that
 * catch it keep compiling. Not one of the SPEC-v2 classes. */
export class Unsupported extends SealV2Error {
    constructor(what: string) {
        super(`not implemented in the TypeScript port: ${what}`);
        this.name = "Unsupported";
    }
}

// ---------------------------------------------------------------------------
// Seal-time clock for epoch recipients (SPEC-v2.md 10 step 1, TSEAL-00102)
// ---------------------------------------------------------------------------

let epochNowOverride: bigint | null = null;

/** Current Unix time in seconds, read by seal / rewrap to re-check an epoch
 * recipient's NOT_BEFORE <= now < NOT_AFTER. Always the real clock, except
 * under setEpochNowForTesting(). */
export function epochNowUnix(): bigint {
    return epochNowOverride ?? BigInt(Math.floor(Date.now() / 1000));
}

/** TEST SEAM ONLY (TESS-00062): this module is internal and outside the
 * package "exports" map, like clock.ts, so no consumer can reach it. Pass
 * null to restore the real clock. */
export function setEpochNowForTesting(now: bigint | number | null): void {
    epochNowOverride = now === null ? null : BigInt(now);
}

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

/** A detached plain Uint8Array copy. Not `.slice()`: on a Node Buffer that
 * returns a view sharing the caller's memory. */
export function copyBytes(b: Uint8Array): Uint8Array {
    return new Uint8Array(b);
}

export function concat(...parts: Uint8Array[]): Uint8Array {
    let n = 0;
    for (const p of parts) n += p.length;
    const out = new Uint8Array(n);
    let o = 0;
    for (const p of parts) {
        out.set(p, o);
        o += p.length;
    }
    return out;
}

/** Big-endian unsigned integer of `len` bytes (len <= 8; value < 2^53 or a bigint). */
export function beBytes(value: number | bigint, len: number): Uint8Array {
    let v = BigInt(value);
    const out = new Uint8Array(len);
    for (let i = len - 1; i >= 0; i--) {
        out[i] = Number(v & 0xffn);
        v >>= 8n;
    }
    return out;
}

export function beNumber(b: Uint8Array): number {
    let v = 0;
    for (const x of b) v = v * 256 + x;
    return v;
}

export function beBigint(b: Uint8Array): bigint {
    let v = 0n;
    for (const x of b) v = (v << 8n) | BigInt(x);
    return v;
}

/** Equality whose running time depends only on the lengths. */
export function ctEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
    return d === 0;
}

/** Plain (variable-time) equality for public data. */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
}

export function compareBytes(a: Uint8Array, b: Uint8Array): number {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
    return a.length - b.length;
}

export function wipe(...bufs: (Uint8Array | null | undefined)[]): void {
    for (const b of bufs) if (b) b.fill(0);
}

// True iff every 12-bit little-endian coefficient packed in `b` (FIPS 203
// ByteEncode_12) is < q = 3329: the FIPS 203 section 7.2 encapsulation-key
// check, done here explicitly as in the v1 TypeScript port (TSEAL-00076).
export function canonical12(b: Uint8Array): boolean {
    let bad = 0;
    for (let i = 0; i + 2 < b.length; i += 3) {
        const c0 = b[i]! | ((b[i + 1]! & 0x0f) << 8);
        const c1 = (b[i + 1]! >> 4) | (b[i + 2]! << 4);
        bad |= (c0 >= 3329 ? 1 : 0) | (c1 >= 3329 ? 1 : 0);
    }
    return bad === 0;
}

// ---------------------------------------------------------------------------
// HKDF over HMAC (RFC 5869)
// ---------------------------------------------------------------------------

type Hash = typeof sha384 | typeof sha512;

export function hkdfExtract(hash: Hash, salt: Uint8Array, ikm: Uint8Array): Uint8Array {
    // An empty salt is HMAC with an empty key, which equals RFC 5869's
    // HashLen zero bytes (HMAC zero-pads the key to the block size).
    return hmac(hash, salt, ikm);
}

export function hkdfExpand(hash: Hash, prk: Uint8Array, info: Uint8Array, length: number): Uint8Array {
    const hl = hash.outputLen;
    if (length > 255 * hl) throw new Error("HKDF-Expand length too large");
    const out = new Uint8Array(length);
    let t = new Uint8Array(0);
    let o = 0;
    for (let i = 1; o < length; i++) {
        t = hmac(hash, prk, concat(t, info, Uint8Array.of(i)));
        const n = Math.min(hl, length - o);
        out.set(t.subarray(0, n), o);
        o += n;
    }
    wipe(t);
    return out;
}

// ---------------------------------------------------------------------------
// HPKE (RFC 9180), base mode, single-shot, profile 0x01:
// KEM 0x0042 ML-KEM-1024 (draft-ietf-hpke-pq), KDF 0x0002 HKDF-SHA384,
// AEAD 0x0002 AES-256-GCM. For ML-KEM the HPKE KEM is ML-KEM itself: `enc`
// is the ML-KEM ciphertext and the KEM shared secret is the ML-KEM shared
// secret, with no ExtractAndExpand step. Only sequence 0 is used, so the AEAD
// nonce is base_nonce.
// ---------------------------------------------------------------------------

function suiteId(kemId: number): Uint8Array {
    return concat(te.encode("HPKE"), beBytes(kemId, 2), beBytes(0x0002, 2), beBytes(0x0002, 2));
}
const SUITE_ID_0042 = suiteId(0x0042);

function labeledExtract(sid: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array): Uint8Array {
    return hkdfExtract(sha384, salt, concat(HPKE_V1, sid, te.encode(label), ikm));
}

function labeledExpand(sid: Uint8Array, prk: Uint8Array, label: string, info: Uint8Array, n: number): Uint8Array {
    return hkdfExpand(sha384, prk, concat(beBytes(n, 2), HPKE_V1, sid, te.encode(label), info), n);
}

/** RFC 9180 section 5.1 KeySchedule, mode_base, empty PSK: (key, base_nonce). */
function keySchedule(sid: Uint8Array, sharedSecret: Uint8Array, info: Uint8Array): { key: Uint8Array; nonce: Uint8Array } {
    const ctx = concat(
        Uint8Array.of(0x00),
        labeledExtract(sid, new Uint8Array(0), "psk_id_hash", new Uint8Array(0)),
        labeledExtract(sid, new Uint8Array(0), "info_hash", info),
    );
    const secret = labeledExtract(sid, sharedSecret, "secret", new Uint8Array(0));
    const key = labeledExpand(sid, secret, "key", ctx, 32);
    const nonce = labeledExpand(sid, secret, "base_nonce", ctx, 12);
    wipe(secret);
    return { key, nonce };
}

/** HPKE SealBase(pkR, info, aad = "", pt) for KEM 0x0042. ML-KEM
 * encapsulation randomness comes from @noble/post-quantum's randomBytes
 * (crypto.getRandomValues, the OS CSPRNG). Returns enc || ct. The public key
 * must already have passed the FIPS 203 check. */
export function hpkeSealBase(pk: Uint8Array, info: Uint8Array, pt: Uint8Array): Uint8Array {
    const { cipherText, sharedSecret } = ml_kem1024.encapsulate(pk);
    const { key, nonce } = keySchedule(SUITE_ID_0042, sharedSecret, info);
    wipe(sharedSecret);
    const ct = gcm(key, nonce).encrypt(pt);
    wipe(key);
    return concat(cipherText, ct);
}

/** HPKE OpenBase(enc, skR, info, aad, ct) for KEM 0x0042; `sk` is the
 * expanded ML-KEM-1024 decapsulation key. null for every failure (wrong
 * enc length, AEAD tag). The KEM step never fails for a well-formed
 * ciphertext (FIPS 203 implicit rejection). */
export function hpkeOpenBase(sk: Uint8Array, enc: Uint8Array, info: Uint8Array, aad: Uint8Array, ct: Uint8Array): Uint8Array | null {
    if (enc.length !== MLKEM1024_CT_LEN || ct.length < AEAD_TAG_LEN) return null;
    const ss = ml_kem1024.decapsulate(enc, sk);
    return openWithSecret(SUITE_ID_0042, ss, info, aad, ct);
}

/** KeyScheduleR + Open at sequence 0; wipes `ss`. null if the tag fails. */
function openWithSecret(sid: Uint8Array, ss: Uint8Array, info: Uint8Array, aad: Uint8Array, ct: Uint8Array): Uint8Array | null {
    const { key, nonce } = keySchedule(sid, ss, info);
    wipe(ss);
    try {
        return gcm(key, nonce, aad).decrypt(ct);
    } catch {
        return null;
    } finally {
        wipe(key, nonce);
    }
}

// ---------------------------------------------------------------------------
// HPKE KEM 0x0051 MLKEM1024-P384 (draft-ietf-hpke-pq-05, profile 0x02,
// TSEAL-00115), composed from the already-pinned primitives: ML-KEM-1024
// from @noble/post-quantum, P-384 from @noble/curves, SHAKE-256 and SHA3-256
// from @noble/hashes. Exactly as Go's crypto/hpke (pq.go), the Python
// reference (_mlkem1024_p384_from_seed, _open_stanza_with_custodian) and Rust:
//   - public key  = ek_PQ (1 568) || ek_T (97, SEC 1 uncompressed P-384);
//   - enc         = ct_PQ (1 568) || ct_T (97, the ephemeral P-384 point);
//   - private key = the 32-byte seed; SHAKE-256(seed) gives the 64-byte
//     ML-KEM-1024 seed d || z, then 48-byte big-endian P-384 scalar
//     candidates from the same stream until one is in [1, n-1] (see below
//     for how this differs from the draft);
//   - ss_T        = the 48-byte x-coordinate of the P-384 shared point;
//   - ss          = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384").
// Scalar candidates: the draft (draft-ietf-hpke-pq-05 with the generic and
// concrete hybrid-KEM drafts) fixes the SHAKE-256 output at 64 + 48 = 112
// bytes, so P-384 gets ONE 48-byte candidate and RandomScalar fails if it is
// rejected. Go, Python, Rust and this port keep reading candidates from the
// stream instead; that differs from the draft only for seeds whose first
// candidate is 0 or >= n (about 2^-194 of them), where the draft has no key.
// Matching Go is the deliberate choice, so every OstrakonSeal port derives
// the same key from every seed.
// @noble/post-quantum's own ml_kem1024_p384 (hybrid.js) follows the draft
// literally (one candidate, throws if rejected); it gives the same bytes for
// every other seed (checked by test_ostrakon_seal_v2.ts against the draft
// vector and random seeds), but it would disagree with Go on those seeds and
// it re-expands the seed on every decapsulation. Hence this composition.
// ---------------------------------------------------------------------------

export const MLKEM1024_P384_SEED_LEN = 32 as const;
export const P384_SCALAR_LEN = 48 as const;
const P384_SS_LEN = 48;
const SUITE_ID_0051 = suiteId(0x0051);
const HYBRID_LABEL = te.encode("MLKEM1024-P384");   // draft-ietf-hpke-pq combiner label
const P384_ORDER: bigint = p384.Point.Fn.ORDER;

/** The expanded MLKEM1024-P384 private key (in memory only). */
export interface Mlkem1024P384Key {
    readonly dkPQ: Uint8Array;     // expanded ML-KEM-1024 decapsulation key
    readonly skT: Uint8Array;      // 48-byte P-384 scalar
    readonly publicKey: Uint8Array; // ek_PQ || ek_T, 1 665 bytes
}

/** Expand a 32-byte MLKEM1024-P384 seed (draft-ietf-hpke-pq, as Go's
 * crypto/hpke NewPrivateKey). Throws RangeError on a wrong length. */
export function mlkem1024P384FromSeed(seed: Uint8Array): Mlkem1024P384Key {
    if (seed.length !== MLKEM1024_P384_SEED_LEN) throw new RangeError("MLKEM1024-P384 seed must be 32 bytes");
    const xof = shake256.create({});
    xof.update(seed);
    const seedPQ = xof.xof(MLKEM1024_SEED_LEN);
    const { publicKey: ekPQ, secretKey: dkPQ } = ml_kem1024.keygen(seedPQ);
    wipe(seedPQ);
    const skT = p384ScalarFromStream((n) => xof.xof(n));
    xof.destroy();
    const ekT = p384.getPublicKey(skT, false);
    return { dkPQ, skT, publicKey: concat(ekPQ, ekT) };
}

/** The first 48-byte big-endian candidate read from `read` that is a valid
 * P-384 private scalar (1 <= k < n); rejected candidates are wiped. Same
 * rule as Go's P-384 NewPrivateKey loop in crypto/hpke and the Python
 * reference's _p384_scalar_from_stream. A candidate is out of range with
 * probability about 2^-194; exported so the unit suite can drive the loop. */
export function p384ScalarFromStream(read: (n: number) => Uint8Array): Uint8Array {
    for (;;) {
        const cand = read(P384_SCALAR_LEN);
        const k = beBigint(cand);
        if (k > 0n && k < P384_ORDER) return cand;
        wipe(cand);
    }
}

/** Whether `point` is a 97-byte SEC 1 uncompressed point on P-384 (not the
 * identity). The I2 check of SPEC-v2.md 11 step 4, from public bytes only. */
export function validP384Point(point: Uint8Array): boolean {
    if (point.length !== P384_POINT_LEN || point[0] !== 0x04) return false;
    try {
        // fromBytes checks the point is on the curve. The identity has no
        // 97-byte uncompressed encoding, so is0() cannot be true here; it is
        // kept as defence in depth (cheap, and independent of how a future
        // @noble/curves decodes).
        return !p384.Point.fromBytes(point).is0();
    } catch {
        return false;
    }
}

let mlkemDecapsulateObserver: (() => void) | null = null;

/** TEST SEAM ONLY (TESS-00062), like setEpochNowForTesting: this module is
 * internal and outside the package "exports" map. `f` is called, with no
 * arguments, right before the ML-KEM-1024 decapsulation of a profile 0x02
 * HPKE_ENC, so a test can prove the P-384 point check (issue I2) runs first.
 * It observes only; it cannot change a result. Pass null to remove it. */
export function onMlkemDecapsulateForTesting(f: (() => void) | null): void {
    mlkemDecapsulateObserver = f;
}

function p384X(sk: Uint8Array, point: Uint8Array): Uint8Array {
    const full = p384.getSharedSecret(sk, point, true);   // 0x02/0x03 || x; validates the point
    const x = full.slice(1);
    wipe(full);
    return x;
}

function hybridCombine(ssPQ: Uint8Array, ssT: Uint8Array, ctT: Uint8Array, ekT: Uint8Array): Uint8Array {
    const h = sha3_256.create();
    h.update(ssPQ).update(ssT).update(ctT).update(ekT).update(HYBRID_LABEL);
    return h.digest();
}

/** HPKE SealBase for KEM 0x0051. The public key must already have passed
 * the FIPS 203 and P-384 point checks. ML-KEM encapsulation randomness and
 * the ephemeral P-384 scalar come from @noble's randomBytes
 * (crypto.getRandomValues, the OS CSPRNG). Returns enc || ct. */
export function hpkeSealBaseP384(pk: Uint8Array, info: Uint8Array, pt: Uint8Array): Uint8Array {
    const { enc, ss } = mlkem1024P384Encap(pk);
    const { key, nonce } = keySchedule(SUITE_ID_0051, ss, info);
    wipe(ss);
    const ct = gcm(key, nonce).encrypt(pt);
    wipe(key, nonce);
    return concat(enc, ct);
}

/** MLKEM1024-P384 Encap(pk): enc = ct_PQ || ct_T and the 32-byte shared
 * secret. Randomness from @noble's randomBytes (OS CSPRNG) only; there is
 * no derandomised variant (TSEAL-00063). */
export function mlkem1024P384Encap(pk: Uint8Array): { enc: Uint8Array; ss: Uint8Array } {
    const ekPQ = pk.subarray(0, MLKEM1024_PK_LEN), ekT = pk.subarray(MLKEM1024_PK_LEN);
    const { cipherText: ctPQ, sharedSecret: ssPQ } = ml_kem1024.encapsulate(ekPQ);
    const eph = p384.utils.randomSecretKey();
    let ssT: Uint8Array;
    try {
        ssT = p384X(eph, ekT);
    } catch (e) {
        wipe(eph, ssPQ);
        throw e;
    }
    const ctT = p384.getPublicKey(eph, false);
    wipe(eph);
    const ss = hybridCombine(ssPQ, ssT, ctT, ekT);
    wipe(ssPQ, ssT);
    return { enc: concat(ctPQ, ctT), ss };
}

/** MLKEM1024-P384 Decap(enc, sk): the 32-byte shared secret, or null for a
 * wrong-length enc or an invalid P-384 point (checked from public bytes
 * before the ML-KEM step, issue I2). */
export function mlkem1024P384Decap(sk: Mlkem1024P384Key, enc: Uint8Array): Uint8Array | null {
    if (enc.length !== MLKEM1024_CT_LEN + P384_POINT_LEN) return null;
    const ctPQ = enc.subarray(0, MLKEM1024_CT_LEN), ctT = enc.subarray(MLKEM1024_CT_LEN);
    if (!validP384Point(ctT)) return null;            // I2: before any KEM step
    mlkemDecapsulateObserver?.();
    const ssPQ = ml_kem1024.decapsulate(ctPQ, sk.dkPQ);
    let ssT: Uint8Array;
    try {
        ssT = p384X(sk.skT, ctT);
    } catch {
        wipe(ssPQ);
        return null;
    }
    if (ssT.length !== P384_SS_LEN) {
        wipe(ssPQ, ssT);
        return null;
    }
    const ss = hybridCombine(ssPQ, ssT, ctT, sk.publicKey.subarray(MLKEM1024_PK_LEN));
    wipe(ssPQ, ssT);
    return ss;
}

/** HPKE OpenBase for KEM 0x0051. null for every failure: wrong enc length,
 * an invalid P-384 point (checked before any KEM step, issue I2), AEAD tag. */
export function hpkeOpenBaseP384(sk: Mlkem1024P384Key, enc: Uint8Array, info: Uint8Array, aad: Uint8Array, ct: Uint8Array): Uint8Array | null {
    if (ct.length < AEAD_TAG_LEN) return null;
    const ss = mlkem1024P384Decap(sk, enc);
    if (ss === null) return null;
    return openWithSecret(SUITE_ID_0051, ss, info, aad, ct);
}

// ---------------------------------------------------------------------------
// Stanza tag, header MAC, payload context (SPEC-v2.md 6.2, 7, 8)
// ---------------------------------------------------------------------------

/** TAG = HKDF-SHA-384(salt = SHA-384(pkR), ikm = HPKE_ENC, info = "ostrakon-seal v2 tag", L = 4). */
export function stanzaTag(pkBytes: Uint8Array, enc: Uint8Array): Uint8Array {
    const prk = hkdfExtract(sha384, sha384(pkBytes), enc);
    return hkdfExpand(sha384, prk, TAG_INFO, TAG_LEN);
}

/** K_hdr = HKDF-Expand-SHA-512(file_key, label, 64);
 * HEADER_MAC = HMAC-SHA-512(K_hdr, FIXED || stanzas || AD). */
export function headerMac(fileKey: Uint8Array, fixed: Uint8Array, stanzas: readonly Uint8Array[], ad: Uint8Array): Uint8Array {
    const kHdr = hkdfExpand(sha512, fileKey, HEADER_INFO, HEADER_MAC_LEN);
    const m = hmac.create(sha512, kHdr);
    m.update(fixed);
    for (const s of stanzas) m.update(s);
    m.update(ad);
    wipe(kHdr);
    return m.digest();
}

/** context = SHA-512("ostrakon-seal v2 ctx\0" || PREFIX || AD). */
export function payloadContext(prefix: Uint8Array, ad: Uint8Array): Uint8Array {
    return sha512(concat(CTX_LABEL, prefix, ad));
}

// ---------------------------------------------------------------------------
// c2sp.org/chunked-encryption@v1, Cobblestone-256 (SPEC-v2.md 8)
// ---------------------------------------------------------------------------

export interface CobblestoneKeys {
    key: Uint8Array;
    baseNonce: Uint8Array;
    commitment: Uint8Array;
}

/** key(32) || base_nonce(12) || commitment(32) = HKDF-Expand-SHA-512(input_key,
 * "c2sp.org/chunked-encryption@v1+AEAD_AES_256_GCM\0" || salt || context, 76). */
export function cobblestoneKeys(inputKey: Uint8Array, salt: Uint8Array, context: Uint8Array): CobblestoneKeys {
    if (inputKey.length !== FILE_KEY_LEN) throw new DecryptionError();
    const okm = hkdfExpand(sha512, inputKey, concat(C2SP_INFO, salt, context), 32 + 12 + COMMITMENT_LEN);
    // Detached copies (Uint8Array.prototype.slice copies), then the OKM is
    // wiped so the payload key exists only in `key` (TSEAL-00102, B13).
    const out = { key: okm.slice(0, 32), baseNonce: okm.slice(32, 44), commitment: okm.slice(44) };
    wipe(okm);
    return out;
}

/** Wipes the secret parts of a key set (best effort; JavaScript may have copied them). */
export function wipeKeys(k: CobblestoneKeys | null): void {
    if (k !== null) wipe(k.key, k.baseNonce);
}

/** base_nonce XOR I2OSP(i, 12). */
export function chunkNonce(base: Uint8Array, i: number): Uint8Array {
    const n = base.slice();
    const hi = Math.floor(i / 2 ** 32);
    const lo = i >>> 0;
    const be = [hi >>> 24, hi >>> 16, hi >>> 8, hi, lo >>> 24, lo >>> 16, lo >>> 8, lo];
    for (let k = 0; k < 8; k++) n[4 + k] = n[4 + k]! ^ (be[k]! & 0xff);
    return n;
}

/** Verifies and decrypts sealed chunk `i` (nonce = base XOR i); any failure
 * is DecryptionError. Shared by ChunkOpener and random access (TSEAL-00105). */
export function openChunk(key: Uint8Array, baseNonce: Uint8Array, i: number, sealed: Uint8Array): Uint8Array {
    try {
        return gcm(key, chunkNonce(baseNonce, i)).decrypt(sealed);
    } catch {
        throw new DecryptionError();
    }
}

/** FIFO of byte chunks; take() copies out exactly n bytes. */
export class ByteQueue {
    private parts: Uint8Array[] = [];
    private head = 0; // offset into parts[0]
    length = 0;

    push(b: Uint8Array): void {
        if (b.length === 0) return;
        this.parts.push(b);
        this.length += b.length;
    }

    take(n: number): Uint8Array {
        if (n > this.length) throw new RangeError("ByteQueue underflow");
        const out = new Uint8Array(n);
        let o = 0;
        while (o < n) {
            const p = this.parts[0]!;
            const avail = p.length - this.head;
            const k = Math.min(avail, n - o);
            out.set(p.subarray(this.head, this.head + k), o);
            o += k;
            this.head += k;
            if (this.head === p.length) {
                this.parts.shift();
                this.head = 0;
            }
        }
        this.length -= n;
        return out;
    }

    takeAll(): Uint8Array {
        return this.take(this.length);
    }
}

/** Constant-memory chunk writer: full chunks are emitted as they fill;
 * finish() emits the final chunk, shorter than CHUNK_SIZE and possibly empty. */
export class ChunkWriter {
    private readonly buf = new Uint8Array(CHUNK_SIZE);
    private fill = 0;
    private i = 0;

    constructor(private readonly key: Uint8Array, private readonly base: Uint8Array) {}

    private emit(chunk: Uint8Array, out: Uint8Array[]): void {
        if (this.i >= MAX_CHUNKS) {
            wipe(this.buf, this.key);
            throw new InvalidFormat("payload exceeds 2^38 chunks");
        }
        out.push(gcm(this.key, chunkNonce(this.base, this.i)).encrypt(chunk));
        this.i++;
    }

    write(data: Uint8Array, out: Uint8Array[]): void {
        let off = 0;
        while (off < data.length) {
            const k = Math.min(CHUNK_SIZE - this.fill, data.length - off);
            this.buf.set(data.subarray(off, off + k), this.fill);
            this.fill += k;
            off += k;
            if (this.fill === CHUNK_SIZE) {
                this.emit(this.buf, out);
                this.fill = 0;
            }
        }
    }

    finish(out: Uint8Array[]): void {
        this.emit(this.buf.subarray(0, this.fill), out);
        this.fill = 0;
        wipe(this.buf, this.key);
    }
}

/** Push-based Cobblestone-256 opener. Every failure is DecryptionError. The
 * commitment is compared before any chunk is decrypted; a chunk's plaintext
 * reaches the sink only after its tag verified. A full-size sealed chunk is
 * never the final one, so it is opened as soon as it is complete. The short
 * final chunk is opened only by end(), which the caller invokes after its
 * source reported end of input, so the end-of-input check of SPEC-v2.md 11
 * step 8 always precedes the release of the final chunk's plaintext: bytes
 * after the final chunk become part of it and fail its tag (TSEAL-00102, B3).
 *
 * Key material (the input key copy, the payload key and base nonce) is wiped
 * on every exit: success, every DecryptionError, a throwing sink, and
 * abort() for a caller that gives up early (TSEAL-00102, B13). After any
 * failure the opener is spent. */
export class ChunkOpener {
    private readonly q = new ByteQueue();
    private keys: CobblestoneKeys | null = null;
    private i = 0;
    private readonly inputKey: Uint8Array;
    private done = false;

    constructor(
        inputKey: Uint8Array,
        private readonly context: Uint8Array,
        private readonly sink: (pt: Uint8Array) => void,
    ) {
        this.inputKey = new Uint8Array(inputKey);
    }

    /** Wipes every key this opener holds and spends it. */
    abort(): void {
        this.done = true;
        wipe(this.inputKey);
        wipeKeys(this.keys);
    }

    private guarded(f: () => void): void {
        if (this.done) throw new DecryptionError();
        try {
            f();
        } catch (e) {
            this.abort();
            throw e;
        }
    }

    push(data: Uint8Array): void {
        this.guarded(() => {
            this.q.push(data);
            if (this.keys === null) {
                if (this.q.length < SALT_LEN + COMMITMENT_LEN) return;
                const head = this.q.take(SALT_LEN + COMMITMENT_LEN);
                const keys = cobblestoneKeys(this.inputKey, head.subarray(0, SALT_LEN), this.context);
                wipe(this.inputKey);
                this.keys = keys;
                if (!ctEqual(head.subarray(SALT_LEN), keys.commitment)) throw new DecryptionError();
            }
            while (this.q.length >= SEALED_CHUNK) this.open(this.q.take(SEALED_CHUNK));
        });
    }

    private open(sealed: Uint8Array): void {
        if (this.i >= MAX_CHUNKS) throw new DecryptionError();
        const pt = openChunk(this.keys!.key, this.keys!.baseNonce, this.i, sealed);
        this.i++;
        this.sink(pt);
    }

    /** Call only after the source reported end of input. */
    end(): void {
        this.guarded(() => {
            if (this.keys === null) throw new DecryptionError();       // short SALT || COMMITMENT
            const last = this.q.takeAll();
            if (last.length < AEAD_TAG_LEN) throw new DecryptionError(); // missing or truncated final chunk
            this.open(last);
            this.abort();                                              // success: wipe, spend
        });
    }
}
