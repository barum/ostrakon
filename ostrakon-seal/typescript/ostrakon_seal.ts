// SPDX-License-Identifier: Apache-2.0

/**
 * OstrakonSeal v1 — TypeScript reference implementation.
 *
 * Pure post-quantum encryption envelope: ML-KEM-1024 + AES-256-GCM (or
 * ChaCha20-Poly1305) + a 32-byte UtC commitment tag, with deterministic
 * AEAD nonce derived via HKDF-SHA3-256.
 *
 * Authority order: whitepaper -> python/ostrakon_seal.py -> c/ostrakon_seal.h ->
 * THIS MODULE. Cross-language KAT vectors live under ../conformance/vectors/.
 *
 * An opt-in hybrid suite (0x06, X25519 + ML-KEM-1024, X-Wing-style combiner)
 * is available as a separate suite-byte allocation; suites 0x01/0x02 remain
 * pure post-quantum (TSEAL-00032).
 *
 * Uses Paul Miller's noble libraries:
 *   - @noble/post-quantum for ML-KEM-1024
 *   - @noble/curves for X25519 (hybrid suite 0x06)
 *   - @noble/ciphers for AES-256-GCM and ChaCha20-Poly1305
 *   - @noble/hashes for SHA3-256, SHAKE-256, HMAC-SHA3-256, HKDF-SHA3-256
 *
 * No "Kyber" naming leaks: ml_kem1024 from noble is re-exported as MlKem1024.
 * The hybrid public surface uses "X25519" and "ML-KEM-1024" only — never
 * "Curve25519" or "ECDH".
 */

import { randomBytes } from "node:crypto";
import { nowMs } from "./clock.js";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { gcm } from "@noble/ciphers/aes.js";
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { shake256, sha3_256 } from "@noble/hashes/sha3.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";

export const MLKem1024 = ml_kem1024;

// --- Constants (must match python/ostrakon_seal.py and c/ostrakon_seal.h byte-for-byte)

export const OSTRAKON_SEAL_VARIANT = 0x04 as const;
export const SUITE_MLKEM1024_AESGCM = 0x01 as const;
export const SUITE_MLKEM1024_CHACHA = 0x02 as const;
export const SUITE_HYBRID_X25519_MLKEM1024_AESGCM = 0x06 as const;
export const HEADER_BYTES = 16 as const;
export const MLKEM1024_PK_BYTES = 1568 as const;
export const MLKEM1024_SK_BYTES = 3168 as const;
export const MLKEM1024_CT_BYTES = 1568 as const;
export const MLKEM1024_SS_BYTES = 32 as const;
export const MLKEM1024_SEED_BYTES = 64 as const;
// FIPS 203 expanded decapsulation key: dk_pke (1536) || ek || H(ek) || z.
const MLKEM1024_DK_PKE_BYTES = 1536;
// X25519 sizes (RFC 7748) — all 32 bytes.
export const X25519_PK_BYTES = 32 as const;
export const X25519_SK_BYTES = 32 as const;
export const X25519_SS_BYTES = 32 as const;
// Hybrid sizes (suite 0x06): public key = ML-KEM-1024 pk || X25519 pk;
// private key = ML-KEM-1024 sk || X25519 sk; KEM ciphertext = ML-KEM-1024 ct
// || X25519 ephemeral pk; seed = ML-KEM seed || X25519 scalar.
export const HYBRID_PK_BYTES = (MLKEM1024_PK_BYTES + X25519_PK_BYTES) as 1600; // 1600
export const HYBRID_SK_BYTES = (MLKEM1024_SK_BYTES + X25519_SK_BYTES) as 3200; // 3200
export const HYBRID_CT_BYTES = (MLKEM1024_CT_BYTES + X25519_PK_BYTES) as 1600; // 1600
export const HYBRID_SEED_BYTES = (MLKEM1024_SEED_BYTES + X25519_SK_BYTES) as 96; // 96
export const AEAD_NONCE_BYTES = 12 as const;
export const AEAD_TAG_BYTES = 16 as const;
export const COMMIT_BYTES = 32 as const;
export const MAX_KEM_CT_LEN = 4096 as const;
export const MAX_AD_LEN = 65_536 as const;
export const MAX_PLAINTEXT = 4 * 1024 * 1024 * 1024;
/** Largest timestamp the 48-bit TS field can carry (2^48 - 1). */
export const MAX_TIMESTAMP_MS = 2 ** 48 - 1;
/** Largest value of the 16-bit CTR field. */
export const MAX_COUNTER = 0xffff as const;

const TS_BYTES = 6;
const VARIANT_OFFSET = 6;
const SUITE_OFFSET = 7;
const CTR_OFFSET = 8;
const CTR_BYTES = 2;
const KEM_CT_LEN_OFFSET = 10;
const KEM_CT_LEN_BYTES = 2;
const AD_LEN_OFFSET = 12;
const AD_LEN_BYTES = 4;

// frozen v1 wire tags — not rebrandable names. These domain-separation labels
// are hashed INTO the envelope; changing the literal text breaks every vector.
const SALT_LABEL = new TextEncoder().encode("pqcrypt v1 header");
const INFO_AEAD_KEY = new TextEncoder().encode("pqcrypt v1 aead k");
const INFO_AEAD_NONCE = new TextEncoder().encode("pqcrypt v1 aead n");
const INFO_COMMIT_KEY = new TextEncoder().encode("pqcrypt v1 commit");
// Optional, non-normative timing pad (whitepaper §9, TSEAL-00064).
const INFO_TIMING_PAD = new TextEncoder().encode("pqcrypt v1 timing pad");
// Hybrid combiner label (suite 0x06). frozen v1 wire tag — not a rebrandable
// name. X-Wing-style: hash both shared secrets, both halves of the KEM
// ciphertext, and this fixed protocol label.
const HYBRID_COMBINER_LABEL = new TextEncoder().encode("pqcrypt v1 hybrid combiner");

// --- Suite predicates / size helpers (hybrid-aware)

const ALLOWED_SUITES: readonly number[] = [
    SUITE_MLKEM1024_AESGCM,
    SUITE_MLKEM1024_CHACHA,
    SUITE_HYBRID_X25519_MLKEM1024_AESGCM,
];

function isHybrid(suite: number): boolean {
    return suite === SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
}

function pkSizeFor(suite: number): number {
    return isHybrid(suite) ? HYBRID_PK_BYTES : MLKEM1024_PK_BYTES;
}

function skSeedSizeFor(suite: number): number {
    return isHybrid(suite) ? HYBRID_SEED_BYTES : MLKEM1024_SEED_BYTES;
}

function ctSizeFor(suite: number): number {
    return isHybrid(suite) ? HYBRID_CT_BYTES : MLKEM1024_CT_BYTES;
}

// --- Errors

export class OstrakonSealError extends Error {
    constructor(message: string) {
        super(message);
        this.name = "OstrakonSealError";
    }
}
export class UnknownVariant extends OstrakonSealError {
    constructor(b: number) {
        super(`unknown variant byte 0x${b.toString(16).padStart(2, "0")}`);
        this.name = "UnknownVariant";
    }
}
export class UnknownSuite extends OstrakonSealError {
    constructor(b: number) {
        super(`unknown suite byte 0x${b.toString(16).padStart(2, "0")}`);
        this.name = "UnknownSuite";
    }
}
export class InvalidLength extends OstrakonSealError {
    constructor(message: string) {
        super(message);
        this.name = "InvalidLength";
    }
}
/**
 * Suite/key consistency failure (whitepaper §2, §9 — BAD_KEY).
 *
 * Thrown when encrypt() is given a recipient public key whose suite tag
 * does not match the requested suite, or when decrypt() is given a
 * private key whose suite tag does not match the envelope header's suite.
 * This is a **structural** error, caught before the authentication-class
 * path. It is intentionally distinguishable from DecryptionError (no
 * oracle merge): the check is on the public suite byte, not on
 * secret-correlated bytes.
 */
export class BadKeyError extends OstrakonSealError {
    constructor(message: string) {
        super(message);
        this.name = "BadKeyError";
    }
}
/**
 * The sender clock reading is outside [0, MAX_TIMESTAMP_MS] (for example a
 * pre-1970 clock), or the sender counter is exhausted at the maximum
 * timestamp (TESS-00054, whitepaper §3). Thrown by SenderContext (and the
 * default encrypt() path, which uses a module-level SenderContext) before any
 * KEM or AEAD work; the sender state is left unchanged. Not auth-class: it
 * never arises on the decrypt path. Mirrors Python's ClockRangeError.
 */
export class ClockRangeError extends OstrakonSealError {
    constructor(message: string) {
        super(message);
        this.name = "ClockRangeError";
    }
}
/**
 * Single class for every authentication-class failure: bad AEAD tag,
 * bad UtC commit tag, bad KEM ciphertext, AD mismatch, derived-nonce
 * mismatch. The decrypt path is constant-time across these.
 */
export class DecryptionError extends OstrakonSealError {
    constructor() {
        super("envelope failed authentication");
        this.name = "DecryptionError";
    }
}

// --- Clock: internal module ./clock.ts (TESS-00062); its test override is
// not exported from this entry point.

// --- Runtime argument checks (T9.4, finding seal-ts-java-3)
//
// TypeScript types vanish at runtime: a JavaScript caller (or an `any`) can
// pass a string AD, a number array or `undefined`. Every public entry point
// checks its arguments here so such a call throws instead of being coerced
// (a string AD used to be coerced, non-digit characters to 0, and to match
// other strings of the same length at decrypt, voiding the AD binding). Byte
// arguments must be a Uint8Array (a Node Buffer is one);
// errors are OstrakonSealError subclasses, matching the Python reference.

function requireBytes(name: string, v: unknown): Uint8Array {
    if (!(v instanceof Uint8Array)) {
        throw new OstrakonSealError(`${name} must be a Uint8Array (got ${describe(v)})`);
    }
    return v;
}

// Envelopes that are not bytes are InvalidLength, as in the Python reference.
function requireEnvelope(v: unknown): Uint8Array {
    if (!(v instanceof Uint8Array)) {
        throw new InvalidLength(`envelope must be a Uint8Array (got ${describe(v)})`);
    }
    return v;
}

function requireInteger(name: string, v: unknown): number {
    if (typeof v !== "number" || !Number.isSafeInteger(v)) {
        throw new OstrakonSealError(`${name} must be a safe integer (got ${describe(v)})`);
    }
    return v;
}

function describe(v: unknown): string {
    if (v === null) return "null";
    if (typeof v === "object") return (v as object).constructor?.name ?? "object";
    return typeof v;
}

// --- Suite check

function checkSuite(suite: unknown): asserts suite is number {
    requireInteger("suite", suite);
    if (!ALLOWED_SUITES.includes(suite as number)) {
        throw new UnknownSuite((suite as number) & 0xff);
    }
}

// --- Keys (opaque wrappers)

export interface PublicKey {
    // Suites 0x01/0x02: 1568 B (ML-KEM-1024 pk). Suite 0x06: 1600 B
    // (ML-KEM-1024 pk || X25519 pk).
    bytes: Uint8Array;
    suite: number;
}

// Every PrivateKey this module hands out is registered here with a private
// copy of its key material (TSEAL-00056). decrypt() and privateKeyToBytes()
// use only the registered material and throw BadKeyError for any object not
// minted by generateKeypair[FromSeed]() / privateKeyFromBytes() /
// privateKeyFromExpandedLegacy() -- so a hand-built { seed, bytes, suite }
// object cannot bypass the seed entry or the legacy entry's FIPS 203 checks,
// and nothing a caller does to a key object changes what decrypt() uses.
interface KeyMaterial {
    seed: Uint8Array;
    expanded: Uint8Array;
    suite: number;
}
const issuedKeys = new WeakMap<object, KeyMaterial>();
const MINT: unique symbol = Symbol("ostrakon-seal private key");

/**
 * Opaque private key (T9.4, finding seal-ts-java-9). The object has no own
 * properties: its key material lives in a module-private registry, so
 * `JSON.stringify(priv)` throws, `structuredClone(priv)` or a spread copy
 * gives an object decrypt() refuses, and `util.inspect` / `console.log` /
 * `String(priv)` show only the suite. Only this module creates instances.
 *
 * The seed is the private key (TSEAL-00056) and its only interchange form:
 * 64 bytes (FIPS 203 d || z) for suites 0x01/0x02, 96 bytes
 * (d || z || X25519 scalar) for suite 0x06. Export it with
 * privateKeyToBytes(); import it with privateKeyFromBytes().
 */
export class PrivateKey {
    /** @internal Use generateKeypair() / privateKeyFromBytes(); a direct call throws. */
    constructor(token: typeof MINT, material: KeyMaterial) {
        if (token !== MINT) {
            throw new BadKeyError("PrivateKey is created only by generateKeypair() / privateKeyFromBytes()");
        }
        issuedKeys.set(this, material);
        Object.freeze(this);
    }
    /** Suite this key belongs to. */
    get suite(): number {
        return keyMaterial(this).suite;
    }
    /**
     * A copy of the seed (empty only for a key loaded through
     * privateKeyFromExpandedLegacy()). Prefer privateKeyToBytes(), which
     * refuses a seedless legacy key.
     */
    get seed(): Uint8Array {
        return new Uint8Array(keyMaterial(this).seed);
    }
    /**
     * A copy of the in-memory expanded form (never an interchange form):
     * suites 0x01/0x02 3168 B (FIPS 203), suite 0x06 3200 B (ML-KEM-1024 sk ||
     * X25519 scalar). For inspection only; decrypt() never reads it.
     */
    get bytes(): Uint8Array {
        return new Uint8Array(keyMaterial(this).expanded);
    }
    /** Private keys are not serialisable; export the seed with privateKeyToBytes(). */
    toJSON(): never {
        throw new OstrakonSealError("private keys are not serialisable; export the seed with privateKeyToBytes()");
    }
    toString(): string {
        return `PrivateKey(suite=0x${this.suite.toString(16).padStart(2, "0")}, redacted)`;
    }
    [Symbol.for("nodejs.util.inspect.custom")](): string {
        return this.toString();
    }
}

function issuePrivateKey(seed: Uint8Array, expanded: Uint8Array, suite: number): PrivateKey {
    return new PrivateKey(MINT, { seed: new Uint8Array(seed), expanded: new Uint8Array(expanded), suite });
}

function keyMaterial(priv: unknown): KeyMaterial {
    const m = typeof priv === "object" && priv !== null ? issuedKeys.get(priv) : undefined;
    if (m === undefined) {
        throw new BadKeyError(
            "private key was not created by generateKeypairFromSeed()/privateKeyFromBytes() " +
            "or privateKeyFromExpandedLegacy()"
        );
    }
    return m;
}

export function generateKeypair(suite: number = SUITE_MLKEM1024_AESGCM): { priv: PrivateKey; pub: PublicKey } {
    checkSuite(suite);
    const seed = randomBytes(skSeedSizeFor(suite));
    return generateKeypairFromSeed(seed, suite);
}

export function generateKeypairFromSeed(
    seed: Uint8Array,
    suite: number = SUITE_MLKEM1024_AESGCM
): { priv: PrivateKey; pub: PublicKey } {
    checkSuite(suite);
    requireBytes("seed", seed);
    if (!isHybrid(suite)) {
        // A 3168-byte expanded key is not a seed: BadKey (TSEAL-00056).
        if (seed.length !== MLKEM1024_SEED_BYTES) {
            throw new BadKeyError(`seed must be ${MLKEM1024_SEED_BYTES} bytes`);
        }
        const { secretKey, publicKey } = MLKem1024.keygen(seed);
        return {
            priv: issuePrivateKey(seed, secretKey, suite),
            pub: { bytes: publicKey, suite },
        };
    }
    // Hybrid path: 96-byte seed = ML-KEM seed (64) || X25519 scalar (32).
    if (seed.length !== HYBRID_SEED_BYTES) {
        throw new BadKeyError(
            `hybrid seed must be ${HYBRID_SEED_BYTES} bytes (64 ML-KEM seed || 32 X25519 scalar)`
        );
    }
    const pqSeed = seed.subarray(0, MLKEM1024_SEED_BYTES);
    const xScalar = seed.subarray(MLKEM1024_SEED_BYTES);
    const { secretKey: mlSk, publicKey: mlPk } = MLKem1024.keygen(pqSeed);
    // x25519.getPublicKey clamps the scalar per RFC 7748 (matches the Python
    // `cryptography` reference and the recorded KAT public keys).
    const xPk = x25519.getPublicKey(xScalar);
    return {
        priv: issuePrivateKey(seed, concat(mlSk, xScalar), suite),
        pub: { bytes: concat(mlPk, xPk), suite },
    };
}

/**
 * Import a private key from its interchange form: the seed (64 B for
 * 0x01/0x02, 96 B for 0x06). Any other length -- including an expanded
 * 3168/3200-byte key -- throws BadKeyError; see
 * privateKeyFromExpandedLegacy() for keys issued before TSEAL-00056.
 */
export function privateKeyFromBytes(seed: Uint8Array, suite: number = SUITE_MLKEM1024_AESGCM): PrivateKey {
    return generateKeypairFromSeed(seed, suite).priv;
}

/** Export a private key: returns a copy of its seed (the interchange form). */
export function privateKeyToBytes(priv: PrivateKey): Uint8Array {
    const m = keyMaterial(priv);
    if (m.seed.length !== skSeedSizeFor(m.suite)) {
        throw new BadKeyError("key has no seed (loaded from a legacy expanded key); re-issue it");
    }
    return new Uint8Array(m.seed);
}

/**
 * LEGACY: load an expanded decapsulation key (3168 B for 0x01/0x02; 3200 B =
 * ML-KEM-1024 sk || X25519 scalar for 0x06) issued before TSEAL-00056, only
 * to decrypt envelopes already sealed to it. Enforces the FIPS 203 hash check
 * (SHA3-256(ek) equals the H(ek) stored in the key). The returned key has an
 * empty seed and cannot be exported; re-issue such keys.
 */
export function privateKeyFromExpandedLegacy(sk: Uint8Array, suite: number = SUITE_MLKEM1024_AESGCM): PrivateKey {
    checkSuite(suite);
    requireBytes("sk", sk);
    const want = isHybrid(suite) ? HYBRID_SK_BYTES : MLKEM1024_SK_BYTES;
    if (sk.length !== want) {
        throw new BadKeyError(`expanded key for suite 0x${suite.toString(16).padStart(2, "0")} must be ${want} bytes`);
    }
    const ek = sk.subarray(MLKEM1024_DK_PKE_BYTES, MLKEM1024_DK_PKE_BYTES + MLKEM1024_PK_BYTES);
    const h = sk.subarray(MLKEM1024_DK_PKE_BYTES + MLKEM1024_PK_BYTES, MLKEM1024_DK_PKE_BYTES + MLKEM1024_PK_BYTES + 32);
    if (!ctEq(sha3_256(ek), h)) {
        throw new BadKeyError("expanded key fails the FIPS 203 hash check");
    }
    // Canonical encoding: every 12-bit coefficient of dk_pke and ek is < q
    // (3329), the same keys OpenSSL accepts in the C reference.
    if (!canonical12(sk.subarray(0, MLKEM1024_DK_PKE_BYTES)) || !canonical12(ek.subarray(0, MLKEM1024_DK_PKE_BYTES))) {
        throw new BadKeyError("expanded key is not canonically encoded");
    }
    return issuePrivateKey(new Uint8Array(0), sk, suite);
}

// True iff every 12-bit little-endian coefficient packed in `b` (3 bytes per
// 2 coefficients, FIPS 203 ByteEncode_12) is < q = 3329.
function canonical12(b: Uint8Array): boolean {
    let bad = 0;
    for (let i = 0; i + 2 < b.length; i += 3) {
        const c0 = b[i]! | ((b[i + 1]! & 0x0f) << 8);
        const c1 = (b[i + 1]! >> 4) | (b[i + 2]! << 4);
        bad |= (c0 >= 3329 ? 1 : 0) | (c1 >= 3329 ? 1 : 0);
    }
    return bad === 0;
}

/**
 * Import a recipient public key. Throws BadKeyError (TESS-00053, T9.4) for a
 * wrong length or an ML-KEM-1024 half that is not canonically encoded (a
 * 12-bit coefficient >= q = 3329, the FIPS 203 §7.2 encapsulation-key check).
 * The check is explicit here rather than left to @noble/post-quantum, which
 * did not enforce it in 0.5.4 (finding seal-interop-matrix-3). encrypt()
 * repeats it on every call, since PublicKey is a plain object a caller can
 * build. A low-order X25519 half (suite 0x06) is refused by encrypt(), when
 * the X25519 exchange runs.
 */
export function publicKeyFromBytes(pk: Uint8Array, suite: number = SUITE_MLKEM1024_AESGCM): PublicKey {
    checkSuite(suite);
    requireBytes("pk", pk);
    checkPublicKeyBytes(pk, suite);
    return { bytes: new Uint8Array(pk), suite };
}

function checkPublicKeyBytes(pk: Uint8Array, suite: number): void {
    const expected = pkSizeFor(suite);
    if (pk.length !== expected) {
        throw new BadKeyError(
            `public key for suite 0x${suite.toString(16).padStart(2, "0")} must be ${expected} bytes (got ${pk.length})`
        );
    }
    // ek = ByteEncode_12(t) (1536 B) || rho (32 B); only t is range-checked.
    if (!canonical12(pk.subarray(0, MLKEM1024_DK_PKE_BYTES))) {
        throw new BadKeyError("ML-KEM-1024 public key is not canonically encoded (coefficient >= q)");
    }
}

// --- Header pack/unpack

export interface DecodedHeader {
    timestampMs: number;
    variant: number;
    suite: number;
    counter: number;
    kemCtLen: number;
    adLen: number;
}

function packHeader(out: Uint8Array, tsMs: number, variant: number, suite: number,
                    counter: number, kemCtLen: number, adLen: number): void {
    // 48-bit big-endian timestamp; we use BigInt to avoid >32-bit precision issues.
    const ts = BigInt(tsMs);
    out[0] = Number((ts >> 40n) & 0xffn);
    out[1] = Number((ts >> 32n) & 0xffn);
    out[2] = Number((ts >> 24n) & 0xffn);
    out[3] = Number((ts >> 16n) & 0xffn);
    out[4] = Number((ts >> 8n) & 0xffn);
    out[5] = Number(ts & 0xffn);
    out[6] = variant;
    out[7] = suite;
    out[8] = (counter >>> 8) & 0xff;
    out[9] = counter & 0xff;
    out[10] = (kemCtLen >>> 8) & 0xff;
    out[11] = kemCtLen & 0xff;
    out[12] = (adLen >>> 24) & 0xff;
    out[13] = (adLen >>> 16) & 0xff;
    out[14] = (adLen >>> 8) & 0xff;
    out[15] = adLen & 0xff;
}

function unpackHeader(input: Uint8Array): DecodedHeader {
    const ts =
        (BigInt(input[0]!) << 40n) |
        (BigInt(input[1]!) << 32n) |
        (BigInt(input[2]!) << 24n) |
        (BigInt(input[3]!) << 16n) |
        (BigInt(input[4]!) << 8n) |
        BigInt(input[5]!);
    return {
        timestampMs: Number(ts),
        variant: input[6]!,
        suite: input[7]!,
        counter: (input[8]! << 8) | input[9]!,
        kemCtLen: (input[10]! << 8) | input[11]!,
        adLen:
            (input[12]! * 0x1000000) +
            ((input[13]! << 16) | (input[14]! << 8) | input[15]!),
    };
}

export function peekHeader(env: Uint8Array): DecodedHeader {
    requireEnvelope(env);
    if (env.length < HEADER_BYTES) throw new InvalidLength("envelope shorter than header");
    const h = unpackHeader(env);
    if (h.variant !== OSTRAKON_SEAL_VARIANT) throw new UnknownVariant(h.variant);
    if (!ALLOWED_SUITES.includes(h.suite)) {
        throw new UnknownSuite(h.suite);
    }
    // Pin KEM_CT_LEN to the suite-required KEM-ciphertext size (1568 for the
    // pure ML-KEM-1024 suites 0x01/0x02; 1600 for hybrid 0x06). Accepting any
    // other value would let a fixed-size KEM read run past the envelope buffer
    // (CWE-125, TSEAL-00049). The exact-size check subsumes the MAX_KEM_CT_LEN
    // bound.
    const expectedCt = ctSizeFor(h.suite);
    if (h.kemCtLen !== expectedCt) {
        throw new InvalidLength(
            `kem_ct_len ${h.kemCtLen} != ${expectedCt} required for suite 0x${h.suite.toString(16).padStart(2, "0")}`
        );
    }
    if (h.adLen > MAX_AD_LEN) throw new InvalidLength(`ad_len ${h.adLen}`);
    return h;
}

/**
 * Returns a copy of the cleartext-on-wire associated-data bytes WITHOUT
 * decrypting — the routing-before-decrypt companion to peekHeader()
 * (TSEAL-00047). The canonical use case is the OstrakonID-as-AD pattern:
 * route an envelope by the 41-byte OstrakonID it is bound to, then decrypt.
 *
 * WARNING: the returned bytes are UNAUTHENTICATED until decrypt()
 * succeeds — every byte is attacker-controlled. Use them only for
 * routing/lookup; never act on them as trusted data.
 *
 * Rejects exactly what peekHeader() rejects (unknown variant/suite, bad
 * declared lengths) plus InvalidLength when the declared AD region extends
 * past the envelope (truncated input).
 */
export function peekAd(env: Uint8Array): Uint8Array {
    const h = peekHeader(env);
    const start = HEADER_BYTES + h.kemCtLen;
    const end = start + h.adLen;
    if (env.length < end) throw new InvalidLength("ad region extends past envelope end");
    // A real copy (T9.4, finding seal-ts-java-9): Buffer.prototype.slice
    // returns a view, so env.slice() on a Node Buffer aliased the envelope.
    return new Uint8Array(env.subarray(start, end));
}

export function validate(env: Uint8Array): boolean {
    try {
        const h = peekHeader(env);
        const need = HEADER_BYTES + h.kemCtLen + h.adLen + AEAD_NONCE_BYTES + AEAD_TAG_BYTES + COMMIT_BYTES;
        return env.length >= need;
    } catch {
        return false;
    }
}

export function validateMinTimestamp(env: Uint8Array, minMs: number): boolean {
    requireInteger("minMs", minMs);
    try {
        const h = peekHeader(env);
        return h.timestampMs >= minMs;
    } catch {
        return false;
    }
}

export function envelopeSize(ptLen: number, adLen: number): number {
    return envelopeSizeForSuite(SUITE_MLKEM1024_AESGCM, ptLen, adLen);
}

export function envelopeSizeForSuite(suite: number, ptLen: number, adLen: number): number {
    checkSuite(suite);
    if (requireInteger("ptLen", ptLen) < 0 || ptLen > MAX_PLAINTEXT) throw new InvalidLength(`ptLen ${ptLen}`);
    if (requireInteger("adLen", adLen) < 0 || adLen > MAX_AD_LEN) throw new InvalidLength(`adLen ${adLen}`);
    return HEADER_BYTES + ctSizeFor(suite) + adLen + AEAD_NONCE_BYTES + ptLen + AEAD_TAG_BYTES + COMMIT_BYTES;
}

// --- KDF schedule

function concat(...parts: Uint8Array[]): Uint8Array {
    let n = 0;
    for (const p of parts) n += p.length;
    const out = new Uint8Array(n);
    let off = 0;
    for (const p of parts) {
        out.set(p, off);
        off += p.length;
    }
    return out;
}

interface SessionKeys {
    kAead: Uint8Array;
    nonce: Uint8Array;
    kCommit: Uint8Array;
}

function deriveSessionKeys(headerBytes: Uint8Array, ssMLKEM: Uint8Array): SessionKeys {
    const salt = shake256(concat(SALT_LABEL, headerBytes), { dkLen: 32 });
    const kAead = hkdf(sha3_256, ssMLKEM, salt, INFO_AEAD_KEY, 32);
    const nonce = hkdf(sha3_256, ssMLKEM, salt, INFO_AEAD_NONCE, AEAD_NONCE_BYTES);
    const kCommit = hkdf(sha3_256, ssMLKEM, salt, INFO_COMMIT_KEY, 32);
    return { kAead, nonce, kCommit };
}

// Optional "timing pad" key schedule (whitepaper §9). Non-normative since
// TSEAL-00064: not required, not a timing defence (it adds work to failures
// only), never run on structural failures; changes no output.
function deriveSyntheticKeys(headerBytes: Uint8Array): SessionKeys {
    const saltInput = concat(SALT_LABEL, headerBytes, INFO_TIMING_PAD);
    const salt = shake256(saltInput, { dkLen: 32 });
    const zero = new Uint8Array(32);
    return {
        kAead: hkdf(sha3_256, zero, salt, INFO_AEAD_KEY, 32),
        nonce: hkdf(sha3_256, zero, salt, INFO_AEAD_NONCE, AEAD_NONCE_BYTES),
        kCommit: hkdf(sha3_256, zero, salt, INFO_COMMIT_KEY, 32),
    };
}

// --- AEAD dispatch (suite 0x06 shares AES-256-GCM with suite 0x01)

const AESGCM_SUITES: readonly number[] = [
    SUITE_MLKEM1024_AESGCM,
    SUITE_HYBRID_X25519_MLKEM1024_AESGCM,
];

function aeadEncrypt(suite: number, key: Uint8Array, nonce: Uint8Array, pt: Uint8Array, aad: Uint8Array): Uint8Array {
    if (AESGCM_SUITES.includes(suite)) {
        return gcm(key, nonce, aad).encrypt(pt);
    } else if (suite === SUITE_MLKEM1024_CHACHA) {
        return chacha20poly1305(key, nonce, aad).encrypt(pt);
    }
    throw new UnknownSuite(suite);
}

function aeadDecrypt(suite: number, key: Uint8Array, nonce: Uint8Array, ctTag: Uint8Array, aad: Uint8Array): Uint8Array | null {
    try {
        if (AESGCM_SUITES.includes(suite)) {
            return gcm(key, nonce, aad).decrypt(ctTag);
        } else if (suite === SUITE_MLKEM1024_CHACHA) {
            return chacha20poly1305(key, nonce, aad).decrypt(ctTag);
        }
    } catch {
        return null;
    }
    return null;
}

// --- KEM dispatch (suite-aware Encaps / Decaps)

/**
 * X-Wing-style hybrid combiner (suite 0x06). frozen v1 wire tag — not a
 * rebrandable name. Produces a 32-byte session shared secret from both KEM
 * shared secrets, both halves of the KEM ciphertext, and the fixed protocol
 * label. The byte order is fixed: flipping it breaks the polyglot KAT contract.
 */
function hybridCombine(
    ssMLKEM: Uint8Array,
    xSs: Uint8Array,
    mlKemCt: Uint8Array,
    xEphPk: Uint8Array
): Uint8Array {
    return shake256(concat(HYBRID_COMBINER_LABEL, ssMLKEM, xSs, mlKemCt, xEphPk), { dkLen: 32 });
}

// ML-KEM-1024 Encaps. The key was range-checked by checkPublicKeyBytes();
// any library refusal is still a key problem, so it surfaces as BadKeyError
// rather than a bare @noble Error.
function mlkemEncaps(pk: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array } {
    try {
        return MLKem1024.encapsulate(pk);
    } catch (e) {
        throw new BadKeyError(`ML-KEM-1024 public key rejected: ${(e as Error).message}`);
    }
}

/**
 * Suite-aware KEM Encaps. Returns { ss, kemCt } where ss is the 32-byte
 * session shared secret. For suite 0x06 the kemCt is `ml_kem_ct ||
 * x25519_ephemeral_pk` (1600 B) and the X25519 ephemeral comes from the OS
 * CSPRNG (crypto.randomBytes via randomBytes), never a userspace PRNG.
 */
function suiteEncaps(suite: number, recipientPub: PublicKey): { ss: Uint8Array; kemCt: Uint8Array } {
    if (!isHybrid(suite)) {
        const { cipherText, sharedSecret } = mlkemEncaps(recipientPub.bytes);
        if (cipherText.length !== MLKEM1024_CT_BYTES || sharedSecret.length !== MLKEM1024_SS_BYTES) {
            throw new OstrakonSealError("ML-KEM produced unexpected sizes");
        }
        return { ss: sharedSecret, kemCt: cipherText };
    }
    // Hybrid: split recipient pk, run both KEMs, combine.
    const mlKemPk = recipientPub.bytes.subarray(0, MLKEM1024_PK_BYTES);
    const xRecipientPk = recipientPub.bytes.subarray(MLKEM1024_PK_BYTES);
    const { cipherText: mlKemCt, sharedSecret: ssMLKEM } = mlkemEncaps(mlKemPk);
    if (mlKemCt.length !== MLKEM1024_CT_BYTES || ssMLKEM.length !== MLKEM1024_SS_BYTES) {
        throw new OstrakonSealError("ML-KEM produced unexpected sizes");
    }
    // Fresh ephemeral X25519 keypair per envelope. OS CSPRNG only.
    const xEphScalar = randomBytes(X25519_SK_BYTES);
    const xEphPk = x25519.getPublicKey(xEphScalar);
    // A low-order recipient X25519 point makes the shared secret all-zero
    // whatever the ephemeral is, so the X25519 half would contribute nothing:
    // BadKey (TSEAL-00063, T9.4), as in Python, Go, Rust and C. @noble/curves
    // throws on an all-zero result; the explicit check keeps the rule
    // independent of that behaviour.
    let xSs: Uint8Array;
    try {
        xSs = x25519.getSharedSecret(xEphScalar, xRecipientPk);
    } catch {
        throw new BadKeyError("recipient X25519 public key is a low-order point (all-zero shared secret)");
    }
    if (xSs.length !== X25519_SS_BYTES) {
        throw new OstrakonSealError("X25519 produced unexpected shared-secret size");
    }
    if (ctEq(xSs, new Uint8Array(X25519_SS_BYTES))) {
        throw new BadKeyError("recipient X25519 public key is a low-order point (all-zero shared secret)");
    }
    const ss = hybridCombine(ssMLKEM, xSs, mlKemCt, xEphPk);
    return { ss, kemCt: concat(mlKemCt, xEphPk) };
}

/**
 * Suite-aware KEM Decaps. Returns the 32-byte session shared secret or null
 * on a structural KEM error (e.g. wrong-size hybrid ct). ML-KEM's FO transform
 * implicit-rejects malformed ciphertext (pseudorandom ss) rather than throwing,
 * so a null return here is reserved for genuine structural problems; the
 * subsequent AEAD/commit verify catches the authentication-class cases.
 */
function suiteDecaps(suite: number, expanded: Uint8Array, kemCt: Uint8Array): Uint8Array | null {
    if (!isHybrid(suite)) {
        try {
            return MLKem1024.decapsulate(kemCt, expanded);
        } catch {
            return null;
        }
    }
    if (kemCt.length !== HYBRID_CT_BYTES) return null;
    const mlKemCt = kemCt.subarray(0, MLKEM1024_CT_BYTES);
    const xEphPk = kemCt.subarray(MLKEM1024_CT_BYTES);
    const mlKemSk = expanded.subarray(0, MLKEM1024_SK_BYTES);
    const xSk = expanded.subarray(MLKEM1024_SK_BYTES);
    let ssMLKEM: Uint8Array;
    try {
        ssMLKEM = MLKem1024.decapsulate(mlKemCt, mlKemSk);
    } catch {
        return null;
    }
    let xSs: Uint8Array;
    try {
        xSs = x25519.getSharedSecret(xSk, xEphPk);
    } catch {
        return null;
    }
    return hybridCombine(ssMLKEM, xSs, mlKemCt, xEphPk);
}

// --- UtC commit

function utcCommit(kCommit: Uint8Array, header: Uint8Array, kemCt: Uint8Array, ad: Uint8Array, aeadCt: Uint8Array): Uint8Array {
    return hmac(sha3_256, kCommit, concat(header, kemCt, ad, aeadCt));
}

// --- Constant-time compare

function ctEq(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) {
        // Run an equal-length compare to itself to keep timing flat.
        let d = 0;
        for (let i = 0; i < a.length; i++) d |= a[i]! ^ a[i]!;
        void d;
        return false;
    }
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
    return diff === 0;
}

// --- Encrypt

/**
 * Single-shot encrypt under the recipient's public key.
 *
 * Timestamp and counter (T9.4, finding seal-ts-java-11): with `tsMs` and
 * `counter` both omitted (or null) they come from a module-level
 * SenderContext, so successive envelopes carry a monotonic (TS, CTR) pair,
 * as in the Python reference. An explicit `counter` with no `tsMs` stamps the
 * clock reading (Python's `sender_counter`). An explicit `tsMs` needs an
 * explicit `counter`. Explicit values are range-checked: `tsMs` in
 * [0, 2^48 - 1] and `counter` in [0, 0xFFFF], else InvalidLength (finding
 * seal-interop-matrix-6; they used to wrap silently).
 */
export function encrypt(
    pt: Uint8Array,
    recipientPub: PublicKey,
    suite: number = SUITE_MLKEM1024_AESGCM,
    ad: Uint8Array = new Uint8Array(0),
    tsMs: number | null = null,
    counter: number | null = null
): Uint8Array {
    return encryptWith(pt, recipientPub, suite, ad, tsMs ?? null, counter ?? null, null);
}

function encryptWith(
    pt: Uint8Array,
    recipientPub: PublicKey,
    suite: number,
    ad: Uint8Array,
    tsMs: number | null,
    counter: number | null,
    sender: SenderContext | null
): Uint8Array {
    checkSuite(suite);
    if (typeof recipientPub !== "object" || recipientPub === null) {
        throw new BadKeyError(`recipient public key must be a PublicKey (got ${describe(recipientPub)})`);
    }
    // Suite/key consistency (whitepaper §2, §9). Reject a recipient key whose
    // suite tag does not match the requested suite — structural BadKey, before
    // any KEM work. Defends the documented suite-confusion attack.
    if (recipientPub.suite !== suite) {
        throw new BadKeyError(
            `recipient public key suite ${String(recipientPub.suite)} ` +
            `!= requested suite 0x${suite.toString(16).padStart(2, "0")}`
        );
    }
    if (!(recipientPub.bytes instanceof Uint8Array)) {
        throw new BadKeyError("recipient public key bytes must be a Uint8Array");
    }
    // PublicKey is a plain object: check length and FIPS 203 encoding on every
    // call, not only in publicKeyFromBytes().
    checkPublicKeyBytes(recipientPub.bytes, suite);
    requireBytes("plaintext", pt);
    requireBytes("associated data", ad);
    if (ad.length > MAX_AD_LEN) throw new InvalidLength("ad too large");
    if (pt.length > MAX_PLAINTEXT) throw new InvalidLength("pt too large");
    let ts: number;
    let ctr: number;
    if (tsMs === null && counter === null) {
        // Monotonic sender (Python parity): the caller's context, or the
        // module default. A ClockRangeError leaves the sender state unchanged.
        [ts, ctr] = (sender ?? defaultSender()).nextTsCtr();
    } else {
        if (counter === null) {
            throw new OstrakonSealError("an explicit tsMs needs an explicit counter");
        }
        ts = requireInteger("tsMs", tsMs === null ? nowMs() : tsMs);
        if (ts < 0 || ts > MAX_TIMESTAMP_MS) throw new InvalidLength("timestamp_ms must fit in 48 bits");
        ctr = requireInteger("counter", counter);
        if (ctr < 0 || ctr > MAX_COUNTER) throw new InvalidLength("counter must fit in 16 bits");
    }

    // KEM Encaps (hybrid-aware). For suite 0x06, kemCt is ml_kem_ct ||
    // x25519_ephemeral_pk (1600 B) and ss is the X-Wing combiner output.
    const { ss, kemCt } = suiteEncaps(suite, recipientPub);

    // Header. KEM_CT_LEN is the actual ciphertext length (1568 or 1600).
    const header = new Uint8Array(HEADER_BYTES);
    packHeader(header, ts, OSTRAKON_SEAL_VARIANT, suite, ctr, kemCt.length, ad.length);

    const sk = deriveSessionKeys(header, ss);

    // AEAD AAD = header || kem_ct || ad
    const aad = concat(header, kemCt, ad);
    const aeadBlob = aeadEncrypt(suite, sk.kAead, sk.nonce, pt, aad);
    const aeadCt = aeadBlob.subarray(0, pt.length);
    const aeadTag = aeadBlob.subarray(pt.length);

    const commit = utcCommit(sk.kCommit, header, kemCt, ad, aeadCt);

    return concat(header, kemCt, ad, sk.nonce, aeadCt, aeadTag, commit);
}

// --- Decrypt

export function decrypt(env: Uint8Array, priv: PrivateKey, expectedAd: Uint8Array): Uint8Array {
    requireEnvelope(env);
    if (env.length < HEADER_BYTES) throw new InvalidLength("short");
    const h = peekHeader(env);
    // Only keys minted by the seed entry or the legacy entry decrypt
    // (TSEAL-00056); anything else is BadKey, before any KEM/AEAD work.
    const km = keyMaterial(priv);
    // A non-bytes expectedAd (e.g. a string) must throw, never be coerced (T9.4).
    requireBytes("expectedAd", expectedAd);
    // Suite/key consistency (whitepaper §2, §9). Reject a private key whose
    // suite tag does not match the envelope header's suite — structural BadKey,
    // before any KEM/AEAD work. Distinguishable-but-safe: the check is on the
    // public suite byte, not on secret-correlated bytes.
    if (km.suite !== h.suite) {
        throw new BadKeyError(
            `private key suite 0x${km.suite.toString(16).padStart(2, "0")} ` +
            `!= envelope header suite 0x${h.suite.toString(16).padStart(2, "0")}`
        );
    }
    const need = HEADER_BYTES + h.kemCtLen + h.adLen + AEAD_NONCE_BYTES + AEAD_TAG_BYTES + COMMIT_BYTES;
    if (env.length < need) throw new InvalidLength("truncated");
    const aeadCtLen = env.length - need;

    const headerBytes = env.subarray(0, HEADER_BYTES);
    let p = HEADER_BYTES;
    const kemCt = env.subarray(p, p + h.kemCtLen); p += h.kemCtLen;
    const ad = env.subarray(p, p + h.adLen); p += h.adLen;
    const nonceWire = env.subarray(p, p + AEAD_NONCE_BYTES); p += AEAD_NONCE_BYTES;
    const aeadCt = env.subarray(p, p + aeadCtLen); p += aeadCtLen;
    const aeadTag = env.subarray(p, p + AEAD_TAG_BYTES); p += AEAD_TAG_BYTES;
    const commitWire = env.subarray(p, p + COMMIT_BYTES);

    // KEM Decaps (hybrid-aware). ML-KEM's FO transform implicit-rejects on bad
    // ct -> pseudorandom ss; for hybrid 0x06 both halves feed the combiner, so a
    // substituted X25519 ephemeral also yields a wrong session key. suiteDecaps
    // returns null only on a genuine structural error (e.g. wrong-size hybrid
    // ct); we fall through to the uniform AEAD/commit verify either way.
    let ss = suiteDecaps(h.suite, km.expanded, kemCt);
    let ssOk = true;
    if (ss === null) {
        ssOk = false;
        ss = new Uint8Array(MLKEM1024_SS_BYTES);
    }
    const sk = deriveSessionKeys(headerBytes, ss);

    const nonceMatch = ctEq(nonceWire, sk.nonce);
    const adMatch = ad.length === expectedAd.length
        ? ctEq(ad, expectedAd)
        : (ctEq(ad, ad), false);

    const expectedCommit = utcCommit(sk.kCommit, headerBytes, kemCt, ad, aeadCt);
    const commitMatch = ctEq(commitWire, expectedCommit);

    const aad = concat(headerBytes, kemCt, ad);
    const ctTag = concat(aeadCt, aeadTag);
    const pt = aeadDecrypt(h.suite, sk.kAead, nonceWire, ctTag, aad);
    const aeadOk = pt !== null;

    // TSEAL-00064: NOT VERIFIED CONSTANT-TIME. JavaScript gives no timing
    // guarantee, and the @noble/ciphers AEADs verify the tag before they
    // decrypt, so which check failed shows in the timing for large payloads
    // (finding seal-ts-java-7). Permitted by whitepaper §9 ("failure class is
    // determined by attacker-chosen bytes"); no measurement backs this port.
    if (ssOk && nonceMatch && adMatch && commitMatch && aeadOk) {
        return pt!;
    }
    // Synthetic-key schedule: non-normative since TSEAL-00064; kept, it
    // changes no output.
    deriveSyntheticKeys(headerBytes);
    throw new DecryptionError();
}

// --- Sender context

/**
 * Stateful sender producing a monotonic (TS, CTR) pair (TESS-00054,
 * whitepaper §3 "Sender timestamp and counter"; mirrors Python's
 * SenderContext). One clock read per envelope: a reading later than the last
 * issued timestamp gives that reading and counter 0; otherwise the sender
 * stays on the last timestamp with counter + 1, and on counter exhaustion
 * borrows last + 1 with counter 0 (it never blocks during a backward clock
 * step). A reading outside [0, 2^48 - 1], or exhaustion at the maximum
 * timestamp, throws ClockRangeError before any KEM/AEAD work and leaves the
 * state unchanged. JavaScript runs this synchronously, so no lock is needed.
 */
export class SenderContext {
    #lastTs = 0;
    #counter = 0;
    public readonly suite: number;
    constructor(suite: number = SUITE_MLKEM1024_AESGCM) {
        checkSuite(suite);
        this.suite = suite;
    }
    /** @internal Next (timestamp, counter) pair; used by encrypt(). */
    nextTsCtr(): [number, number] {
        const now = nowMs();
        if (!Number.isSafeInteger(now) || now < 0 || now > MAX_TIMESTAMP_MS) {
            throw new ClockRangeError(`clock reading ${now} ms outside [0, ${MAX_TIMESTAMP_MS}]`);
        }
        let ts: number;
        let ctr: number;
        if (now > this.#lastTs) {
            ts = now;
            ctr = 0;
        } else {
            ts = this.#lastTs;
            ctr = this.#counter + 1;
            if (ctr > MAX_COUNTER) {
                if (this.#lastTs >= MAX_TIMESTAMP_MS) {
                    throw new ClockRangeError("counter exhausted at the maximum 48-bit timestamp");
                }
                ts = this.#lastTs + 1;
                ctr = 0;
            }
        }
        this.#lastTs = ts;
        this.#counter = ctr;
        return [ts, ctr];
    }
    /**
     * Milliseconds by which the last issued timestamp is ahead of the clock
     * now (max(0, lastTs - now)); non-zero after a backward clock step or
     * sustained counter exhaustion. Callers may alarm on it.
     */
    leadMs(): number {
        return Math.max(0, this.#lastTs - nowMs());
    }
    encrypt(pt: Uint8Array, pub: PublicKey, ad: Uint8Array = new Uint8Array(0)): Uint8Array {
        return encryptWith(pt, pub, this.suite, ad, null, null, this);
    }
}

// Module-level sender behind encrypt()'s default path (Python's
// _DEFAULT_SENDER). Created on first use.
let DEFAULT_SENDER: SenderContext | null = null;
function defaultSender(): SenderContext {
    if (DEFAULT_SENDER === null) DEFAULT_SENDER = new SenderContext(SUITE_MLKEM1024_AESGCM);
    return DEFAULT_SENDER;
}
