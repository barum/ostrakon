// SPDX-License-Identifier: Apache-2.0

/**
 * OstrakonSeal v2 DRAFT — TypeScript port, profile 0x01 (TSEAL-00095,
 * remediation V2.13).
 *
 * **DRAFT. Do not seal data you need to keep with this module.** It follows
 * ../SPEC-v2.md (draft-00) and the Python draft reference
 * ../python/ostrakon_seal_v2.py. Variant byte 0x06 is *draft* in
 * ../../REGISTRY.md; every OstrakonSeal v1 decoder rejects it, and the wire
 * format may still change until the freeze gates of remediation task V2.12
 * are met. Until then SPEC-v2.md outranks this file, and where this file and
 * the Python reference disagree, this file is the bug.
 *
 * Not exported from the npm package (package.json "exports" names only the
 * v1 entry point) until V2.12, as the Python v2 module is not in
 * pyproject.toml.
 *
 * What it implements (SPEC-v2.md section in brackets), for profile 0x01
 * (HPKE KEM 0x0042 ML-KEM-1024, HKDF-SHA384, AES-256-GCM) [3]:
 *   - the fixed header, stanzas, per-envelope tags, the ANONYMOUS flag [4, 6];
 *   - the RFC 9180 base-mode key schedule written by hand over
 *     @noble/post-quantum ML-KEM-1024, @noble/hashes and @noble/ciphers
 *     (no HPKE library, no new dependency) [6.1];
 *   - the 64-byte header MAC, compared in constant-time style before any
 *     payload byte [7];
 *   - the payload as c2sp.org/chunked-encryption@v1 Cobblestone-256 [8],
 *     streamed in constant memory; a chunk's plaintext is released only
 *     after its tag verified, and the signer trailer's last 53 829 bytes are
 *     held back until the signature verified [11];
 *   - Padmé padding [9.2] and the ML-DSA-87 signer trailer (pure, hedged,
 *     empty context) [9.3];
 *   - seal, open, rewrap, inspect, one-shot and streaming [10, 11, 12], and
 *     openFile(), which writes to a temporary name in the destination
 *     directory and renames only after the final chunk (and the signature)
 *     verified [11];
 *   - epoch recipient keys [13]: issueEpochKey (fresh OS-CSPRNG epoch seed,
 *     never derived, issue I1), epochRecipient / verifyEpochBundle,
 *     Identity.fromEpochSeed (the recipient kid is the bundle's
 *     IDENTITY_KID; a supplied recipientKid is refused for it, issue I7);
 *   - key identifiers [5] and the error classes with their precedence [15].
 *
 * Profile 0x02 (KEM 0x0051 MLKEM1024-P384): recipient public keys are parsed
 * and validated (FIPS 203 check plus a P-384 point check), key ids computed
 * and envelopes inspected; sealing to it, profile 0x02 identities and seed
 * import throw Unsupported, so opening a profile 0x02 envelope is BadKey (no
 * identity of that profile can exist). It waits for D15 (an RFC for
 * draft-ietf-hpke-pq) and a separate PR, as in ../docs/v2-tier2-plan.md.
 *
 * Not implemented: decapsulator identities [14], random-access opening.
 *
 * Randomness: the file key, the payload salt and the stanza order come from
 * node:crypto (randomBytes / randomInt, the OS CSPRNG); ML-KEM encapsulation
 * randomness and the ML-DSA-87 hedge come from @noble's randomBytes
 * (crypto.getRandomValues, the OS CSPRNG). There is no derandomised seam in
 * this port: sealing is proven by the Python reference opening TypeScript's
 * envelopes (test_ostrakon_seal_v2.ts), not by byte-exact KATs.
 *
 * NOT verified constant-time. Pure JavaScript gives no timing guarantee,
 * @noble/post-quantum states that its ML-KEM and ML-DSA are not constant
 * time (ML-DSA signing has secret-dependent rejection loops), and nothing
 * here has been measured (../docs/side-channel-disclaimer.md). Long-term
 * ML-DSA-87 signer keys and epoch identity keys are the most exposed.
 */

import { randomBytes, randomInt } from "node:crypto";
import { once } from "node:events";
import { createReadStream } from "node:fs";
import * as fsp from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { p384 } from "@noble/curves/nist.js";
import { sha384, sha512 } from "@noble/hashes/sha2.js";
import { nowMs } from "./clock.js";
import {
    VARIANT, PROFILE_MLKEM1024, PROFILE_MLKEM1024_P384, FLAG_SIGNED, FLAG_ANONYMOUS, FLAG_PADDED,
    RESERVED_FLAGS, FIXED_LEN, PREFIX_LEN, TAG_LEN, HPKE_CT_LEN, HEADER_MAC_LEN, FILE_KEY_LEN,
    SALT_LEN, COMMITMENT_LEN, CHUNK_SIZE, AEAD_TAG_LEN, MAX_AD_LEN, MAX_RECIPIENTS, MAX_CHUNKS,
    KEY_ID_LEN, KEY_ID_ALG_ML_DSA_87, MLDSA87_SEED_LEN, MLDSA87_PK_LEN, MLDSA87_SIG_LEN,
    TRAILER_FIXED_LEN, TRAILER_MIN_LEN, TRAILER_MAX_LEN, MLKEM1024_PK_LEN, MLKEM1024_SEED_LEN,
    P384_POINT_LEN, PROFILES, KEY_ID_LABEL, WRAP_INFO, SIG_LABEL, EPOCH_LABEL,
    SealV2Error, InvalidFormat, BadKey, NoMatchingRecipient, DecryptionError, SignerError, Unsupported,
    ByteQueue, ChunkOpener, ChunkWriter, beBigint, beBytes, beNumber, bytesEqual, canonical12,
    cobblestoneKeys, compareBytes, concat, copyBytes, ctEqual, headerMac, hpkeOpenBase, hpkeSealBase,
    payloadContext, stanzaTag, wipe,
} from "./ostrakon_seal_v2_core.js";

export {
    VARIANT, PROFILE_MLKEM1024, PROFILE_MLKEM1024_P384, FLAG_SIGNED, FLAG_ANONYMOUS, FLAG_PADDED,
    FIXED_LEN, PREFIX_LEN, TAG_LEN, HPKE_CT_LEN, HEADER_MAC_LEN, FILE_KEY_LEN, SALT_LEN,
    COMMITMENT_LEN, CHUNK_SIZE, AEAD_TAG_LEN, MAX_AD_LEN, MAX_RECIPIENTS, MAX_CHUNKS, KEY_ID_LEN,
    KEY_ID_ALG_ML_DSA_87, MLDSA87_SEED_LEN, MLDSA87_PK_LEN, MLDSA87_SIG_LEN, TRAILER_FIXED_LEN,
    TRAILER_MIN_LEN, TRAILER_MAX_LEN, MLKEM1024_PK_LEN, MLKEM1024_SEED_LEN,
    SealV2Error, InvalidFormat, BadKey, NoMatchingRecipient, DecryptionError, SignerError, Unsupported,
};

// Epoch bundles (SPEC-v2.md 13).
export const EPOCH_BUNDLE_VERSION = 0x01 as const;
export const EPOCH_PERIOD = 7 * 86_400;                                  // seconds
export const EPOCH_OVERLAP = 86_400;
export const DEFAULT_EPOCH_MAX_LIFETIME = EPOCH_PERIOD + EPOCH_OVERLAP;  // 8 days
export const EPOCH_HEAD_LEN = 1 + 1 + KEY_ID_LEN + 8 + 8 + 8;           // 74

const IO_BLOCK = 1 << 16;
const U64_LIMIT = 1n << 64n;

// Module-private capabilities: keys keep their secrets in # fields, reachable
// from this module only through these symbols, which are not exported.
const CTOR = Symbol("ostrakon-seal v2 constructor");
const OPEN_STANZA = Symbol("open stanza");
const SIGN = Symbol("sign");
const VERIFY = Symbol("verify");

function hex2(n: number): string {
    return n.toString(16).padStart(2, "0");
}

function requireBytes(name: string, v: unknown): Uint8Array {
    if (!(v instanceof Uint8Array)) throw new TypeError(`${name} must be a Uint8Array`);
    return v;
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

function checkRecipientBytes(profile: number, data: Uint8Array): void {
    const p = PROFILES.get(profile);
    if (p === undefined) throw new InvalidFormat(`unknown profile 0x${hex2(profile)}`);
    if (data.length !== p.npk) {
        throw new BadKey(`profile 0x${hex2(profile)} public key must be ${p.npk} bytes, got ${data.length}`);
    }
    // FIPS 203 section 7.2: ek = ByteEncode_12(t) (1536 B) || rho (32 B); t < q.
    if (!canonical12(data.subarray(0, MLKEM1024_PK_LEN - 32))) {
        throw new BadKey(`invalid profile 0x${hex2(profile)} public key: ML-KEM-1024 coefficient >= q`);
    }
    if (profile === PROFILE_MLKEM1024_P384) {
        const point = data.subarray(MLKEM1024_PK_LEN);
        if (point.length !== P384_POINT_LEN || point[0] !== 0x04) {
            throw new BadKey("invalid profile 0x02 public key: P-384 point must be SEC 1 uncompressed");
        }
        try {
            p384.Point.fromBytes(point);
        } catch {
            throw new BadKey("invalid profile 0x02 public key: P-384 point not on the curve");
        }
    }
}

/**
 * A recipient public key of one profile (SPEC-v2.md 3.2): profile 0x01 is
 * the 1 568-byte ML-KEM-1024 encapsulation key; profile 0x02 the 1 665-byte
 * MLKEM1024-P384 key (ML-KEM-1024 key then the SEC 1 uncompressed P-384
 * point), parsed and validated but not sealable in this port.
 */
export class RecipientPublicKey {
    readonly profile: number;
    readonly #bytes: Uint8Array;
    readonly #epochKid: Uint8Array | null;

    constructor(token: symbol, profile: number, data: Uint8Array, epochKid: Uint8Array | null) {
        if (token !== CTOR) throw new TypeError("use RecipientPublicKey.fromBytes()");
        this.profile = profile;
        this.#bytes = data;
        this.#epochKid = epochKid;
    }

    /** Parse and validate. Unknown profile: InvalidFormat; wrong length,
     * ML-KEM coefficient >= q, or a bad P-384 point: BadKey. */
    static fromBytes(profile: number, data: Uint8Array): RecipientPublicKey {
        if (!Number.isInteger(profile)) throw new TypeError("profile must be an integer");
        requireBytes("public key", data);
        checkRecipientBytes(profile, data);
        return new RecipientPublicKey(CTOR, profile, copyBytes(data), null);
    }

    toBytes(): Uint8Array {
        return this.#bytes.slice();
    }

    keyId(): Uint8Array {
        return kidOf(this.profile, this.#bytes);
    }

    /** The IDENTITY_KID of the verified epoch bundle this key came from
     * (epochRecipient), else null. */
    get epochIdentityKid(): Uint8Array | null {
        return this.#epochKid === null ? null : this.#epochKid.slice();
    }

    equals(other: unknown): boolean {
        return other instanceof RecipientPublicKey && other.profile === this.profile
            && bytesEqual(other.toBytes(), this.#bytes);
    }

    /** The kid listed for this recipient in a signer trailer (9.3). */
    trailerKid(): Uint8Array {
        return this.#epochKid !== null ? this.#epochKid.slice() : this.keyId();
    }
}

/**
 * A recipient private key (what an opener supplies). Profile 0x01 only:
 * imported and exported as the 64-byte FIPS 203 seed d || z (SPEC-v2.md
 * 3.2). The expanded key is kept in a private field; the object does not
 * serialise its secrets.
 */
export class Identity {
    readonly profile: number;
    readonly publicKey: RecipientPublicKey;
    readonly #sk: Uint8Array;
    readonly #seed: Uint8Array;
    readonly #epochKid: Uint8Array | null;

    constructor(token: symbol, seed: Uint8Array, epochKid: Uint8Array | null) {
        if (token !== CTOR) throw new TypeError("use Identity.fromSeed() or Identity.generate()");
        const { publicKey, secretKey } = ml_kem1024.keygen(seed);
        this.profile = PROFILE_MLKEM1024;
        this.#sk = secretKey;
        this.#seed = seed;
        this.#epochKid = epochKid;
        this.publicKey = new RecipientPublicKey(CTOR, PROFILE_MLKEM1024, publicKey, null);
    }

    /** A fresh identity from a 64-byte OS-CSPRNG seed. */
    static generate(profile: number = PROFILE_MLKEM1024): Identity {
        return Identity.fromSeed(profile, randomBytes(MLKEM1024_SEED_LEN));
    }

    /** Import from the 64-byte seed. Profile 0x02: Unsupported; unknown
     * profile: InvalidFormat; any other length (an expanded key included):
     * BadKey. */
    static fromSeed(profile: number, seed: Uint8Array): Identity {
        requireBytes("seed", seed);
        if (profile === PROFILE_MLKEM1024_P384) throw new Unsupported("profile 0x02 (MLKEM1024-P384) identities");
        if (profile !== PROFILE_MLKEM1024) throw new InvalidFormat(`unknown profile 0x${hex2(profile)}`);
        if (seed.length !== MLKEM1024_SEED_LEN) {
            throw new BadKey(`profile 0x01 private key is the 64-byte seed, got ${seed.length} bytes`);
        }
        return new Identity(CTOR, copyBytes(seed), null);
    }

    /**
     * An epoch identity (SPEC-v2.md 13): the epoch private key from its seed,
     * bound to the bundle that published its public key. The bundle's
     * signature, version and IDENTITY_KID are verified against `pinned`, and
     * the seed must derive the bundle's EPOCH_PK; any failure is BadKey. The
     * validity window is NOT checked (a recipient may open until it destroys
     * the seed). The identity's recipientKid is the bundle's IDENTITY_KID,
     * derived here, never supplied per envelope (issue I7).
     */
    static fromEpochSeed(seed: Uint8Array, bundle: EpochBundle | Uint8Array, pinned: SignerPublicKey | readonly SignerPublicKey[]): Identity {
        const b = verifyBundle(bundle, pinned, null, null, null, null);
        const plain = Identity.fromSeed(b.profile, seed);
        if (!bytesEqual(plain.publicKey.toBytes(), b.epochPublicKey.toBytes())) {
            throw new BadKey("epoch seed does not derive the bundle's epoch public key");
        }
        return new Identity(CTOR, copyBytes(seed), b.identityKid.slice());
    }

    /** The 64-byte seed (the only private-key interchange form). */
    seed(): Uint8Array {
        return this.#seed.slice();
    }

    keyId(): Uint8Array {
        return this.publicKey.keyId();
    }

    /** IDENTITY_KID of the verified bundle for an epoch identity, else null. */
    get epochIdentityKid(): Uint8Array | null {
        return this.#epochKid === null ? null : this.#epochKid.slice();
    }

    /** The kid this identity is checked under in a signer trailer's
     * recipient list (9.3 step 3): the bundle's IDENTITY_KID for an epoch
     * identity, the kid of its own public key otherwise. */
    get recipientKid(): Uint8Array {
        return this.#epochKid !== null ? this.#epochKid.slice() : this.keyId();
    }

    get isEpoch(): boolean {
        return this.#epochKid !== null;
    }

    [OPEN_STANZA](enc: Uint8Array, info: Uint8Array, ct: Uint8Array): Uint8Array | null {
        return hpkeOpenBase(this.#sk, enc, info, new Uint8Array(0), ct);
    }

    toJSON(): unknown {
        return { profile: this.profile, kid: Buffer.from(this.keyId()).toString("hex") };
    }
}

/** An ML-DSA-87 public key (2 592 bytes). */
export class SignerPublicKey {
    readonly #bytes: Uint8Array;

    constructor(token: symbol, data: Uint8Array) {
        if (token !== CTOR) throw new TypeError("use SignerPublicKey.fromBytes()");
        this.#bytes = data;
    }

    static fromBytes(data: Uint8Array): SignerPublicKey {
        requireBytes("signer public key", data);
        if (data.length !== MLDSA87_PK_LEN) {
            throw new BadKey(`ML-DSA-87 public key must be ${MLDSA87_PK_LEN} bytes, got ${data.length}`);
        }
        return new SignerPublicKey(CTOR, copyBytes(data));
    }

    toBytes(): Uint8Array {
        return this.#bytes.slice();
    }

    keyId(): Uint8Array {
        return kidOf(KEY_ID_ALG_ML_DSA_87, this.#bytes);
    }

    equals(other: unknown): boolean {
        return other instanceof SignerPublicKey && bytesEqual(other.toBytes(), this.#bytes);
    }

    [VERIFY](sig: Uint8Array, msg: Uint8Array): boolean {
        try {
            return ml_dsa87.verify(sig, msg, this.#bytes);
        } catch {
            return false;
        }
    }
}

/** An ML-DSA-87 signing key, held as its 32-byte FIPS 204 seed. */
export class SignerKey {
    readonly publicKey: SignerPublicKey;
    readonly #seed: Uint8Array;
    readonly #sk: Uint8Array;

    constructor(token: symbol, seed: Uint8Array) {
        if (token !== CTOR) throw new TypeError("use SignerKey.fromSeed() or SignerKey.generate()");
        const { publicKey, secretKey } = ml_dsa87.keygen(seed);
        this.#seed = seed;
        this.#sk = secretKey;
        this.publicKey = new SignerPublicKey(CTOR, publicKey);
    }

    static generate(): SignerKey {
        return new SignerKey(CTOR, randomBytes(MLDSA87_SEED_LEN));
    }

    static fromSeed(seed: Uint8Array): SignerKey {
        requireBytes("seed", seed);
        if (seed.length !== MLDSA87_SEED_LEN) {
            throw new BadKey(`ML-DSA-87 seed must be ${MLDSA87_SEED_LEN} bytes, got ${seed.length}`);
        }
        return new SignerKey(CTOR, copyBytes(seed));
    }

    seed(): Uint8Array {
        return this.#seed.slice();
    }

    keyId(): Uint8Array {
        return this.publicKey.keyId();
    }

    // Pure ML-DSA-87, hedged (@noble's default draws 32 random bytes per
    // signature), empty context string.
    [SIGN](msg: Uint8Array): Uint8Array {
        return ml_dsa87.sign(msg, this.#sk);
    }

    toJSON(): unknown {
        return { kid: Buffer.from(this.keyId()).toString("hex") };
    }
}

function kidOf(alg: number, pk: Uint8Array): Uint8Array {
    return sha384(concat(KEY_ID_LABEL, Uint8Array.of(VARIANT, alg), pk));
}

/** SPEC-v2.md 5: kid(ALG, pk) = SHA-384("ostrakon key id v1" || 0x06 || ALG || pk).
 * ALG is the profile for a recipient key and 0x81 for an ML-DSA-87 key. */
export function keyId(key: RecipientPublicKey | SignerPublicKey | Identity | SignerKey): Uint8Array {
    if (key instanceof Identity || key instanceof SignerKey) return key.publicKey.keyId();
    if (key instanceof RecipientPublicKey || key instanceof SignerPublicKey) return key.keyId();
    throw new TypeError("keyId takes a RecipientPublicKey, SignerPublicKey, Identity or SignerKey");
}

// ---------------------------------------------------------------------------
// Epoch recipient keys (SPEC-v2.md 13)
// ---------------------------------------------------------------------------

/**
 * A parsed epoch bundle. Parsing checks structure only; use epochRecipient /
 * verifyEpochBundle before trusting it.
 *
 * EPOCH_BUNDLE = BVER(1)=0x01 || PROFILE(1) || IDENTITY_KID(48) ||
 *                NOT_BEFORE(8) || NOT_AFTER(8) || SEQ(8) || EPOCH_PK(Npk) || BSIG(4 627)
 */
export class EpochBundle {
    constructor(
        readonly version: number,
        readonly profile: number,
        readonly identityKid: Uint8Array,
        readonly notBefore: bigint,
        readonly notAfter: bigint,
        readonly seq: bigint,
        readonly epochPublicKey: RecipientPublicKey,
        readonly signature: Uint8Array,
    ) {}

    signedPart(): Uint8Array {
        return concat(Uint8Array.of(this.version, this.profile), this.identityKid, beBytes(this.notBefore, 8),
            beBytes(this.notAfter, 8), beBytes(this.seq, 8), this.epochPublicKey.toBytes());
    }

    toBytes(): Uint8Array {
        return concat(this.signedPart(), this.signature);
    }

    /** Structural parse; every failure is BadKey. */
    static fromBytes(data: Uint8Array): EpochBundle {
        requireBytes("epoch bundle", data);
        if (data.length < EPOCH_HEAD_LEN + MLDSA87_SIG_LEN) throw new BadKey("epoch bundle too short");
        const bver = data[0]!, profile = data[1]!;
        if (bver !== EPOCH_BUNDLE_VERSION) throw new BadKey(`epoch bundle version 0x${hex2(bver)} is not 0x01`);
        const p = PROFILES.get(profile);
        if (p === undefined) throw new BadKey(`epoch bundle for unknown profile 0x${hex2(profile)}`);
        if (data.length !== EPOCH_HEAD_LEN + p.npk + MLDSA87_SIG_LEN) {
            throw new BadKey("epoch bundle has the wrong length for its profile");
        }
        let o = 2;
        const kid = copyBytes(data.subarray(o, o + KEY_ID_LEN));
        o += KEY_ID_LEN;
        const nb = beBigint(data.subarray(o, o + 8));
        const na = beBigint(data.subarray(o + 8, o + 16));
        const seq = beBigint(data.subarray(o + 16, o + 24));
        o += 24;
        const pk = RecipientPublicKey.fromBytes(profile, data.subarray(o, o + p.npk)); // BadKey
        return new EpochBundle(bver, profile, kid, nb, na, seq, pk, copyBytes(data.subarray(o + p.npk)));
    }
}

function pinnedMap(pinned: SignerPublicKey | readonly SignerPublicKey[]): Map<string, SignerPublicKey> {
    const list = pinned instanceof SignerPublicKey ? [pinned] : pinned;
    if (!Array.isArray(list)) throw new TypeError("pinned must be a SignerPublicKey or an array of them");
    const out = new Map<string, SignerPublicKey>();
    for (const pk of list) {
        if (!(pk instanceof SignerPublicKey)) throw new TypeError("pinned identities must be SignerPublicKey objects");
        out.set(Buffer.from(pk.keyId()).toString("hex"), pk);
    }
    return out;
}

function big(v: number | bigint, name: string): bigint {
    if (typeof v === "bigint") return v;
    if (!Number.isSafeInteger(v)) throw new TypeError(`${name} must be an integer`);
    return BigInt(v);
}

function verifyBundle(
    bundle: EpochBundle | Uint8Array, pinned: SignerPublicKey | readonly SignerPublicKey[],
    profile: number | null, now: bigint | null, maxLifetime: bigint | null, minSeq: bigint | null,
): EpochBundle {
    const b = bundle instanceof EpochBundle ? bundle : EpochBundle.fromBytes(bundle);
    if (profile !== null && b.profile !== profile) {
        throw new BadKey(`epoch bundle of profile 0x${hex2(b.profile)} under profile 0x${hex2(profile)}`);
    }
    const pk = pinnedMap(pinned).get(Buffer.from(b.identityKid).toString("hex"));
    if (pk === undefined) throw new BadKey("epoch bundle IDENTITY_KID is not a pinned identity key");
    if (!pk[VERIFY](b.signature, concat(EPOCH_LABEL, b.signedPart()))) {
        throw new BadKey("epoch bundle signature does not verify");
    }
    if (now !== null && !(b.notBefore <= now && now < b.notAfter)) {
        throw new BadKey("epoch bundle is expired or not yet valid");
    }
    if (maxLifetime !== null) {
        const life = b.notAfter - b.notBefore;
        if (!(life > 0n && life <= maxLifetime)) throw new BadKey("epoch bundle lifetime exceeds the configured maximum");
    }
    if (minSeq !== null && b.seq < minSeq) {
        throw new BadKey("epoch bundle SEQ is below the highest seen for this identity");
    }
    return b;
}

export interface EpochPolicy {
    /** Unix seconds; default the current time. */
    now?: number | bigint;
    /** Maximum NOT_AFTER - NOT_BEFORE in seconds; default 8 days. */
    maxLifetime?: number | bigint;
    /** Highest SEQ the caller has seen for this identity (rollback floor); default 0. */
    minSeq?: number | bigint;
}

/**
 * Verify an epoch bundle as a sender must before sealing to it (SPEC-v2.md
 * 13): BVER = 0x01; PROFILE = `profile`; IDENTITY_KID names a key in
 * `pinned` and BSIG verifies under it; NOT_BEFORE <= now < NOT_AFTER;
 * 0 < NOT_AFTER - NOT_BEFORE <= maxLifetime; SEQ >= minSeq. Any failure is
 * BadKey; never fall back to another key.
 */
export function verifyEpochBundle(
    bundle: EpochBundle | Uint8Array, pinned: SignerPublicKey | readonly SignerPublicKey[], profile: number,
    policy: EpochPolicy = {},
): EpochBundle {
    const now = big(policy.now ?? Math.floor(Date.now() / 1000), "now");
    const maxLifetime = big(policy.maxLifetime ?? DEFAULT_EPOCH_MAX_LIFETIME, "maxLifetime");
    const minSeq = big(policy.minSeq ?? 0, "minSeq");
    return verifyBundle(bundle, pinned, profile, now, maxLifetime, minSeq);
}

/** The recipient key to seal to, from a bundle that passes
 * verifyEpochBundle(). It carries the bundle's IDENTITY_KID, which a signed
 * seal lists in the trailer (SPEC-v2.md 9.3). Seal to an epoch key only
 * through this call, so the bundle is always verified first. */
export function epochRecipient(
    bundle: EpochBundle | Uint8Array, pinned: SignerPublicKey | readonly SignerPublicKey[], profile: number,
    policy: EpochPolicy = {},
): RecipientPublicKey {
    const b = verifyEpochBundle(bundle, pinned, profile, policy);
    return new RecipientPublicKey(CTOR, b.profile, b.epochPublicKey.toBytes(), b.identityKid.slice());
}

/**
 * Issue a new epoch key (SPEC-v2.md 13). The epoch private key comes from a
 * FRESH 64-byte seed drawn from the OS CSPRNG, independent of `identityKey`
 * and every other secret (issue I1). `seq` must increase with every bundle
 * the identity issues. `notBefore` defaults to now (Unix seconds),
 * `lifetime` to 8 days. Keep the returned identity's seed only until
 * NOT_AFTER plus a grace period; re-wrap what must stay readable to an
 * archive key first, then destroy it. Profile 0x02: Unsupported.
 */
export function issueEpochKey(
    identityKey: SignerKey, profile: number = PROFILE_MLKEM1024,
    opts: { seq: number | bigint; notBefore?: number | bigint; lifetime?: number | bigint },
): { identity: Identity; bundle: EpochBundle } {
    if (!(identityKey instanceof SignerKey)) throw new TypeError("identityKey must be a SignerKey (ML-DSA-87)");
    if (!PROFILES.has(profile)) throw new InvalidFormat(`unknown profile 0x${hex2(profile)}`);
    const notBefore = big(opts.notBefore ?? Math.floor(Date.now() / 1000), "notBefore");
    const lifetime = big(opts.lifetime ?? DEFAULT_EPOCH_MAX_LIFETIME, "lifetime");
    const seq = big(opts.seq, "seq");
    if (!(lifetime > 0n && lifetime < U64_LIMIT)) throw new InvalidFormat("lifetime must be positive");
    const notAfter = notBefore + lifetime;
    for (const [name, v] of [["notBefore", notBefore], ["notAfter", notAfter], ["seq", seq]] as const) {
        if (v < 0n || v >= U64_LIMIT) throw new InvalidFormat(`${name} outside the 64-bit range`);
    }
    const epoch = Identity.generate(profile);           // fresh CSPRNG seed
    const unsigned = new EpochBundle(EPOCH_BUNDLE_VERSION, profile, identityKey.keyId(), notBefore, notAfter, seq,
        epoch.publicKey, new Uint8Array(0));
    const sig = identityKey[SIGN](concat(EPOCH_LABEL, unsigned.signedPart()));
    const bundle = new EpochBundle(EPOCH_BUNDLE_VERSION, profile, unsigned.identityKid, notBefore, notAfter, seq,
        epoch.publicKey, sig);
    const seed = epoch.seed();
    return { identity: new Identity(CTOR, seed, bundle.identityKid.slice()), bundle };
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function bitLength(v: bigint): number {
    return v === 0n ? 0 : v.toString(2).length;
}

/** Padmé (Nikitin et al., PETS 2019), SPEC-v2.md 9.2. */
export function padme(length: number): number {
    if (!Number.isSafeInteger(length) || length < 0) throw new RangeError("padme: length must be a non-negative safe integer");
    if (length <= 2) return length;
    const L = BigInt(length);
    const e = bitLength(L) - 1;          // floor(log2 L)
    const s = bitLength(BigInt(e));      // floor(log2 E) + 1
    const mask = (1n << BigInt(e - s)) - 1n;
    const out = (L + mask) & ~mask;
    if (out > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError("padme: result beyond 2^53");
    return Number(out);
}

/** SPEC-v2.md 4.6 for a payload plaintext of the given length. */
export function envelopeSize(profile: number, nrecip: number, adLen: number, payloadPlaintextLen: number): number {
    const p = PROFILES.get(profile);
    if (p === undefined) throw new InvalidFormat(`unknown profile 0x${hex2(profile)}`);
    const n = payloadPlaintextLen;
    return FIXED_LEN + nrecip * p.stanzaLen + HEADER_MAC_LEN + adLen + SALT_LEN + COMMITMENT_LEN + n
        + AEAD_TAG_LEN * (Math.floor(n / CHUNK_SIZE) + 1);
}

function fixedHeader(tsMs: number, profile: number, flags: number, adLen: number, nrecip: number): Uint8Array {
    return concat(beBytes(tsMs, 6), Uint8Array.of(VARIANT, profile), beBytes(flags, 2), beBytes(adLen, 4), beBytes(nrecip, 2));
}

function shuffle<T>(a: T[]): void {
    for (let i = a.length - 1; i > 0; i--) {
        const j = randomInt(i + 1);   // node:crypto, OS CSPRNG
        [a[i], a[j]] = [a[j]!, a[i]!];
    }
}

/** SPEC-v2.md 6.1: HPKE SealBase(pkR, info = label || FIXED, aad = "", file_key). */
function makeStanza(fileKey: Uint8Array, r: RecipientPublicKey, fixed: Uint8Array, anonymous: boolean): Uint8Array {
    if (r.profile !== PROFILE_MLKEM1024) throw new Unsupported("profile 0x02 (MLKEM1024-P384) sealing");
    const pk = r.toBytes();
    const out = hpkeSealBase(pk, concat(WRAP_INFO, fixed), fileKey);
    const p = PROFILES.get(r.profile)!;
    if (out.length !== p.nenc + HPKE_CT_LEN) throw new SealV2Error("HPKE returned an unexpected length");
    const tag = anonymous ? new Uint8Array(TAG_LEN) : stanzaTag(pk, out.subarray(0, p.nenc));
    return concat(tag, out);
}

function asRecipients(profile: number, recipients: RecipientPublicKey | readonly RecipientPublicKey[]): RecipientPublicKey[] {
    const list = recipients instanceof RecipientPublicKey ? [recipients] : recipients;
    if (!Array.isArray(list)) throw new TypeError("recipients must be a RecipientPublicKey or an array of them");
    if (list.length < 1 || list.length > MAX_RECIPIENTS) throw new InvalidFormat("number of recipients outside 1..1 024");
    const seen = new Set<string>();
    for (const r of list) {
        if (!(r instanceof RecipientPublicKey)) throw new BadKey("recipients must be RecipientPublicKey objects");
        if (r.profile !== profile) {
            throw new BadKey(`recipient key of profile 0x${hex2(r.profile)} under profile 0x${hex2(profile)}`);
        }
        const k = Buffer.from(r.toBytes()).toString("hex");
        if (seen.has(k)) throw new BadKey("duplicate recipient public key");
        seen.add(k);
    }
    return [...list];
}

function asIdentities(identities: Identity | readonly Identity[]): Identity[] {
    const list = identities instanceof Identity ? [identities] : identities;
    if (!Array.isArray(list)) throw new TypeError("identities must be an Identity or an array of them");
    for (const i of list) if (!(i instanceof Identity)) throw new TypeError("identities must be Identity objects");
    return [...list];
}

function normaliseKids(kids: readonly Uint8Array[]): Uint8Array[] {
    if (!Array.isArray(kids)) throw new TypeError("signerRecipientKids must be an array of Uint8Array");
    const out = kids.map((k) => copyBytes(requireBytes("recipient kid", k))).sort(compareBytes);
    if (out.length < 1 || out.length > MAX_RECIPIENTS) throw new InvalidFormat("signer recipient list must have 1..1 024 kids");
    if (out.some((k) => k.length !== KEY_ID_LEN)) throw new InvalidFormat("a recipient kid is not 48 bytes");
    for (let i = 1; i < out.length; i++) {
        if (bytesEqual(out[i - 1]!, out[i]!)) throw new InvalidFormat("duplicate recipient kid");
    }
    return out;
}

function sigMessage(profile: number, signerKid: Uint8Array, ad: Uint8Array, kids: readonly Uint8Array[],
    mSha512: Uint8Array, mLen: number): Uint8Array {
    return concat(SIG_LABEL, Uint8Array.of(profile), signerKid, sha512(ad), beBytes(kids.length, 2), ...kids,
        mSha512, beBytes(mLen, 8));
}

// ---------------------------------------------------------------------------
// Sealing (SPEC-v2.md 10)
// ---------------------------------------------------------------------------

export interface SealOptions {
    /** Adds the ML-DSA-87 trailer (FLAGS.SIGNED). */
    signer?: SignerKey;
    /** The trailer's recipient list; default the kids of the recipients
     * (for a key from epochRecipient, the bundle's IDENTITY_KID). */
    signerRecipientKids?: readonly Uint8Array[];
    /** Padmé padding (FLAGS.PADDED); needs the message length up front. */
    pad?: boolean;
    /** Zero tags (FLAGS.ANONYMOUS); recipients trial-decrypt. */
    anonymous?: boolean;
    /** Message length; required with pad for streaming sources. */
    length?: number;
    /** TS field; default the current time; 0 hides the sealing time. */
    tsMs?: number;
}

interface SealPlan {
    profile: number;
    ad: Uint8Array;
    header: Uint8Array;
    writer: ChunkWriter;
    signer: SignerKey | null;
    kids: Uint8Array[] | null;
    trailerLen: number;
    pad: boolean;
    length: number | null;
}

/** Push-based sealer: the header (through SALT || COMMITMENT) at
 * construction, then start() / update() / finish() for the chunks. */
class Sealer {
    readonly header: Uint8Array;
    private readonly plan: SealPlan;
    private readonly mHash = sha512.create();
    private mLen = 0;

    constructor(message: { length: number | null }, recipients: RecipientPublicKey | readonly RecipientPublicKey[],
        ad: Uint8Array, profile: number, opts: SealOptions) {
        if (!Number.isInteger(profile) || !PROFILES.has(profile)) throw new InvalidFormat(`unknown profile 0x${hex2(Number(profile))}`);
        const recips = asRecipients(profile, recipients);                         // step 1
        requireBytes("ad", ad);
        if (ad.length > MAX_AD_LEN) throw new InvalidFormat("AD exceeds 65 536 bytes");
        const tsMs = opts.tsMs ?? nowMs();
        if (!Number.isSafeInteger(tsMs) || tsMs < 0 || tsMs >= 2 ** 48) throw new InvalidFormat("tsMs outside the 48-bit range");
        let kids: Uint8Array[] | null = null;
        let signer: SignerKey | null = null;
        if (opts.signer !== undefined && opts.signer !== null) {
            if (!(opts.signer instanceof SignerKey)) throw new TypeError("signer must be a SignerKey");
            signer = opts.signer;
            kids = normaliseKids(opts.signerRecipientKids ?? recips.map((r) => r.trailerKid()));
        } else if (opts.signerRecipientKids !== undefined) {
            throw new InvalidFormat("signerRecipientKids without a signer");
        }
        const trailerLen = kids === null ? 0 : TRAILER_FIXED_LEN + KEY_ID_LEN * kids.length;
        const pad = opts.pad === true;
        let length = message.length;
        if (opts.length !== undefined) length = opts.length;
        if (length !== null && (!Number.isSafeInteger(length) || length < 0)) throw new InvalidFormat("negative or non-integer length");
        if (pad && length === null) throw new InvalidFormat("pad needs the message length (opts.length)");
        if (profile === PROFILE_MLKEM1024_P384) throw new Unsupported("profile 0x02 (MLKEM1024-P384) sealing");

        const anonymous = opts.anonymous === true;
        const flags = (kids !== null ? FLAG_SIGNED : 0) | (anonymous ? FLAG_ANONYMOUS : 0) | (pad ? FLAG_PADDED : 0);
        const fixed = fixedHeader(tsMs, profile, flags, ad.length, recips.length);  // step 3
        const fileKey = randomBytes(FILE_KEY_LEN);                                  // step 2 (OS CSPRNG)
        try {
            shuffle(recips);                                                         // step 4
            const stanzas = recips.map((r) => makeStanza(fileKey, r, fixed, anonymous));
            const salt = randomBytes(SALT_LEN);                                      // step 6
            const keys = cobblestoneKeys(fileKey, salt, payloadContext(fixed.subarray(0, PREFIX_LEN), ad));
            this.header = concat(fixed, ...stanzas, headerMac(fileKey, fixed, stanzas, ad), ad, salt, keys.commitment);
            this.plan = {
                profile, ad: copyBytes(ad), header: this.header, writer: new ChunkWriter(keys.key, keys.baseNonce),
                signer, kids, trailerLen, pad, length,
            };
        } finally {
            wipe(fileKey);                                                           // step 8 (best effort)
        }
    }

    /** Payload bytes produced while starting (the padding length prefix). */
    start(out: Uint8Array[]): void {
        const p = this.plan;
        if (p.pad) p.writer.write(beBytes(p.length! + p.trailerLen, 8), out);
    }

    update(block: Uint8Array, out: Uint8Array[]): void {
        const p = this.plan;
        if (block.length === 0) return;
        this.mLen += block.length;
        if (p.length !== null && this.mLen > p.length) throw new InvalidFormat("source is longer than the declared length");
        if (this.mLen > (MAX_CHUNKS - 1) * CHUNK_SIZE) throw new InvalidFormat("message exceeds the payload limit");
        if (p.kids !== null) this.mHash.update(block);
        p.writer.write(block, out);
    }

    finish(out: Uint8Array[]): void {
        const p = this.plan;
        if (p.length !== null && this.mLen !== p.length) throw new InvalidFormat("source is shorter than the declared length");
        if (p.kids !== null) {
            const signerKid = p.signer!.keyId();
            const sig = p.signer![SIGN](sigMessage(p.profile, signerKid, p.ad, p.kids, this.mHash.digest(), this.mLen));
            p.writer.write(concat(signerKid, ...p.kids, beBytes(p.kids.length, 2), sig), out);
        }
        if (p.pad) {
            const plen = 8 + p.length! + p.trailerLen;
            let zeros = padme(plen) - plen;
            const z = new Uint8Array(Math.min(zeros, IO_BLOCK));
            while (zeros > 0) {
                const n = Math.min(zeros, IO_BLOCK);
                p.writer.write(z.subarray(0, n), out);
                zeros -= n;
            }
        }
        p.writer.finish(out);
    }
}

/** One-shot seal of an in-memory message. */
export function seal(message: Uint8Array, recipients: RecipientPublicKey | readonly RecipientPublicKey[],
    ad: Uint8Array = new Uint8Array(0), profile: number = PROFILE_MLKEM1024, opts: SealOptions = {}): Uint8Array {
    requireBytes("message", message);
    const s = new Sealer({ length: message.length }, recipients, ad, profile, opts);
    const out: Uint8Array[] = [s.header];
    s.start(out);
    s.update(message, out);
    s.finish(out);
    return concat(...out);
}

// ---------------------------------------------------------------------------
// Streams (Node)
// ---------------------------------------------------------------------------

/** Where streamed bytes go: a function (may be async) or a Node Writable. */
export type ByteSink = ((chunk: Uint8Array) => void | Promise<void>) | NodeJS.WritableStream;
/** Where streamed bytes come from: a Node Readable or any (async) iterable of Uint8Array. */
export type ByteSource = AsyncIterable<Uint8Array> | Iterable<Uint8Array>;

function toWriter(dst: ByteSink): (b: Uint8Array) => Promise<void> {
    if (typeof dst === "function") return async (b) => { await dst(b); };
    if (dst === null || typeof dst !== "object" || typeof (dst as NodeJS.WritableStream).write !== "function") {
        throw new TypeError("dst must be a function or a Writable");
    }
    const w = dst as NodeJS.WritableStream;
    return async (b) => {
        if (!w.write(b)) await once(w as unknown as NodeJS.EventEmitter, "drain");
    };
}

async function flush(write: (b: Uint8Array) => Promise<void>, out: Uint8Array[]): Promise<void> {
    for (const b of out) if (b.length > 0) await write(b);
    out.length = 0;
}

function asChunk(c: unknown): Uint8Array {
    if (!(c instanceof Uint8Array)) throw new TypeError("source must yield Uint8Array chunks (no string encoding)");
    return c;
}

/**
 * Seal the message read from `src` to `recipients`, writing the envelope to
 * `dst`, in constant memory. `opts.pad` needs `opts.length`. A source that
 * yields a different number of bytes than `opts.length` aborts with
 * InvalidFormat; on abort `dst` holds a partial, unopenable envelope.
 */
export async function sealStream(src: ByteSource, dst: ByteSink, recipients: RecipientPublicKey | readonly RecipientPublicKey[],
    ad: Uint8Array = new Uint8Array(0), profile: number = PROFILE_MLKEM1024, opts: SealOptions = {}): Promise<void> {
    const write = toWriter(dst);
    const s = new Sealer({ length: null }, recipients, ad, profile, opts);
    const out: Uint8Array[] = [s.header];
    s.start(out);
    await flush(write, out);
    for await (const c of src) {
        s.update(asChunk(c), out);
        await flush(write, out);
    }
    s.finish(out);
    await flush(write, out);
}

// ---------------------------------------------------------------------------
// Header parsing (opening step 1), no secrets
// ---------------------------------------------------------------------------

interface Header {
    fixed: Uint8Array;
    tsMs: number;
    profile: number;
    flags: number;
    adLen: number;
    nrecip: number;
    stanzas: Uint8Array[];
    mac: Uint8Array;
    ad: Uint8Array;
    length: number;
}

/** Push parser for FIXED || stanzas || HEADER_MAC || AD. */
class HeaderReader {
    private readonly q = new ByteQueue();
    private fixed: Uint8Array | null = null;
    private need: number = FIXED_LEN;

    constructor(private readonly maxAnonymous: number) {}

    /** Returns the header once complete (leftover bytes stay in `rest`). */
    push(data: Uint8Array): Header | null {
        this.q.push(data);
        if (this.fixed === null) {
            if (this.q.length < FIXED_LEN) return null;
            this.fixed = this.q.take(FIXED_LEN);
            this.need = parseFixed(this.fixed, this.maxAnonymous);
        }
        if (this.q.length < this.need) return null;
        return buildHeader(this.fixed, this.q.take(this.need));
    }

    rest(): Uint8Array {
        return this.q.takeAll();
    }

    /** Called at end of input with an incomplete header. */
    truncated(): never {
        throw new InvalidFormat(this.fixed === null ? "truncated fixed header" : "truncated header");
    }
}

/** Validates FIXED; returns the number of header bytes that follow it. */
function parseFixed(fixed: Uint8Array, maxAnonymous: number): number {
    if (fixed[6] !== VARIANT) throw new InvalidFormat(`variant byte 0x${hex2(fixed[6]!)} is not OstrakonSeal v2 (0x06)`);
    const profile = fixed[7]!;
    const p = PROFILES.get(profile);
    if (p === undefined) throw new InvalidFormat(`unknown profile 0x${hex2(profile)}`);
    const flags = beNumber(fixed.subarray(8, 10));
    if (flags & RESERVED_FLAGS) throw new InvalidFormat("reserved FLAGS bit set");
    const adLen = beNumber(fixed.subarray(10, 14));
    if (adLen > MAX_AD_LEN) throw new InvalidFormat("AD_LEN exceeds 65 536");
    const nrecip = beNumber(fixed.subarray(14, 16));
    if (nrecip < 1 || nrecip > MAX_RECIPIENTS) throw new InvalidFormat("NRECIP outside 1..1 024");
    if ((flags & FLAG_ANONYMOUS) && nrecip > maxAnonymous) {
        throw new InvalidFormat(`anonymous envelope has more than ${maxAnonymous} stanzas`);
    }
    return nrecip * p.stanzaLen + HEADER_MAC_LEN + adLen;
}

function buildHeader(fixed: Uint8Array, body: Uint8Array): Header {
    const profile = fixed[7]!;
    const p = PROFILES.get(profile)!;
    const flags = beNumber(fixed.subarray(8, 10));
    const adLen = beNumber(fixed.subarray(10, 14));
    const nrecip = beNumber(fixed.subarray(14, 16));
    const stanzas: Uint8Array[] = [];
    for (let k = 0; k < nrecip; k++) stanzas.push(body.subarray(k * p.stanzaLen, (k + 1) * p.stanzaLen));
    const o = nrecip * p.stanzaLen;
    const mac = body.subarray(o, o + HEADER_MAC_LEN);
    const ad = body.subarray(o + HEADER_MAC_LEN);
    if (flags & FLAG_ANONYMOUS) {
        for (const s of stanzas) {
            if (s[0] !== 0 || s[1] !== 0 || s[2] !== 0 || s[3] !== 0) throw new InvalidFormat("ANONYMOUS envelope with a non-zero tag");
        }
    }
    return {
        fixed, tsMs: beNumber(fixed.subarray(0, 6)), profile, flags, adLen, nrecip, stanzas, mac, ad,
        length: FIXED_LEN + body.length,
    };
}

/** Opening steps 2-5. Returns the file key and the identity that opened. */
function openHeader(h: Header, identities: Identity[]): { fileKey: Uint8Array; ident: Identity } {
    const p = PROFILES.get(h.profile)!;
    const kept = identities.filter((i) => i.profile === h.profile);
    if (kept.length === 0) throw new BadKey(`no identity of profile 0x${hex2(h.profile)}`);   // step 2
    const candidates: [Identity, Uint8Array][] = [];                                          // step 3
    if (h.flags & FLAG_ANONYMOUS) {
        for (const s of h.stanzas) for (const ident of kept) candidates.push([ident, s]);
    } else {
        for (const s of h.stanzas) {
            const enc = s.subarray(TAG_LEN, TAG_LEN + p.nenc);
            for (const ident of kept) {
                if (bytesEqual(s.subarray(0, TAG_LEN), stanzaTag(ident.publicKey.toBytes(), enc))) candidates.push([ident, s]);
            }
        }
        if (candidates.length === 0) throw new NoMatchingRecipient();
    }
    const info = concat(WRAP_INFO, h.fixed);
    for (const [ident, s] of candidates) {                                                    // step 4
        const fileKey = ident[OPEN_STANZA](s.subarray(TAG_LEN, TAG_LEN + p.nenc), info, s.subarray(TAG_LEN + p.nenc));
        if (fileKey === null) continue;
        if (fileKey.length !== FILE_KEY_LEN) throw new DecryptionError();
        // Step 5: only the first stanza that opens is checked (no retry after a MAC failure).
        if (!ctEqual(h.mac, headerMac(fileKey, h.fixed, h.stanzas, h.ad))) {
            wipe(fileKey);
            throw new DecryptionError();
        }
        return { fileKey, ident };
    }
    throw new DecryptionError();
}

// ---------------------------------------------------------------------------
// Opening (SPEC-v2.md 11)
// ---------------------------------------------------------------------------

export type SignerStatus = "unsigned" | "verified" | "unverified";

/** What a successful open reports. `signer` "unverified" means signed by
 * `signerKid`, which is not in trustedSigners: never treat it as
 * authenticated. */
export interface OpenResult {
    profile: number;
    flags: number;
    tsMs: number;
    ad: Uint8Array;
    nrecip: number;
    recipientKid: Uint8Array;
    messageLength: number;
    signer: SignerStatus;
    signerKid: Uint8Array | null;
}

export interface OpenOptions {
    trustedSigners?: readonly SignerPublicKey[];
    /** Fail with SignerError unless the envelope is signed by a trusted signer. */
    requireSigner?: boolean;
    /**
     * TRUSTED INPUT (issue I7): the recipient kid recorded in the opener's own
     * archive record when it re-wrapped its own envelope to an archive key
     * (SPEC-v2.md 9.3 step 3). Never a kid received with the envelope or from
     * its sender. Refused (InvalidFormat) together with an epoch identity.
     */
    recipientKid?: Uint8Array;
    /** This opener's bound for ANONYMOUS envelopes (default 1 024). */
    maxAnonymousStanzas?: number;
}

/** Removes padding and holds back the signer trailer (SPEC-v2.md 9). */
class Framer {
    pLen = 0;
    private prefix: Uint8Array = new Uint8Array(0);
    private bodyLen: number | null = null;
    private bodySeen = 0;
    private padOk = true;
    hold: Uint8Array = new Uint8Array(0);
    readonly mHash = sha512.create();
    mLen = 0;

    constructor(private readonly emit: (b: Uint8Array) => void, private readonly padded: boolean,
        private readonly signed: boolean) {}

    feed(data: Uint8Array): void {
        this.pLen += data.length;
        if (!this.padded) {
            this.body(data);
            return;
        }
        if (this.bodyLen === null) {
            const need = 8 - this.prefix.length;
            this.prefix = concat(this.prefix, data.subarray(0, need));
            data = data.subarray(Math.min(need, data.length));
            if (this.prefix.length < 8) return;
            this.bodyLen = Number(beBigint(this.prefix));
        }
        const take = Math.min(data.length, this.bodyLen - this.bodySeen);
        const body = data.subarray(0, take);
        const padding = data.subarray(take);
        this.bodySeen += take;
        for (const b of padding) if (b !== 0) this.padOk = false;
        this.body(body);
    }

    private body(data: Uint8Array): void {
        if (!this.signed) {
            this.release(data);
            return;
        }
        if (data.length === 0) return;
        const all = concat(this.hold, data);
        const excess = all.length - TRAILER_MAX_LEN;
        if (excess > 0) {
            this.release(all.subarray(0, excess));
            this.hold = all.slice(excess);
        } else {
            this.hold = all;
        }
    }

    release(data: Uint8Array): void {
        if (data.length === 0) return;
        this.mHash.update(data);
        this.mLen += data.length;
        this.emit(data.slice());
    }

    checkPadding(): void {
        if (!this.padded) return;
        const ok = this.bodyLen !== null && 8 + this.bodyLen <= this.pLen
            && this.pLen === padme(Math.min(8 + this.bodyLen, Number.MAX_SAFE_INTEGER)) && this.padOk;
        if (!ok) throw new DecryptionError();
    }
}

function trustedMap(trusted: readonly SignerPublicKey[] | undefined): Map<string, SignerPublicKey> {
    const out = new Map<string, SignerPublicKey>();
    if (trusted === undefined || trusted === null) return out;
    if (!Array.isArray(trusted)) throw new TypeError("trustedSigners must be an array of SignerPublicKey");
    for (const pk of trusted) {
        if (!(pk instanceof SignerPublicKey)) throw new TypeError("trustedSigners must hold SignerPublicKey objects");
        out.set(Buffer.from(pk.keyId()).toString("hex"), pk);
    }
    return out;
}

function finishTrailer(f: Framer, h: Header, trusted: Map<string, SignerPublicKey>, myKid: Uint8Array,
    requireSigner: boolean): { status: SignerStatus; signerKid: Uint8Array } {
    const hold = f.hold;
    if (hold.length < TRAILER_MIN_LEN) throw new SignerError("signer trailer too short");
    const sig = hold.subarray(hold.length - MLDSA87_SIG_LEN);
    const n = beNumber(hold.subarray(hold.length - MLDSA87_SIG_LEN - 2, hold.length - MLDSA87_SIG_LEN));
    if (n < 1 || n > MAX_RECIPIENTS) throw new SignerError("signer trailer recipient count outside 1..1 024");
    const tlen = TRAILER_FIXED_LEN + KEY_ID_LEN * n;
    if (hold.length < tlen) throw new SignerError("signer trailer too short");
    const trailer = hold.subarray(hold.length - tlen);
    const signerKid = trailer.slice(0, KEY_ID_LEN);
    const kids: Uint8Array[] = [];
    for (let k = 0; k < n; k++) kids.push(trailer.subarray(KEY_ID_LEN * (k + 1), KEY_ID_LEN * (k + 2)));
    for (let k = 1; k < n; k++) {
        if (compareBytes(kids[k - 1]!, kids[k]!) >= 0) throw new SignerError("signer trailer recipient kids not strictly ascending");
    }
    const rest = hold.subarray(0, hold.length - tlen);
    const mHash = f.mHash.clone();
    mHash.update(rest);
    const mLen = f.mLen + rest.length;
    const pk = trusted.get(Buffer.from(signerKid).toString("hex"));
    if (pk !== undefined && !pk[VERIFY](sig, sigMessage(h.profile, signerKid, h.ad, kids, mHash.digest(), mLen))) {
        throw new SignerError("signature does not verify");
    }
    if (!kids.some((k) => bytesEqual(k, myKid))) throw new SignerError("this recipient is not in the signer's recipient list");
    if (pk === undefined && requireSigner) throw new SignerError("signer is not trusted");
    f.release(rest);
    return { status: pk !== undefined ? "verified" : "unverified", signerKid };
}

/** Push-based opener: push() envelope bytes, end() for the result. */
class Opener {
    private readonly reader: HeaderReader;
    private readonly trusted: Map<string, SignerPublicKey>;
    private readonly identities: Identity[];
    private readonly expectedAd: Uint8Array;
    private readonly requireSigner: boolean;
    private readonly recipientKid: Uint8Array | null;
    private h: Header | null = null;
    private ident: Identity | null = null;
    private framer: Framer | null = null;
    private chunks: ChunkOpener | null = null;
    private sink: (b: Uint8Array) => void = () => {};

    constructor(identities: Identity | readonly Identity[], expectedAd: Uint8Array, opts: OpenOptions) {
        this.trusted = trustedMap(opts.trustedSigners);
        this.identities = asIdentities(identities);
        this.expectedAd = copyBytes(requireBytes("expectedAd", expectedAd));
        this.requireSigner = opts.requireSigner === true;
        this.recipientKid = null;
        if (opts.recipientKid !== undefined && opts.recipientKid !== null) {
            const kid = requireBytes("recipientKid", opts.recipientKid);
            if (kid.length !== KEY_ID_LEN) throw new InvalidFormat("recipientKid must be 48 bytes");
            if (this.identities.some((i) => i.isEpoch)) {
                throw new InvalidFormat("recipientKid cannot be supplied for an epoch identity (its kid is derived from the verified bundle)");
            }
            this.recipientKid = copyBytes(kid);
        }
        const maxAnon = opts.maxAnonymousStanzas ?? MAX_RECIPIENTS;
        if (!Number.isInteger(maxAnon) || maxAnon < 1) throw new TypeError("maxAnonymousStanzas must be a positive integer");
        this.reader = new HeaderReader(maxAnon);
    }

    push(data: Uint8Array, emit: (b: Uint8Array) => void): void {
        this.sink = emit;
        if (this.chunks !== null) {
            this.chunks.push(data);
            return;
        }
        const h = this.reader.push(data);
        if (h === null) return;
        const { fileKey, ident } = openHeader(h, this.identities);                       // steps 1-5
        try {
            // Step 6: lengths are public; bytes compared in constant time.
            if (!ctEqual(h.ad, this.expectedAd)) throw new DecryptionError();
            this.h = h;
            this.ident = ident;
            this.framer = new Framer((b) => this.sink(b), (h.flags & FLAG_PADDED) !== 0, (h.flags & FLAG_SIGNED) !== 0);
            const framer = this.framer;
            this.chunks = new ChunkOpener(fileKey, payloadContext(h.fixed.subarray(0, PREFIX_LEN), h.ad),
                (pt) => framer.feed(pt));
        } finally {
            wipe(fileKey);
        }
        this.chunks.push(this.reader.rest());                                              // steps 7-8
    }

    end(emit: (b: Uint8Array) => void): OpenResult {
        this.sink = emit;
        if (this.chunks === null) this.reader.truncated();
        this.chunks!.end();
        const f = this.framer!, h = this.h!;
        f.checkPadding();                                                                  // step 9
        const myKid = this.recipientKid ?? this.ident!.recipientKid;
        let status: SignerStatus = "unsigned";
        let signerKid: Uint8Array | null = null;
        if (h.flags & FLAG_SIGNED) {
            ({ status, signerKid } = finishTrailer(f, h, this.trusted, myKid, this.requireSigner));
        } else if (this.requireSigner) {
            throw new SignerError("envelope is not signed");
        }
        return {
            profile: h.profile, flags: h.flags, tsMs: h.tsMs, ad: h.ad.slice(), nrecip: h.nrecip,
            recipientKid: myKid.slice(), messageLength: f.mLen, signer: status, signerKid,
        };
    }
}

/**
 * One-shot open. Returns the message and the result; nothing on failure.
 * `identities` is one Identity or an array; `expectedAd` must equal the
 * envelope's AD (compared in constant-time style).
 */
export function openEnvelope(envelope: Uint8Array, identities: Identity | readonly Identity[], expectedAd: Uint8Array,
    opts: OpenOptions = {}): { message: Uint8Array; result: OpenResult } {
    requireBytes("envelope", envelope);
    const o = new Opener(identities, expectedAd, opts);
    const out: Uint8Array[] = [];
    o.push(envelope, (b) => out.push(b));
    const result = o.end((b) => out.push(b));
    return { message: concat(...out), result };
}

/**
 * Open an envelope from `src`, streaming the message to `dst`.
 *
 * WARNING (SPEC-v2.md 11, "Release of plaintext"): bytes reach `dst` as
 * soon as their chunk verifies, after the header MAC, AD and payload
 * commitment verified. A failure at a later chunk, in the padding or in the
 * signer trailer rejects the promise and INVALIDATES everything already
 * written; the caller must discard it. With FLAGS.SIGNED the last 53 829
 * message bytes are held back until the signature verified. Use openFile()
 * (temporary name + rename) or openEnvelope() to never see unauthenticated
 * output.
 */
export async function openStream(src: ByteSource, dst: ByteSink, identities: Identity | readonly Identity[],
    expectedAd: Uint8Array, opts: OpenOptions = {}): Promise<OpenResult> {
    const write = toWriter(dst);
    const o = new Opener(identities, expectedAd, opts);
    const out: Uint8Array[] = [];
    for await (const c of src) {
        o.push(asChunk(c), (b) => out.push(b));
        await flush(write, out);
    }
    const result = o.end((b) => out.push(b));
    await flush(write, out);
    return result;
}

/**
 * Open the envelope at `srcPath` into `dstPath` (SPEC-v2.md 11, the default
 * file API): the message is written to a temporary file (mode 0600) in the
 * destination directory and renamed to `dstPath` only after the final chunk
 * (and, if signed, the signature and recipient binding) verified; on any
 * failure the temporary file is removed and `dstPath` is untouched.
 */
export async function openFile(srcPath: string, dstPath: string, identities: Identity | readonly Identity[],
    expectedAd: Uint8Array, opts: OpenOptions = {}): Promise<OpenResult> {
    const dir = dirname(resolve(dstPath));
    const tmp = join(dir, `.${basename(dstPath)}.${randomBytes(8).toString("hex")}.partial`);
    const fh = await fsp.open(tmp, "wx", 0o600);
    let closed = false;
    try {
        const result = await openStream(createReadStream(srcPath), async (b) => {
            let off = 0;
            while (off < b.length) {
                const { bytesWritten } = await fh.write(b, off, b.length - off);
                off += bytesWritten;
            }
        }, identities, expectedAd, opts);
        await fh.sync();
        await fh.close();
        closed = true;
        await fsp.rename(tmp, dstPath);
        return result;
    } catch (e) {
        if (!closed) await fh.close().catch(() => {});
        await fsp.unlink(tmp).catch(() => {});
        throw e;
    }
}

// ---------------------------------------------------------------------------
// Re-wrapping (SPEC-v2.md 12)
// ---------------------------------------------------------------------------

/** Push-based re-wrapper: steps 1-5 and the payload-commitment check, then a
 * new header and the payload copied byte for byte. */
class Rewrapper {
    private readonly reader: HeaderReader;
    private readonly identities: Identity[];
    private stage: "header" | "commitment" | "copy" = "header";
    private h: Header | null = null;
    private fileKey: Uint8Array | null = null;
    private newRecipients: RecipientPublicKey[] = [];
    private readonly q = new ByteQueue();

    constructor(identities: Identity | readonly Identity[], private readonly recipients: RecipientPublicKey | readonly RecipientPublicKey[],
        opts: { maxAnonymousStanzas?: number }) {
        this.identities = asIdentities(identities);
        this.reader = new HeaderReader(opts.maxAnonymousStanzas ?? MAX_RECIPIENTS);
    }

    push(data: Uint8Array, out: Uint8Array[]): void {
        if (this.stage === "copy") {
            out.push(data);
            return;
        }
        if (this.stage === "header") {
            const h = this.reader.push(data);
            if (h === null) return;
            const { fileKey } = openHeader(h, this.identities);
            this.fileKey = fileKey;
            try {
                this.newRecipients = asRecipients(h.profile, this.recipients);
            } catch (e) {
                wipe(fileKey);
                throw e;
            }
            this.h = h;
            this.stage = "commitment";
            data = this.reader.rest();
        }
        this.q.push(data);
        if (this.q.length < SALT_LEN + COMMITMENT_LEN) return;
        const head = this.q.take(SALT_LEN + COMMITMENT_LEN);
        const h = this.h!, fileKey = this.fileKey!;
        try {
            const keys = cobblestoneKeys(fileKey, head.subarray(0, SALT_LEN), payloadContext(h.fixed.subarray(0, PREFIX_LEN), h.ad));
            wipe(keys.key);
            if (!ctEqual(head.subarray(SALT_LEN), keys.commitment)) throw new DecryptionError();
            const fixed2 = concat(h.fixed.subarray(0, PREFIX_LEN), beBytes(this.newRecipients.length, 2));
            const order = [...this.newRecipients];
            shuffle(order);
            const anonymous = (h.flags & FLAG_ANONYMOUS) !== 0;
            const stanzas = order.map((r) => makeStanza(fileKey, r, fixed2, anonymous));
            out.push(concat(fixed2, ...stanzas, headerMac(fileKey, fixed2, stanzas, h.ad), h.ad), head);
        } finally {
            wipe(fileKey);
            this.fileKey = null;
        }
        this.stage = "copy";
        const rest = this.q.takeAll();
        if (rest.length > 0) out.push(rest);
    }

    end(): void {
        if (this.stage === "header") this.reader.truncated();
        if (this.stage === "commitment") {
            wipe(this.fileKey);
            throw new DecryptionError();
        }
    }
}

/** One-shot re-wrap: the same file key wrapped to `newRecipients` under
 * FIXED' (NRECIP changed, every other field kept); the payload is copied
 * byte for byte. The ANONYMOUS flag is kept. */
export function rewrap(envelope: Uint8Array, identities: Identity | readonly Identity[],
    newRecipients: RecipientPublicKey | readonly RecipientPublicKey[], opts: { maxAnonymousStanzas?: number } = {}): Uint8Array {
    requireBytes("envelope", envelope);
    const r = new Rewrapper(identities, newRecipients, opts);
    const out: Uint8Array[] = [];
    r.push(envelope, out);
    r.end();
    return concat(...out);
}

/** Streaming re-wrap. Forward secrecy (SPEC-v2.md 13): a recipient re-wraps
 * each envelope received under an epoch key to its archive key, records
 * `identity.recipientKid` in its own archive record, and destroys the epoch
 * seed at NOT_AFTER plus its grace period. */
export async function rewrapStream(src: ByteSource, dst: ByteSink, identities: Identity | readonly Identity[],
    newRecipients: RecipientPublicKey | readonly RecipientPublicKey[], opts: { maxAnonymousStanzas?: number } = {}): Promise<void> {
    const write = toWriter(dst);
    const r = new Rewrapper(identities, newRecipients, opts);
    const out: Uint8Array[] = [];
    for await (const c of src) {
        r.push(asChunk(c), out);
        await flush(write, out);
    }
    r.end();
}

// ---------------------------------------------------------------------------
// Inspection
// ---------------------------------------------------------------------------

/** Public header fields. NOTHING here is authenticated. */
export interface Inspection {
    tsMs: number;
    profile: number;
    flags: number;
    signed: boolean;
    anonymous: boolean;
    padded: boolean;
    nrecip: number;
    tags: Uint8Array[];
    ad: Uint8Array;
    headerLength: number;
    payloadLength: number;
    /** Per recipient given: the stanza indices whose tag matches it. */
    matchingStanzas: number[][];
}

/** Parse the header without secrets. With `recipients`, also report the
 * stanza indices whose tag matches each recipient public key (what anyone
 * holding that public key can learn, SPEC-v2.md 19). */
export function inspect(envelope: Uint8Array, recipients: readonly RecipientPublicKey[] = []): Inspection {
    requireBytes("envelope", envelope);
    const reader = new HeaderReader(MAX_RECIPIENTS);
    const h = reader.push(envelope);
    if (h === null) return reader.truncated();
    const p = PROFILES.get(h.profile)!;
    const matches: number[][] = [];
    if (!(h.flags & FLAG_ANONYMOUS)) {
        for (const r of recipients) {
            if (!(r instanceof RecipientPublicKey)) throw new TypeError("recipients must be RecipientPublicKey objects");
            if (r.profile !== h.profile) {
                matches.push([]);
                continue;
            }
            const pk = r.toBytes();
            const m: number[] = [];
            h.stanzas.forEach((s, k) => {
                if (bytesEqual(s.subarray(0, TAG_LEN), stanzaTag(pk, s.subarray(TAG_LEN, TAG_LEN + p.nenc)))) m.push(k);
            });
            matches.push(m);
        }
    }
    return {
        tsMs: h.tsMs, profile: h.profile, flags: h.flags, signed: (h.flags & FLAG_SIGNED) !== 0,
        anonymous: (h.flags & FLAG_ANONYMOUS) !== 0, padded: (h.flags & FLAG_PADDED) !== 0, nrecip: h.nrecip,
        tags: h.stanzas.map((s) => s.slice(0, TAG_LEN)), ad: h.ad.slice(), headerLength: h.length,
        payloadLength: envelope.length - h.length, matchingStanzas: matches,
    };
}
