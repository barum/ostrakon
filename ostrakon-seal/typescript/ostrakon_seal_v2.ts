// SPDX-License-Identifier: Apache-2.0

/**
 * OstrakonSeal v2 DRAFT — TypeScript port, profiles 0x01 (TSEAL-00095,
 * remediation V2.13) and 0x02 (TSEAL-00115).
 *
 * **DRAFT. Do not seal data you need to keep with this module.** It follows
 * ../SPEC-v2.md (draft-00) and the Python draft reference
 * ../python/ostrakon_seal_v2.py. Variant byte 0x06 is *draft* in
 * ../../REGISTRY.md; every OstrakonSeal v1 decoder rejects it, and the wire
 * format may still change until the freeze gates of remediation task V2.12
 * are met. Until then SPEC-v2.md outranks this file, and where this file and
 * the Python reference disagree, this file is the bug.
 *
 * Shipped in the npm package as the subpath export "ostrakon-seal/v2"
 * (TSEAL-00118, owner decision 2026-12-12), marked draft and unfrozen: not
 * covered by the package's semver, and the wire format may change until
 * V2.12. The internal primitive layer ostrakon_seal_v2_core.ts (with the test
 * seams) ships as a file but is not in the "exports" map.
 *
 * What it implements (SPEC-v2.md section in brackets), for profile 0x01
 * (HPKE KEM 0x0042 ML-KEM-1024, HKDF-SHA384, AES-256-GCM) and profile 0x02
 * (HPKE KEM 0x0051 MLKEM1024-P384, same KDF and AEAD) [3]:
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
 * TSEAL-00102 (fixes from an internal AI adversarial review of the draft,
 * not the external review of V2.11/V2.12): tagged-mode bound
 * MAX_TAGGED_CANDIDATES = 4 [6.5]; maxAnonymousStanzas with one meaning
 * (undefined = 1 024, 0 refuses every anonymous envelope) [6.3]; recipient
 * binding only for a verified trailer [9.3]; a supplied recipientKid needs
 * exactly one identity [9.3, 11]; EpochBundle exposes EPOCH_PK only as bytes,
 * epochRecipient keys carry their window and seal/rewrap re-check it
 * against the real clock (never a caller-supplied now), EpochPolicy.previous
 * with equal-SEQ comparison of the signed part only [10, 13]; declared-length checks and a bigint
 * padding check [9.2, 10]; openFile's temporary file exclusive, 0600,
 * fsync'ed [11]; key material wiped on every ChunkOpener path.
 *
 * Profile 0x02 (KEM 0x0051 MLKEM1024-P384, TSEAL-00115, owner decision
 * ../../docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md): built
 * against draft-ietf-hpke-pq-05, draft like the rest of v2 (the D15 freeze
 * rule is unchanged). The KEM is composed in ostrakon_seal_v2_core.ts from
 * @noble/post-quantum ML-KEM-1024, @noble/curves P-384 and @noble/hashes
 * SHAKE-256 / SHA3-256 exactly as Go's crypto/hpke and the Python reference:
 * the 32-byte seed is the private-key interchange form, recipient keys pass
 * the FIPS 203 check and a P-384 point check (BadKey), and the P-384 half of
 * every HPKE_ENC is validated from public bytes before any KEM step (a
 * failed candidate, issue I2). Seal, open, rewrap, inspect, random access
 * and epoch keys work for it as for profile 0x01.
 *
 *   - random-access opening [11, "Random access"] (TSEAL-00105):
 *     openRandomAccess / RandomAccessReader.readAt, as Python
 *     open_random_access, Go OpenRandomAccess and Rust open_random_access
 *     (TSEAL-00099); no signer is verified or reported.
 *
 * Not implemented: decapsulator identities [14].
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
import { constants as fsConstants, createReadStream } from "node:fs";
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
    MAX_PAYLOAD_PLAINTEXT, MAX_TAGGED_CANDIDATES, KEY_ID_LEN, KEY_ID_ALG_ML_DSA_87, MLDSA87_SEED_LEN, MLDSA87_PK_LEN, MLDSA87_SIG_LEN,
    TRAILER_FIXED_LEN, TRAILER_MIN_LEN, TRAILER_MAX_LEN, MLKEM1024_PK_LEN, MLKEM1024_SEED_LEN,
    P384_POINT_LEN, PROFILES, KEY_ID_LABEL, WRAP_INFO, SIG_LABEL, EPOCH_LABEL,
    SealV2Error, InvalidFormat, BadKey, NoMatchingRecipient, DecryptionError, SignerError, Unsupported,
    ByteQueue, ChunkOpener, ChunkWriter, beBigint, beBytes, beNumber, bytesEqual, canonical12,
    cobblestoneKeys, compareBytes, concat, copyBytes, ctEqual, headerMac, hpkeOpenBase, hpkeSealBase,
    hpkeOpenBaseP384, hpkeSealBaseP384, mlkem1024P384FromSeed, MLKEM1024_P384_SEED_LEN, type Mlkem1024P384Key,
    payloadContext, stanzaTag, wipe, epochNowUnix, SEALED_CHUNK, openChunk,
} from "./ostrakon_seal_v2_core.js";

export {
    VARIANT, PROFILE_MLKEM1024, PROFILE_MLKEM1024_P384, FLAG_SIGNED, FLAG_ANONYMOUS, FLAG_PADDED,
    FIXED_LEN, PREFIX_LEN, TAG_LEN, HPKE_CT_LEN, HEADER_MAC_LEN, FILE_KEY_LEN, SALT_LEN,
    COMMITMENT_LEN, CHUNK_SIZE, AEAD_TAG_LEN, MAX_AD_LEN, MAX_RECIPIENTS, MAX_CHUNKS, MAX_PAYLOAD_PLAINTEXT,
    MAX_TAGGED_CANDIDATES, KEY_ID_LEN,
    KEY_ID_ALG_ML_DSA_87, MLDSA87_SEED_LEN, MLDSA87_PK_LEN, MLDSA87_SIG_LEN, TRAILER_FIXED_LEN,
    TRAILER_MIN_LEN, TRAILER_MAX_LEN, MLKEM1024_PK_LEN, MLKEM1024_SEED_LEN, MLKEM1024_P384_SEED_LEN,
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
const CHECK_WINDOW = Symbol("check epoch window");
const WIPE = Symbol("wipe");

/** What an epoch recipient carries from its verified bundle (SPEC-v2.md 13). */
interface EpochWindow {
    identityKid: Uint8Array;
    notBefore: bigint;
    notAfter: bigint;
}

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
 * point), sealable since TSEAL-00115.
 */
export class RecipientPublicKey {
    readonly profile: number;
    readonly #bytes: Uint8Array;
    readonly #epoch: EpochWindow | null;

    constructor(token: symbol, profile: number, data: Uint8Array, epoch: EpochWindow | null) {
        if (token !== CTOR) throw new TypeError("use RecipientPublicKey.fromBytes() or epochRecipient()");
        this.profile = profile;
        this.#bytes = data;
        this.#epoch = epoch;
    }

    /** NOT_BEFORE / NOT_AFTER of the verified bundle (Unix seconds), else null. */
    get epochWindow(): { notBefore: bigint; notAfter: bigint } | null {
        return this.#epoch === null ? null : { notBefore: this.#epoch.notBefore, notAfter: this.#epoch.notAfter };
    }

    /** SPEC-v2.md 10 step 1 (TSEAL-00102, review B11): an epoch recipient is
     * sealable only while NOT_BEFORE <= now < NOT_AFTER, with `now` ALWAYS
     * the real clock read at sealing time (a `now` given to epochRecipient()
     * is used for bundle verification only and is not stored). The only
     * other clock is the internal test seam setEpochNowForTesting() in
     * ostrakon_seal_v2_core.ts, outside the package exports. BadKey. */
    [CHECK_WINDOW](): void {
        const e = this.#epoch;
        if (e === null) return;
        const now = epochNowUnix();
        if (!(e.notBefore <= now && now < e.notAfter)) {
            throw new BadKey("epoch recipient is expired or not yet valid (NOT_BEFORE <= now < NOT_AFTER)");
        }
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
        return this.#epoch === null ? null : this.#epoch.identityKid.slice();
    }

    equals(other: unknown): boolean {
        return other instanceof RecipientPublicKey && other.profile === this.profile
            && bytesEqual(other.toBytes(), this.#bytes);
    }

    /** The kid listed for this recipient in a signer trailer (9.3). */
    trailerKid(): Uint8Array {
        return this.#epoch !== null ? this.#epoch.identityKid.slice() : this.keyId();
    }
}

/**
 * A recipient private key (what an opener supplies), imported and exported
 * as its seed (SPEC-v2.md 3.2): profile 0x01 the 64-byte FIPS 203 seed
 * d || z, profile 0x02 the 32-byte draft-ietf-hpke-pq MLKEM1024-P384 seed
 * (expanded as Go's crypto/hpke, TSEAL-00115). The expanded key is kept in
 * a private field; the object does not serialise its secrets.
 */
export class Identity {
    readonly profile: number;
    readonly publicKey: RecipientPublicKey;
    readonly #sk: Uint8Array | null;               // profile 0x01: expanded ML-KEM-1024 key
    readonly #hybrid: Mlkem1024P384Key | null;     // profile 0x02: expanded MLKEM1024-P384 key
    readonly #seed: Uint8Array;
    readonly #epochKid: Uint8Array | null;

    constructor(token: symbol, profile: number, seed: Uint8Array, epochKid: Uint8Array | null) {
        if (token !== CTOR) throw new TypeError("use Identity.fromSeed() or Identity.generate()");
        let pk: Uint8Array;
        if (profile === PROFILE_MLKEM1024_P384) {
            this.#hybrid = mlkem1024P384FromSeed(seed);
            this.#sk = null;
            pk = this.#hybrid.publicKey.slice();
            checkRecipientBytes(profile, pk);   // the same checks a sender's key passes
        } else {
            const { publicKey, secretKey } = ml_kem1024.keygen(seed);
            this.#sk = secretKey;
            this.#hybrid = null;
            pk = publicKey;
        }
        this.profile = profile;
        this.#seed = seed;
        this.#epochKid = epochKid;
        this.publicKey = new RecipientPublicKey(CTOR, profile, pk, null);
    }

    /** A fresh identity from an OS-CSPRNG seed (64 bytes for profile 0x01,
     * 32 for profile 0x02). */
    static generate(profile: number = PROFILE_MLKEM1024): Identity {
        if (profile === PROFILE_MLKEM1024_P384) return Identity.fromSeed(profile, randomBytes(MLKEM1024_P384_SEED_LEN));
        return Identity.fromSeed(profile, randomBytes(MLKEM1024_SEED_LEN));
    }

    /** Import from the seed: 64 bytes for profile 0x01, 32 for profile
     * 0x02. Unknown profile: InvalidFormat; any other length (an expanded key
     * included): BadKey. */
    static fromSeed(profile: number, seed: Uint8Array): Identity {
        requireBytes("seed", seed);
        if (profile === PROFILE_MLKEM1024_P384) {
            if (seed.length !== MLKEM1024_P384_SEED_LEN) {
                throw new BadKey(`profile 0x02 private key is the 32-byte seed, got ${seed.length} bytes`);
            }
            return new Identity(CTOR, profile, copyBytes(seed), null);
        }
        if (profile !== PROFILE_MLKEM1024) throw new InvalidFormat(`unknown profile 0x${hex2(profile)}`);
        if (seed.length !== MLKEM1024_SEED_LEN) {
            throw new BadKey(`profile 0x01 private key is the 64-byte seed, got ${seed.length} bytes`);
        }
        return new Identity(CTOR, profile, copyBytes(seed), null);
    }

    /**
     * An epoch identity (SPEC-v2.md 13): the epoch private key from its seed,
     * bound to the bundle that published its public key. The bundle's
     * signature, version and IDENTITY_KID are verified against `pinned`, and
     * the seed must derive the bundle's EPOCH_PK; any failure is BadKey. The
     * validity window is NOT checked (a recipient may open until it destroys
     * the seed). The identity's recipientKid is the bundle's IDENTITY_KID,
     * derived here, never supplied per envelope (issue I7).
     *
     * Opener-side checks (SPEC-v2.md 13, TSEAL-00102): the bundle is re-parsed
     * from its bytes (BVER = 0x01, structure), its signature verified under
     * the pinned key named by IDENTITY_KID, its PROFILE is the profile the
     * seed is imported under (0x01: 64-byte seed, 0x02: 32-byte seed),
     * and the seed's public key equals EPOCH_PK byte for byte. The
     * intermediate key used for the comparison is wiped (B13).
     */
    static fromEpochSeed(seed: Uint8Array, bundle: EpochBundle | Uint8Array, pinned: SignerPublicKey | readonly SignerPublicKey[]): Identity {
        const b = verifyBundle(bundle, pinned, null, null, null, null, undefined);
        const plain = Identity.fromSeed(b.profile, seed);
        try {
            if (plain.profile !== b.profile || !bytesEqual(plain.publicKey.toBytes(), b.epochPublicKeyBytes())) {
                throw new BadKey("epoch seed does not derive the bundle's epoch public key");
            }
        } finally {
            plain[WIPE]();
        }
        return new Identity(CTOR, b.profile, copyBytes(seed), b.identityKid.slice());
    }

    /** Best-effort erase of the private key material (module-private). */
    [WIPE](): void {
        wipe(this.#sk, this.#seed, this.#hybrid?.dkPQ, this.#hybrid?.skT);
    }

    /** The seed (the only private-key interchange form): 64 bytes for
     * profile 0x01, 32 for profile 0x02. */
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
        if (this.#hybrid !== null) return hpkeOpenBaseP384(this.#hybrid, enc, info, new Uint8Array(0), ct);
        return hpkeOpenBase(this.#sk!, enc, info, new Uint8Array(0), ct);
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
 * The epoch public key of a parsed bundle is exposed only as raw bytes
 * (epochPublicKeyBytes()), never as a RecipientPublicKey the sealing
 * functions accept: epochRecipient() is the only way to get a sealable epoch
 * key (SPEC-v2.md 13, TSEAL-00102, review B5). Objects are made only by
 * fromBytes() and issueEpochKey().
 *
 * EPOCH_BUNDLE = BVER(1)=0x01 || PROFILE(1) || IDENTITY_KID(48) ||
 *                NOT_BEFORE(8) || NOT_AFTER(8) || SEQ(8) || EPOCH_PK(Npk) || BSIG(4 627)
 */
export class EpochBundle {
    readonly #epochPk: Uint8Array;

    constructor(
        token: symbol,
        readonly version: number,
        readonly profile: number,
        readonly identityKid: Uint8Array,
        readonly notBefore: bigint,
        readonly notAfter: bigint,
        readonly seq: bigint,
        epochPk: Uint8Array,
        readonly signature: Uint8Array,
    ) {
        if (token !== CTOR) throw new TypeError("use EpochBundle.fromBytes()");
        this.#epochPk = epochPk;
    }

    /** EPOCH_PK as bytes. Unverified: not a key to seal to (use epochRecipient()). */
    epochPublicKeyBytes(): Uint8Array {
        return this.#epochPk.slice();
    }

    signedPart(): Uint8Array {
        return concat(Uint8Array.of(this.version, this.profile), this.identityKid, beBytes(this.notBefore, 8),
            beBytes(this.notAfter, 8), beBytes(this.seq, 8), this.#epochPk);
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
        const pk = copyBytes(data.subarray(o, o + p.npk));
        checkRecipientBytes(profile, pk);                                             // BadKey
        return new EpochBundle(CTOR, bver, profile, kid, nb, na, seq, pk, copyBytes(data.subarray(o + p.npk)));
    }
}

/** Always re-parses from the bytes, so an EpochBundle argument is held to
 * exactly the same structural checks as wire bytes. */
function parseBundle(bundle: EpochBundle | Uint8Array): EpochBundle {
    return EpochBundle.fromBytes(bundle instanceof EpochBundle ? bundle.toBytes() : bundle);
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
    previous: EpochBundle | Uint8Array | undefined,
): EpochBundle {
    const b = parseBundle(bundle);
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
        throw new BadKey("epoch bundle SEQ is below the highest seen for this (identity, profile)");
    }
    if (previous !== undefined && previous !== null) checkPrevious(b, previous);
    return b;
}

/** SPEC-v2.md 13 "Rollback" (TSEAL-00102): SEQ is scoped per (identity,
 * profile). `previous` is the bundle the caller last accepted for this
 * (identity, profile); it is only parsed, not re-verified (the caller
 * verified it when it accepted it). With an equal SEQ only the signed part
 * (every byte but the trailing BSIG) is compared: a hedged ML-DSA-87
 * re-signature of the same content has a different BSIG and is accepted. */
function checkPrevious(b: EpochBundle, previous: EpochBundle | Uint8Array): void {
    if (!(previous instanceof EpochBundle) && !(previous instanceof Uint8Array)) {
        throw new TypeError("policy.previous must be an EpochBundle or a Uint8Array");
    }
    const prev = parseBundle(previous);                                                // BadKey
    if (prev.profile !== b.profile || !bytesEqual(prev.identityKid, b.identityKid)) {
        throw new InvalidFormat("previous epoch bundle is for another (identity, profile)");
    }
    if (b.seq < prev.seq) throw new BadKey("epoch bundle SEQ is below the highest seen for this (identity, profile)");
    if (b.seq === prev.seq && !bytesEqual(b.signedPart(), prev.signedPart())) {
        throw new BadKey("epoch bundle has the same SEQ as the previous bundle for this (identity, profile) but different signed content");
    }
}

export interface EpochPolicy {
    /** Unix seconds for verifying the bundle's window; default the current
     * time. Used for this verification only: it is NOT stored in the key
     * epochRecipient() returns, and seal / rewrap always re-check the window
     * against the real clock (TSEAL-00102). */
    now?: number | bigint;
    /** Maximum NOT_AFTER - NOT_BEFORE in seconds; default 8 days. */
    maxLifetime?: number | bigint;
    /** Highest SEQ the caller has seen for this identity and profile (rollback floor); default 0. */
    minSeq?: number | bigint;
    /**
     * The bundle the caller last accepted for this (identity, profile)
     * (TSEAL-00102). SEQ is scoped per (identity, profile). A new bundle with
     * a lower SEQ, or with an equal SEQ and a different signed part, is
     * BadKey; an equal SEQ with the same signed part is accepted even if the
     * signature bytes differ (hedged re-signature). A previous bundle that does not parse is
     * BadKey; one for another IDENTITY_KID or PROFILE is InvalidFormat (a
     * caller error). A sender that remembers nothing cannot detect rollback:
     * an older bundle stays usable until its NOT_AFTER, up to maxLifetime
     * (SPEC-v2.md 13, "Rollback window without memory").
     */
    previous?: EpochBundle | Uint8Array;
}

/**
 * Verify an epoch bundle as a sender must before sealing to it (SPEC-v2.md
 * 13): BVER = 0x01; PROFILE = `profile`; IDENTITY_KID names a key in
 * `pinned` and BSIG verifies under it; NOT_BEFORE <= now < NOT_AFTER;
 * 0 < NOT_AFTER - NOT_BEFORE <= maxLifetime; SEQ >= minSeq; the SEQ rules
 * against `policy.previous`. Any failure is BadKey (a previous bundle of
 * another identity or profile: InvalidFormat); never fall back to another
 * key. The returned bundle is not sealable: use epochRecipient().
 */
export function verifyEpochBundle(
    bundle: EpochBundle | Uint8Array, pinned: SignerPublicKey | readonly SignerPublicKey[], profile: number,
    policy: EpochPolicy = {},
): EpochBundle {
    const now = policy.now === undefined || policy.now === null ? epochNowUnix() : big(policy.now, "now");
    const maxLifetime = big(policy.maxLifetime ?? DEFAULT_EPOCH_MAX_LIFETIME, "maxLifetime");
    const minSeq = big(policy.minSeq ?? 0, "minSeq");
    return verifyBundle(bundle, pinned, profile, now, maxLifetime, minSeq, policy.previous);
}

/** The recipient key to seal to, from a bundle that passes
 * verifyEpochBundle(). It carries the bundle's IDENTITY_KID, which a signed
 * seal lists in the trailer (SPEC-v2.md 9.3), and NOT_BEFORE / NOT_AFTER:
 * seal() and rewrap() check NOT_BEFORE <= now < NOT_AFTER again when they use
 * it (BadKey otherwise), always against the real clock: `policy.now` serves
 * this verification only and is not stored (TSEAL-00102, SPEC-v2.md 10
 * step 1). Seal to an epoch key only through this call, so the bundle is
 * always verified first. */
export function epochRecipient(
    bundle: EpochBundle | Uint8Array, pinned: SignerPublicKey | readonly SignerPublicKey[], profile: number,
    policy: EpochPolicy = {},
): RecipientPublicKey {
    const b = verifyEpochBundle(bundle, pinned, profile, policy);
    return new RecipientPublicKey(CTOR, b.profile, b.epochPublicKeyBytes(), {
        identityKid: b.identityKid.slice(), notBefore: b.notBefore, notAfter: b.notAfter,
    });
}

/**
 * Issue a new epoch key (SPEC-v2.md 13). The epoch private key comes from a
 * FRESH seed (64 bytes for profile 0x01, 32 for 0x02) drawn from the OS CSPRNG, independent of `identityKey`
 * and every other secret (issue I1). `seq` must increase with every bundle
 * the identity issues. `notBefore` defaults to now (Unix seconds),
 * `lifetime` to 8 days. Keep the returned identity's seed only until
 * NOT_AFTER plus a grace period; re-wrap what must stay readable to an
 * archive key first, then destroy it. Both profiles (profile 0x02 since
 * TSEAL-00115: a fresh 32-byte MLKEM1024-P384 seed).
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
    const epochPk = epoch.publicKey.toBytes();
    const kid = identityKey.keyId();
    const unsigned = new EpochBundle(CTOR, EPOCH_BUNDLE_VERSION, profile, kid, notBefore, notAfter, seq,
        epochPk, new Uint8Array(0));
    const sig = identityKey[SIGN](concat(EPOCH_LABEL, unsigned.signedPart()));
    const bundle = new EpochBundle(CTOR, EPOCH_BUNDLE_VERSION, profile, kid.slice(), notBefore, notAfter, seq,
        epochPk, sig);
    const seed = epoch.seed();
    epoch[WIPE]();
    return { identity: new Identity(CTOR, profile, seed, kid.slice()), bundle };
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function bitLength(v: bigint): number {
    return v === 0n ? 0 : v.toString(2).length;
}

/** Padmé over bigint: exact for any length (no overflow, TSEAL-00102). */
function padmeBig(L: bigint): bigint {
    if (L <= 2n) return L;
    const e = bitLength(L) - 1;          // floor(log2 L)
    const s = bitLength(BigInt(e));      // floor(log2 E) + 1
    const mask = (1n << BigInt(e - s)) - 1n;
    return (L + mask) & ~mask;
}

/** Padmé (Nikitin et al., PETS 2019), SPEC-v2.md 9.2. Computed exactly in
 * bigint; a result beyond 2^53 - 1 is a RangeError, never a rounded number. */
export function padme(length: number): number {
    if (!Number.isSafeInteger(length) || length < 0) throw new RangeError("padme: length must be a non-negative safe integer");
    const out = padmeBig(BigInt(length));
    if (out > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError("padme: result beyond 2^53");
    return Number(out);
}

/**
 * SPEC-v2.md 10 step 1 (TSEAL-00102, review B7): the payload plaintext for a
 * declared message length L must fit MAX_PAYLOAD_PLAINTEXT = (2^38 - 1) *
 * 16 384: L itself, L + trailer, and padme(8 + L + trailer) when padded.
 * Computed in bigint, so nothing can overflow or round. InvalidFormat.
 */
function checkDeclaredLength(L: number, trailerLen: number, pad: boolean): void {
    const limit = BigInt(MAX_PAYLOAD_PLAINTEXT);
    const l = BigInt(L);
    if (l > limit) throw new InvalidFormat("declared length exceeds the payload limit (2^38 - 1 chunks)");
    const body = l + BigInt(trailerLen);
    const p = pad ? padmeBig(8n + body) : body;
    if (p > limit) throw new InvalidFormat("payload plaintext (with trailer and padding) exceeds the payload limit");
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
    const pk = r.toBytes();
    const info = concat(WRAP_INFO, fixed);
    const out = r.profile === PROFILE_MLKEM1024_P384 ? hpkeSealBaseP384(pk, info, fileKey) : hpkeSealBase(pk, info, fileKey);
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
    for (const r of list) r[CHECK_WINDOW]();      // epoch recipients: window re-checked (TSEAL-00102, B11)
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
    /** A declared length beyond MAX_PAYLOAD_PLAINTEXT, or whose payload
     * plaintext (plus trailer, padded with Padmé when `pad`) exceeds it, is
     * InvalidFormat before anything is written (TSEAL-00102). */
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
        if (length !== null) checkDeclaredLength(length, trailerLen, pad);          // step 1 (B7)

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
        if (this.mLen + p.trailerLen > MAX_PAYLOAD_PLAINTEXT) throw new InvalidFormat("message exceeds the payload limit");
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

/** Opening steps 2-5. Returns the file key and the identity that opened.
 * Every opener path (open, stream, file, rewrap) goes through here. */
function openHeader(h: Header, identities: Identity[]): { fileKey: Uint8Array; ident: Identity } {
    const p = PROFILES.get(h.profile)!;
    const kept = identities.filter((i) => i.profile === h.profile);
    if (kept.length === 0) throw new BadKey(`no identity of profile 0x${hex2(h.profile)}`);   // step 2
    const candidates: [Identity, Uint8Array][] = [];                                          // step 3
    if (h.flags & FLAG_ANONYMOUS) {
        for (const s of h.stanzas) for (const ident of kept) candidates.push([ident, s]);
    } else {
        // [index in `kept`, stanza]: the cap counts per position in the
        // identity list, so the same object listed twice counts twice, as in
        // every other port.
        const matched: [number, Uint8Array][] = [];
        for (const s of h.stanzas) {
            const enc = s.subarray(TAG_LEN, TAG_LEN + p.nenc);
            kept.forEach((ident, k) => {
                if (bytesEqual(s.subarray(0, TAG_LEN), stanzaTag(ident.publicKey.toBytes(), enc))) matched.push([k, s]);
            });
        }
        if (matched.length === 0) throw new NoMatchingRecipient();
        // SPEC-v2.md 6.5 (TSEAL-00102): per identity only its first
        // MAX_TAGGED_CANDIDATES tag-matching stanzas, in stanza order; the
        // rest are never attempted. Order otherwise unchanged.
        const used = new Array<number>(kept.length).fill(0);
        for (const [k, s] of matched) {
            if (used[k]! >= MAX_TAGGED_CANDIDATES) continue;
            used[k] = used[k]! + 1;
            candidates.push([kept[k]!, s]);
        }
    }
    const info = concat(WRAP_INFO, h.fixed);
    for (const [ident, s] of candidates) {                                                    // step 4
        // Profile 0x02: hpkeOpenBaseP384 validates the P-384 half of HPKE_ENC
        // from public bytes before any KEM step; an invalid point is a failed
        // candidate (SPEC-v2.md 11 step 4, issue I2).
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
     * its sender. Must be 48 bytes and needs exactly one identity, which may
     * not be an epoch identity; otherwise InvalidFormat, before any secret is
     * used (TSEAL-00102). Used only for recipient binding of a verified
     * trailer.
     */
    recipientKid?: Uint8Array;
    /**
     * This opener's bound for ANONYMOUS envelopes (SPEC-v2.md 6.3,
     * TSEAL-00102): undefined = 1 024; n >= 1 refuses an anonymous envelope
     * with more than n stanzas; 0 refuses every anonymous envelope
     * (InvalidFormat). Negative: InvalidFormat; non-integer: TypeError. Tagged envelopes
     * are bounded separately by MAX_TAGGED_CANDIDATES (4 attempts per
     * identity, a format constant).
     */
    maxAnonymousStanzas?: number;
}

/** Removes padding and holds back the signer trailer (SPEC-v2.md 9). */
class Framer {
    pLen = 0;
    private prefix: Uint8Array = new Uint8Array(0);
    /** LEN from the padding prefix, exact (it may be any 64-bit value). */
    private lenField: bigint | null = null;
    /** min(LEN, 2^53 - 1): a safe bound for slicing (a P that long cannot exist here). */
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
            this.lenField = beBigint(this.prefix);
            const safe = BigInt(Number.MAX_SAFE_INTEGER);
            this.bodyLen = Number(this.lenField < safe ? this.lenField : safe);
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
        // SPEC-v2.md 9.2 (TSEAL-00102): len(P) >= 8, then LEN <= len(P) - 8
        // (never 8 + LEN, which overflows for a hostile LEN), and only then
        // len(P) = padme(8 + LEN); all in bigint.
        const pLen = BigInt(this.pLen);
        const ok = this.lenField !== null && pLen >= 8n && this.lenField <= pLen - 8n
            && pLen === padmeBig(8n + this.lenField) && this.padOk;
        if (!ok) throw new DecryptionError();
    }
}

/** SPEC-v2.md 6.3 (TSEAL-00102): undefined means 1 024 (the format
 * maximum); n >= 1 refuses an ANONYMOUS envelope with NRECIP > n; 0 refuses
 * every ANONYMOUS envelope (InvalidFormat at parse). A negative integer is
 * InvalidFormat (as in every other port); a non-integer is a TypeError. */
function anonymousBound(v: number | undefined): number {
    if (v === undefined || v === null) return MAX_RECIPIENTS;
    if (typeof v !== "number" || !Number.isSafeInteger(v)) {
        throw new TypeError("maxAnonymousStanzas must be an integer (0 refuses every anonymous envelope)");
    }
    if (v < 0) throw new InvalidFormat("maxAnonymousStanzas must not be negative");
    return v;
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
    if (pk !== undefined) {
        if (!pk[VERIFY](sig, sigMessage(h.profile, signerKid, h.ad, kids, mHash.digest(), mLen))) {
            throw new SignerError("signature does not verify");
        }
        // Step 3, only for a verified trailer (TSEAL-00102): for an unknown
        // signer the recipient list is unauthenticated, so binding is skipped
        // and the result is "unverified".
        if (!kids.some((k) => bytesEqual(k, myKid))) throw new SignerError("this recipient is not in the signer's recipient list");
    } else if (requireSigner) {
        throw new SignerError("signer is not trusted");
    }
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
            // SPEC-v2.md 9.3 step 3, 11 inputs (TSEAL-00102): all before any secret is used.
            const kid = requireBytes("recipientKid", opts.recipientKid);
            if (kid.length !== KEY_ID_LEN) throw new InvalidFormat("recipientKid must be 48 bytes");
            if (this.identities.length !== 1) {
                throw new InvalidFormat("recipientKid needs exactly one identity (the archive key it belongs to)");
            }
            if (this.identities[0]!.isEpoch) {
                throw new InvalidFormat("recipientKid cannot be supplied for an epoch identity (its kid is derived from the verified bundle)");
            }
            this.recipientKid = copyBytes(kid);
        }
        this.reader = new HeaderReader(anonymousBound(opts.maxAnonymousStanzas));
    }

    /** Wipes every key held; the opener is spent. */
    abort(): void {
        this.chunks?.abort();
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
    try {
        o.push(envelope, (b) => out.push(b));
        const result = o.end((b) => out.push(b));
        return { message: concat(...out), result };
    } catch (e) {
        o.abort();
        for (const b of out) wipe(b);
        throw e;
    }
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
    try {
        for await (const c of src) {
            o.push(asChunk(c), (b) => out.push(b));
            await flush(write, out);
        }
        // The source reported end of input: only now is the short final
        // chunk opened and released (SPEC-v2.md 11 step 8, TSEAL-00102).
        const result = o.end((b) => out.push(b));
        await flush(write, out);
        return result;
    } catch (e) {
        o.abort();
        throw e;
    }
}

/**
 * Open the envelope at `srcPath` into `dstPath` (SPEC-v2.md 11, the default
 * file API): the message is written to a temporary file in the destination
 * directory and renamed to `dstPath` only after the final chunk (and, if
 * signed, the signature and recipient binding) verified; on any failure the
 * temporary file is removed and `dstPath` is untouched.
 *
 * The temporary file (TSEAL-00102, review B2) is created exclusively
 * (O_CREAT | O_EXCL, plus O_NOFOLLOW where the platform has it: an existing
 * file or symbolic link at that name is an error, never followed), with mode
 * 0600 on POSIX, written only through the handle that created it, and
 * fsync'ed before the rename. The renamed file keeps mode 0600.
 */
export async function openFile(srcPath: string, dstPath: string, identities: Identity | readonly Identity[],
    expectedAd: Uint8Array, opts: OpenOptions = {}): Promise<OpenResult> {
    const dir = dirname(resolve(dstPath));
    const tmp = join(dir, `.${basename(dstPath)}.${randomBytes(8).toString("hex")}.partial`);
    const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0);
    const fh = await fsp.open(tmp, flags, 0o600);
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
// Random-access opening (SPEC-v2.md 11, "Random access"; TSEAL-00105)
// ---------------------------------------------------------------------------

/**
 * The most bytes one RandomAccessReader.readAt() call may request (16 MiB,
 * the same bound as Rust's MAX_RANDOM_ACCESS_READ; SPEC-v2.md 11 lets a port
 * bound a single read). A larger length is InvalidFormat, refused before any
 * chunk is read; it does not spend the reader.
 */
export const MAX_RANDOM_ACCESS_READ = 1 << 24;

/**
 * A seekable source of known size for openRandomAccess(). `readAt(offset,
 * length)` must return exactly `length` bytes starting at `offset` (fewer only
 * if the source ended); the source must stay unchanged while a reader over it
 * is in use. A source that returns a different number of bytes than asked is
 * treated as having changed: DecryptionError. Errors the source throws itself
 * (I/O errors) propagate unchanged.
 */
export interface RandomAccessSource {
    /** Total envelope length in bytes (a non-negative safe integer). */
    readonly size: number;
    readAt(offset: number, length: number): Uint8Array | Promise<Uint8Array>;
}

/**
 * Options of openRandomAccess(). There is deliberately no trustedSigners,
 * requireSigner or recipientKid (SPEC-v2.md 11): a random-access reader
 * cannot honour them, and passing one is a TypeError so a caller cannot
 * believe it was honoured.
 */
export interface RandomAccessOptions {
    /** As OpenOptions.maxAnonymousStanzas: undefined = 1 024, 0 refuses every
     * anonymous envelope (InvalidFormat). */
    maxAnonymousStanzas?: number;
}

const RA_CTOR = Symbol("random access constructor");
const RA_SET = Symbol("random access locate");
const RA_CHUNK = Symbol("random access chunk");
const RA_PAD = Symbol("random access padding");
const RA_READ_P = Symbol("random access payload read");

/** Wraps a Node FileHandle (from fs.promises.open) as a RandomAccessSource;
 * its size is taken once, now. The handle stays the caller's to close. */
export async function randomAccessFileSource(handle: fsp.FileHandle): Promise<RandomAccessSource> {
    const { size } = await handle.stat();
    return {
        size,
        async readAt(offset: number, length: number): Promise<Uint8Array> {
            const buf = new Uint8Array(length);
            let got = 0;
            while (got < length) {
                const { bytesRead } = await handle.read(buf, got, length - got, offset + got);
                if (bytesRead === 0) break;
                got += bytesRead;
            }
            return buf.subarray(0, got);
        },
    };
}

/** Header bytes (opening step 1): a short answer is InvalidFormat, as a
 * truncated header is in a full open. Returns a copy. */
async function readHeaderPart(src: RandomAccessSource, offset: number, n: number, what: string): Promise<Uint8Array> {
    const b = await src.readAt(offset, n);
    if (!(b instanceof Uint8Array) || b.length !== n) throw new InvalidFormat(what);
    return b.slice();
}

/** Reads exactly n bytes at offset; a short or long answer is DecryptionError
 * (the source changed since its size was taken). */
async function readExact(src: RandomAccessSource, offset: number, n: number): Promise<Uint8Array> {
    if (n === 0) return new Uint8Array(0);
    const b = await src.readAt(offset, n);
    if (!(b instanceof Uint8Array) || b.length !== n) throw new DecryptionError();
    // A copy: the source's view could be changed (a SharedArrayBuffer, or a
    // buffer the source reuses) between the tag check and the decryption.
    return b.slice();
}

/**
 * A message opened for random access (SPEC-v2.md 11, "Random access").
 *
 * Built by openRandomAccess(), which has already run opening steps 1-7
 * (header MAC, AD, payload commitment), verified the final chunk (which
 * fixes the payload length) and located the message inside the payload
 * plaintext (padding prefix, signer trailer length). readAt() then verifies
 * and decrypts only the chunks a byte range touches.
 *
 * What it does NOT check, by design (SPEC-v2.md 11):
 *   - the signer trailer: no signature, no recipient binding and no kid
 *     order is verified, and no signer is reported (`signed` only says the
 *     flag is set). A caller that needs sender authentication or forwarding
 *     detection must use openEnvelope / openStream / openFile;
 *   - padding bytes in chunks it never decrypts.
 *
 * After any failed read (DecryptionError) the reader is spent: every later
 * read is DecryptionError too, and the caller must treat the envelope as
 * invalid. Bytes already returned came from chunks whose tags verified.
 * Calls are serialised internally, so concurrent readAt() calls are safe.
 * close() refuses every unfinished and later read (InvalidFormat) and wipes
 * the payload key and base nonce once the queued reads have settled (best
 * effort in JavaScript); see close().
 *
 * `recipientKid` is the kid of the identity that opened the stanza (for an
 * epoch identity, its bundle's IDENTITY_KID). It is reported only: no
 * recipient binding happened on this path.
 */
export class RandomAccessReader {
    readonly profile: number;
    readonly flags: number;
    readonly tsMs: number;
    readonly nrecip: number;
    readonly signed: boolean;
    private readonly adBytes: Uint8Array;
    private readonly kid: Uint8Array;
    private len = 0;
    private msgStart = 0;
    private padStart: number | null = null;
    private failed = false;
    private closed = false;
    private queue: Promise<unknown> = Promise.resolve();

    /** @internal Built only by openRandomAccess(). */
    constructor(token: symbol, private readonly src: RandomAccessSource, h: Header, kid: Uint8Array,
        private readonly key: Uint8Array, private readonly baseNonce: Uint8Array,
        private readonly chunksStart: number, private readonly nChunks: number, private readonly finalLen: number) {
        if (token !== RA_CTOR) throw new TypeError("use openRandomAccess()");
        this.profile = h.profile;
        this.flags = h.flags;
        this.tsMs = h.tsMs;
        this.nrecip = h.nrecip;
        this.signed = (h.flags & FLAG_SIGNED) !== 0;
        this.adBytes = h.ad.slice();
        this.kid = kid.slice();
    }

    /** Length of the message (without padding and signer trailer). */
    get messageLength(): number {
        return this.len;
    }

    /** The envelope's AD (a copy). */
    get ad(): Uint8Array {
        return this.adBytes.slice();
    }

    /** The kid of the identity that opened the envelope (a copy). */
    get recipientKid(): Uint8Array {
        return this.kid.slice();
    }

    /** @internal */
    [RA_SET](msgStart: number, msgLen: number, padStart: number | null): void {
        this.msgStart = msgStart;
        this.len = msgLen;
        this.padStart = padStart;
    }

    /** @internal Verify and decrypt chunk i; padding bytes in it must be zero. */
    async [RA_CHUNK](i: number): Promise<Uint8Array> {
        const n = i === this.nChunks - 1 ? this.finalLen : SEALED_CHUNK;
        const sealed = await readExact(this.src, this.chunksStart + i * SEALED_CHUNK, n);
        // close() may have run while the source read was pending: its wipe
        // waits for this read, but the read must not continue (refuse, never
        // data). Re-checked after every await, before the key is used.
        if (this.closed) throw new InvalidFormat("reader is closed");
        const pt = openChunk(this.key, this.baseNonce, i, sealed);
        this[RA_PAD](i, pt);
        return pt;
    }

    /** @internal */
    [RA_PAD](i: number, pt: Uint8Array): void {
        if (this.padStart === null) return;
        const lo = Math.max(this.padStart - i * CHUNK_SIZE, 0);
        for (let k = lo; k < pt.length; k++) {
            if (pt[k] !== 0) {
                wipe(pt);
                throw new DecryptionError();
            }
        }
    }

    /** @internal Payload plaintext bytes [start, end), every touched chunk verified. */
    async [RA_READ_P](start: number, end: number): Promise<Uint8Array> {
        if (start >= end) return new Uint8Array(0);
        const parts: Uint8Array[] = [];
        try {
            for (let i = Math.floor(start / CHUNK_SIZE); i <= Math.floor((end - 1) / CHUNK_SIZE); i++) {
                const pt = await this[RA_CHUNK](i);
                const base = i * CHUNK_SIZE;
                parts.push(pt.slice(Math.max(start - base, 0), Math.min(end - base, pt.length)));
                wipe(pt);
            }
            return concat(...parts);
        } finally {
            wipe(...parts);
        }
    }

    /**
     * Message bytes [offset, offset + length), clamped to the end of the
     * message (an offset at or past the end returns an empty array).
     * `offset` is a non-negative integer (number or bigint), `length` a
     * non-negative safe integer at most MAX_RANDOM_ACCESS_READ: otherwise
     * InvalidFormat (TypeError for a non-integer), refused before any chunk
     * is read and without spending the reader.
     */
    readAt(offset: number | bigint, length: number): Promise<Uint8Array> {
        const run = async (): Promise<Uint8Array> => {
            let off: bigint;
            if (typeof offset === "bigint") off = offset;
            else if (typeof offset === "number" && Number.isInteger(offset)) off = BigInt(offset);
            else throw new TypeError("offset must be an integer");
            if (typeof length !== "number" || !Number.isSafeInteger(length)) throw new TypeError("length must be a safe integer");
            if (off < 0n || length < 0) throw new InvalidFormat("offset and length must be non-negative");
            if (length > MAX_RANDOM_ACCESS_READ) {
                throw new InvalidFormat(`readAt length above the ${MAX_RANDOM_ACCESS_READ}-byte cap`);
            }
            if (this.closed) throw new InvalidFormat("reader is closed");
            if (this.failed) throw new DecryptionError();
            const msgLen = BigInt(this.len);
            const start = off < msgLen ? Number(off) : this.len;
            const endBig = off + BigInt(length);
            const end = endBig < msgLen ? Number(endBig) : this.len;
            try {
                return await this[RA_READ_P](this.msgStart + start, this.msgStart + end);
            } catch (e) {
                if (e instanceof DecryptionError) this.failed = true;
                throw e;
            }
        };
        const p = this.queue.then(run, run);
        this.queue = p.catch(() => {});
        return p;
    }

    /**
     * Closes the reader at once: every read not yet finished is refused with
     * InvalidFormat (a read whose source call is pending is refused when that
     * call returns, before any decryption; it never resolves with data), and
     * every later read is InvalidFormat. The payload key and base nonce are
     * wiped through the read queue, after the reads queued before close()
     * have settled, so no read ever runs with a wiped key (as Go's Close takes
     * the reader's mutex). Wiping is best effort in JavaScript.
     */
    close(): void {
        this.closed = true;
        const w = (): void => wipe(this.key, this.baseNonce);
        this.queue = this.queue.then(w, w);
    }
}

/**
 * Open an envelope for random access (SPEC-v2.md 11, "Random access";
 * TSEAL-00105, the TypeScript counterpart of Python open_random_access, Go
 * OpenRandomAccess and Rust open_random_access).
 *
 * `src` is the whole envelope as a Uint8Array (copied) or a
 * RandomAccessSource (see randomAccessFileSource for a Node FileHandle),
 * which must stay unchanged while the reader is used. Before resolving, this
 * runs opening steps 1-7 (structure, stanza, header MAC, AD, payload
 * commitment), verifies the final chunk at the position the envelope length
 * gives (which fixes the payload length and rejects truncation and
 * extension), and locates the message: with FLAGS.PADDED the length prefix
 * in chunk 0 and the Padmé length rule are verified; with FLAGS.SIGNED the
 * trailer's recipient count is read from the end of the body so the message
 * length excludes the trailer (a malformed count is SignerError). The
 * signature itself is NOT verified and no signer is reported; see
 * RandomAccessReader.
 *
 * Errors: as openStream steps 1-8 (InvalidFormat, BadKey,
 * NoMatchingRecipient, DecryptionError), plus SignerError for a malformed
 * trailer length. `opts` accepts only maxAnonymousStanzas; trustedSigners,
 * requireSigner, recipientKid or any other key is a TypeError.
 */
export async function openRandomAccess(src: Uint8Array | RandomAccessSource, identities: Identity | readonly Identity[],
    expectedAd: Uint8Array, opts: RandomAccessOptions = {}): Promise<RandomAccessReader> {
    if (opts === null || typeof opts !== "object") throw new TypeError("opts must be an object");
    for (const k of Object.keys(opts)) {
        if (k !== "maxAnonymousStanzas") {
            throw new TypeError(`openRandomAccess does not accept ${JSON.stringify(k)}: random access verifies no signer `
                + "(SPEC-v2.md 11); use openEnvelope/openStream/openFile");
        }
    }
    let source: RandomAccessSource;
    if (src instanceof Uint8Array) {
        const env = copyBytes(src);
        source = { size: env.length, readAt: (o, n) => env.subarray(o, o + n) };
    } else if (src !== null && typeof src === "object" && typeof src.readAt === "function") {
        source = src;
    } else {
        throw new TypeError("src must be a Uint8Array or a RandomAccessSource");
    }
    const total = source.size;
    if (typeof total !== "number" || !Number.isSafeInteger(total) || total < 0) {
        throw new TypeError("src.size must be a non-negative safe integer");
    }
    const ids = asIdentities(identities);
    const ad = copyBytes(requireBytes("expectedAd", expectedAd));
    const bound = anonymousBound(opts.maxAnonymousStanzas);

    // Step 1: structure (InvalidFormat on a short header, as in a full open).
    if (total < FIXED_LEN) throw new InvalidFormat("truncated fixed header");
    const fixed = await readHeaderPart(source, 0, FIXED_LEN, "truncated fixed header");
    const need = parseFixed(fixed, bound);
    if (total - FIXED_LEN < need) throw new InvalidFormat("truncated header");
    const body = await readHeaderPart(source, FIXED_LEN, need, "truncated header");
    const h = buildHeader(fixed, body);

    const { fileKey, ident } = openHeader(h, ids);                                    // steps 2-5
    let keys: { key: Uint8Array; baseNonce: Uint8Array; commitment: Uint8Array } | null = null;
    try {
        if (!ctEqual(h.ad, ad)) throw new DecryptionError();                            // step 6
        if (total - h.length < SALT_LEN + COMMITMENT_LEN) throw new DecryptionError();  // step 7
        const head = await readExact(source, h.length, SALT_LEN + COMMITMENT_LEN);
        keys = cobblestoneKeys(fileKey, head.subarray(0, SALT_LEN), payloadContext(h.fixed.subarray(0, PREFIX_LEN), h.ad));
        wipe(fileKey);
        if (!ctEqual(head.subarray(SALT_LEN), keys.commitment)) throw new DecryptionError();
    } catch (e) {
        wipe(fileKey);
        if (keys !== null) wipe(keys.key, keys.baseNonce);
        throw e;
    }

    // Fix the payload length from the envelope length.
    const chunksStart = h.length + SALT_LEN + COMMITMENT_LEN;
    const cLen = total - chunksStart;
    const full = Math.floor(cLen / SEALED_CHUNK);
    const finalLen = cLen % SEALED_CHUNK;
    const r = new RandomAccessReader(RA_CTOR, source, h, ident.recipientKid, keys.key, keys.baseNonce,
        chunksStart, full + 1, finalLen);
    try {
        // No valid final chunk: empty payload, a cut at a chunk boundary, or
        // a cut inside the final tag.
        if (finalLen < AEAD_TAG_LEN || full >= MAX_CHUNKS) throw new DecryptionError();
        const pLen = full * CHUNK_SIZE + finalLen - AEAD_TAG_LEN;
        let bodyStart = 0;
        let bodyLen = pLen;
        let padStart: number | null = null;
        let final: Uint8Array | null = null;
        let first: Uint8Array | null = null;
        try {
            final = await r[RA_CHUNK](full);                                          // the final chunk, first
            if (h.flags & FLAG_PADDED) {
                if (pLen < 8) throw new DecryptionError();
                first = full === 0 ? final : await r[RA_CHUNK](0);
                const blen = beBigint(first.subarray(0, 8));
                // SPEC-v2.md 9.2 in bigint: LEN <= len(P) - 8, then len(P) = padme(8 + LEN).
                const p = BigInt(pLen);
                if (blen > p - 8n || p !== padmeBig(8n + blen)) throw new DecryptionError();
                bodyStart = 8;
                bodyLen = Number(blen);
                padStart = 8 + bodyLen;
                r[RA_SET](0, 0, padStart);
                r[RA_PAD](0, first);                                            // padding in chunks already read
                r[RA_PAD](full, final);
            }
        } finally {
            wipe(final, first);                                                 // every path, success included
        }
        let msgLen = bodyLen;
        if (r.signed) {
            if (bodyLen < TRAILER_MIN_LEN) throw new SignerError("signer trailer too short");
            const nAt = bodyStart + bodyLen - MLDSA87_SIG_LEN - 2;
            const n = beNumber(await r[RA_READ_P](nAt, nAt + 2));
            if (n < 1 || n > MAX_RECIPIENTS) throw new SignerError("signer trailer recipient count outside 1..1 024");
            const tlen = TRAILER_FIXED_LEN + KEY_ID_LEN * n;
            if (bodyLen < tlen) throw new SignerError("signer trailer too short");
            msgLen = bodyLen - tlen;
        }
        r[RA_SET](bodyStart, msgLen, padStart);
        return r;
    } catch (e) {
        r.close();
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
        this.reader = new HeaderReader(anonymousBound(opts.maxAnonymousStanzas));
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
 * byte for byte. The ANONYMOUS flag is kept. Opening follows the same
 * bounds as openEnvelope (MAX_TAGGED_CANDIDATES; `maxAnonymousStanzas` with
 * the same meaning as OpenOptions), and a new recipient from epochRecipient()
 * has its validity window re-checked (BadKey), TSEAL-00102. */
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
