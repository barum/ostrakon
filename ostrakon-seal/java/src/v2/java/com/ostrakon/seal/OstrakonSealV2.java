// SPDX-License-Identifier: Apache-2.0

/*
 * OstrakonSeal v2 DRAFT — Java port, profiles 0x01 (TSEAL-00096, remediation
 * V2.13) and 0x02 (TSEAL-00116).
 *
 * DRAFT. Do not seal data you need to keep with this class. It implements
 * ../../../../../../SPEC-v2.md (draft-00) for profile 0x01 (HPKE KEM 0x0042
 * ML-KEM-1024, HKDF-SHA384, AES-256-GCM) and profile 0x02 (HPKE KEM 0x0051
 * MLKEM1024-P384, same KDF and AEAD). Variant byte 0x06 is *draft* in
 * REGISTRY.md; the wire format may change until the V2.12 freeze. Until then
 * SPEC-v2.md outranks this file, and after it the Python reference
 * (python/ostrakon_seal_v2.py) does.
 *
 * What it implements (SPEC-v2.md section in brackets), mirroring the Python
 * reference's public API:
 *   - the fixed header, stanzas, per-envelope tags, ANONYMOUS [4, 6];
 *   - the 64-byte header MAC, checked in constant time before any payload
 *     byte [7];
 *   - the payload as c2sp.org/chunked-encryption@v1 Cobblestone-256, streamed
 *     in constant memory [8];
 *   - Padme padding [9.2] and the ML-DSA-87 signer trailer [9.3];
 *   - seal, open, rewrap, inspect, and openFile (temporary name + rename)
 *     [10, 11, 12];
 *   - epoch bundles: issueEpochKey, verifyEpochBundle, epochRecipient,
 *     Identity.fromEpochSeed [13];
 *   - decapsulator identities over javax.crypto.KEM.Decapsulator, so an HSM
 *     provider can hold the ML-KEM-1024 key [14];
 *   - key identifiers [5]; the error classes and their precedence [15].
 *
 * TSEAL-00102 (fixes from an internal AI adversarial review of the draft, not
 * the external review): tagged-mode bound MAX_TAGGED_CANDIDATES [6.5], one
 * meaning for maxAnonymousStanzas (0 refuses) [6.3], recipient binding only
 * for a verified trailer and a supplied kid only with one identity [9.3],
 * declared-length checks [10], end of input checked before the final chunk is
 * released, an exclusive 0600 temporary file in openFile [11], opener-side
 * epoch checks, fromEpochDecapsulator, the previous-bundle SEQ rules, no
 * sealable key from a parsed bundle and the epoch window re-checked at
 * sealing [13].
 *
 * Profile 0x02 (KEM 0x0051 MLKEM1024-P384, TSEAL-00116; owner decision
 * docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md): sealing,
 * opening, rewrap, inspect, random access, 32-byte seed import and export,
 * epoch keys and decapsulator identities (a KEM.Decapsulator for the
 * ML-KEM-1024 half plus a P384KeyExchange for the P-384 half), the hybrid
 * KEM composed here per draft-ietf-hpke-pq-05 as Go's crypto/hpke does it.
 * The P-384 half comes from the JDK's SunEC provider only; the public key of
 * a seed's P-384 scalar is computed by SunEC's own key-pair generator (see
 * SealV2Primitives). The P-384 half of every stanza's HPKE_ENC is validated
 * from public bytes before any KEM step or custodian call (issue I2): an
 * invalid point is a failed candidate. Draft, like the rest of v2: D15's
 * freeze rule is unchanged.
 *
 * Random-access opening (TSEAL-00106, SPEC-v2.md 11 "Random access"; the
 * Python, Go and Rust ports have it since TSEAL-00099): openRandomAccess over a
 * byte[] or a SeekableByteChannel, RandomAccessReader.readAt (one read capped
 * at MAX_RANDOM_ACCESS_READ = 16 MiB, InvalidFormat above it). It never
 * verifies or reports a signer and takes no signer options.
 *
 * Primitives: SunJCE / SUN, and SunEC for the P-384 half of profile 0x02,
 * every object from the named class-checked JDK provider (TSEAL-00079,
 * TSEAL-00116); HMAC, HKDF and the RFC 9180 key schedule are
 * written over SUN's SHA-384 / SHA-512 (SealV2Primitives explains why the JDK
 * KDF API is not used). Needs JDK 25+ (seed-only ML-DSA-87 PKCS#8 import;
 * decision TSEAL-00093); the v1 class keeps JDK 24.
 *
 * Java is NOT verified constant-time (../../docs/side-channel-disclaimer.md);
 * secret comparisons use MessageDigest.isEqual.
 */
package com.ostrakon.seal;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import javax.crypto.DecapsulateException;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

import static com.ostrakon.seal.SealV2Primitives.*;

public final class OstrakonSealV2 {
    private OstrakonSealV2() {}

    // ---- Constants (SPEC-v2.md sections 3, 4, 16, 17) ----------------------

    public static final int VARIANT = 0x06;
    public static final int PROFILE_MLKEM1024 = 0x01;        // KEM 0x0042
    public static final int PROFILE_MLKEM1024_P384 = 0x02;   // KEM 0x0051 (TSEAL-00116)

    public static final int FLAG_SIGNED = 0x0001;
    public static final int FLAG_ANONYMOUS = 0x0002;
    public static final int FLAG_PADDED = 0x0004;
    private static final int RESERVED_FLAGS = 0xFFFF & ~(FLAG_SIGNED | FLAG_ANONYMOUS | FLAG_PADDED);

    public static final int FIXED_LEN = 16;
    public static final int PREFIX_LEN = 14;
    public static final int TAG_LEN = 4;
    public static final int HPKE_CT_LEN = 48;
    public static final int HEADER_MAC_LEN = 64;
    public static final int FILE_KEY_LEN = 32;
    public static final int SALT_LEN = 24;
    public static final int COMMITMENT_LEN = 32;
    public static final int CHUNK_SIZE = 16 * 1024;
    public static final int AEAD_TAG_LEN = 16;
    private static final int SEALED_CHUNK = CHUNK_SIZE + AEAD_TAG_LEN;

    public static final int MAX_AD_LEN = 65_536;
    public static final int MAX_RECIPIENTS = 1_024;
    /**
     * SPEC-v2.md 6.5 (TSEAL-00102): in a tagged envelope an opener attempts at
     * most this many tag-matching stanzas per identity, the first ones in
     * stanza order. A constant of the format, not a setting.
     */
    public static final int MAX_TAGGED_CANDIDATES = 4;
    public static final long MAX_CHUNKS = 1L << 38;
    /** The largest payload plaintext, (2^38 - 1) * 16 384 bytes (SPEC-v2.md 10 step 1, 16). */
    public static final long MAX_PAYLOAD_PLAINTEXT = (MAX_CHUNKS - 1) * CHUNK_SIZE;
    public static final long MAX_TIMESTAMP_MS = (1L << 48) - 1;

    public static final int KEY_ID_LEN = 48;
    public static final int KEY_ID_ALG_ML_DSA_87 = 0x81;
    public static final int MLDSA87_SEED_LEN = SealV2Primitives.MLDSA87_SEED_LEN;
    public static final int MLDSA87_PK_LEN = SealV2Primitives.MLDSA87_PK_LEN;
    public static final int MLDSA87_SIG_LEN = SealV2Primitives.MLDSA87_SIG_LEN;

    public static final int TRAILER_FIXED_LEN = KEY_ID_LEN + 2 + MLDSA87_SIG_LEN;             // 4 677
    public static final int TRAILER_MIN_LEN = TRAILER_FIXED_LEN + KEY_ID_LEN;                 // 4 725
    public static final int TRAILER_MAX_LEN = TRAILER_FIXED_LEN + KEY_ID_LEN * MAX_RECIPIENTS; // 53 829

    public static final int MLKEM1024_PK_LEN = 1_568;
    public static final int MLKEM1024_SEED_LEN = 64;
    public static final int MLKEM1024_CT_LEN = 1_568;
    public static final int MLKEM1024_SS_LEN = 32;
    public static final int P384_POINT_LEN = 97;
    /** Profile 0x02 private-key interchange form: the 32-byte draft-ietf-hpke-pq MLKEM1024-P384 seed. */
    public static final int MLKEM1024_P384_SEED_LEN = SealV2Primitives.MLKEM1024_P384_SEED_LEN;
    /** What a profile 0x02 {@link P384KeyExchange} returns: the 48-byte x-coordinate. */
    public static final int P384_SHARED_LEN = SealV2Primitives.P384_SS_LEN;

    // Epoch bundles (section 13).
    public static final int EPOCH_BUNDLE_VERSION = 0x01;
    public static final long EPOCH_PERIOD = 7L * 86_400;
    public static final long EPOCH_OVERLAP = 86_400;
    public static final long DEFAULT_EPOCH_MAX_LIFETIME = EPOCH_PERIOD + EPOCH_OVERLAP;
    public static final int EPOCH_HEAD_LEN = 1 + 1 + KEY_ID_LEN + 8 + 8 + 8;   // 74

    // Labels (section 17): new v2 labels, US-ASCII; none is a frozen v1 "pqcrypt v1" tag.
    static final byte[] KEY_ID_LABEL = ascii("ostrakon key id v1");     // shared with v1 (TSEAL-00058)
    static final byte[] WRAP_INFO = ascii("ostrakon-seal v2 wrap\0");
    static final byte[] TAG_INFO = ascii("ostrakon-seal v2 tag");
    static final byte[] HEADER_INFO = ascii("ostrakon-seal v2 header");
    static final byte[] CTX_LABEL = ascii("ostrakon-seal v2 ctx\0");
    static final byte[] SIG_LABEL = ascii("ostrakon-seal v2 sig\0");
    static final byte[] EPOCH_LABEL = ascii("ostrakon-seal v2 epoch\0");
    // c2sp.org/chunked-encryption@v1 key-derivation prefix for Cobblestone-256.
    static final byte[] C2SP_INFO = ascii("c2sp.org/chunked-encryption@v1+AEAD_AES_256_GCM\0");

    private static final int KEM_ID_MLKEM1024 = 0x0042;
    private static final int IO_BLOCK = 1 << 16;

    // Seal-time clock for the epoch window (SPEC-v2.md 10 step 1). Test seam
    // only: package-private, like v1's setNowMsForTesting; never public.
    private static volatile Long epochNowOverride;

    static void setEpochNowForTesting(Long unixSeconds) {
        epochNowOverride = unixSeconds;
    }

    private static long epochNowUnix() {
        Long o = epochNowOverride;
        return o != null ? o : System.currentTimeMillis() / 1000;
    }

    private static int npk(int profile) {
        switch (profile) {
            case PROFILE_MLKEM1024: return 1_568;
            case PROFILE_MLKEM1024_P384: return 1_665;
            default: return -1;
        }
    }

    private static int stanzaLen(int profile) {
        return TAG_LEN + npk(profile) + HPKE_CT_LEN;   // Nenc == Npk for both profiles
    }

    private static boolean knownProfile(int profile) {
        return npk(profile) > 0;
    }

    // ---- Errors (section 15) -----------------------------------------------
    //
    // Precedence: InvalidFormat -> BadKey -> NoMatchingRecipient ->
    // CustodyError -> DecryptionError -> SignerError.

    /** Base class of every OstrakonSeal v2 error. */
    public static class SealV2Error extends RuntimeException {
        private static final long serialVersionUID = 1L;
        public SealV2Error(String m) { super(m); }
    }

    /** Header structure or limits; unknown profile; invalid sealing arguments. */
    public static class InvalidFormat extends SealV2Error {
        private static final long serialVersionUID = 1L;
        public InvalidFormat(String m) { super(m); }
    }

    /** No identity of the envelope's profile; on sealing, a wrong-profile, malformed or duplicate recipient key, or an invalid, expired or unpinned epoch bundle. */
    public static class BadKey extends SealV2Error {
        private static final long serialVersionUID = 1L;
        public BadKey(String m) { super(m); }
    }

    /** Tagged envelope: no stanza tag matches any identity (decided from public data only). */
    public static class NoMatchingRecipient extends SealV2Error {
        private static final long serialVersionUID = 1L;
        public NoMatchingRecipient(String m) { super(m); }
    }

    /** A decapsulator identity's custodian failed or returned a secret that is not 32 bytes. Retryable. */
    public static class CustodyError extends SealV2Error {
        private static final long serialVersionUID = 1L;
        public CustodyError(String m) { super(m); }
    }

    /** Every authentication failure. One class, one message: it never names the failing check. */
    public static class DecryptionError extends SealV2Error {
        private static final long serialVersionUID = 1L;
        public DecryptionError() { super("envelope failed authentication"); }
    }

    /** Signed-envelope failure after the payload authenticated, or requireSigner unmet. */
    public static class SignerError extends SealV2Error {
        private static final long serialVersionUID = 1L;
        public SignerError(String m) { super(m); }
    }

    // ---- Keys -------------------------------------------------------------

    /**
     * The P-384 half of a profile 0x02 custodian (SPEC-v2.md 14): key
     * agreement with the recipient's P-384 private key, which stays with the
     * custodian (KMS, HSM). Input: the peer's 97-byte SEC 1 uncompressed
     * point, already validated on the curve (issue I2) before this is
     * called. Output: the 48-byte x-coordinate of the shared point. Any
     * exception, or a reply that is null or not 48 bytes, stops opening with
     * CustodyError. With a JCA provider holding the key this is typically
     * {@code KeyAgreement.getInstance("ECDH", hsm)} over the point.
     */
    @FunctionalInterface
    public interface P384KeyExchange {
        byte[] exchange(byte[] peerPoint) throws Exception;
    }

    /**
     * A recipient public key of one profile (SPEC-v2.md 3.2): profile 0x01 is
     * the 1 568-byte ML-KEM-1024 encapsulation key; profile 0x02 the 1 665-byte
     * ML-KEM-1024 key followed by the SEC 1 uncompressed P-384 point.
     */
    public static final class RecipientPublicKey {
        private final int profile;
        private final byte[] bytes;
        private final byte[] epochKid;   // set only by epochRecipient()
        // Epoch recipients only (TSEAL-00102): the verified bundle's window. A
        // `now` given to epochRecipient is never stored or reused at sealing.
        private final long notBefore, notAfter;

        private RecipientPublicKey(int profile, byte[] bytes, byte[] epochKid) {
            this(profile, bytes, epochKid, 0, 0);
        }

        private RecipientPublicKey(int profile, byte[] bytes, byte[] epochKid, long notBefore, long notAfter) {
            this.profile = profile;
            this.bytes = bytes;
            this.epochKid = epochKid;
            this.notBefore = notBefore;
            this.notAfter = notAfter;
        }

        /**
         * SPEC-v2.md 10 step 1 (TSEAL-00102): an epoch recipient is sealable
         * only inside its bundle's window, NOT_BEFORE <= now < NOT_AFTER, checked
         * again at every seal and rewrap against the real clock; BadKey
         * otherwise.
         */
        void checkEpochWindow() {
            if (epochKid == null) return;
            long now = epochNowUnix();
            if (!(Long.compareUnsigned(notBefore, now) <= 0 && Long.compareUnsigned(now, notAfter) < 0)) {
                throw new BadKey("epoch recipient is expired or not yet valid at sealing time");
            }
        }

        /**
         * Parse and check a recipient key: an unknown profile is
         * InvalidFormat; a wrong length, an ML-KEM-1024 half that fails the
         * FIPS 203 encapsulation-key check, or (profile 0x02) a P-384 point
         * that is compressed, off the curve or not 0x04-tagged is BadKey.
         */
        public static RecipientPublicKey fromBytes(int profile, byte[] data) {
            if (!knownProfile(profile)) {
                throw new InvalidFormat(String.format("unknown profile 0x%02x", profile));
            }
            int n = npk(profile);
            if (data == null || data.length != n) {
                throw new BadKey(String.format("profile 0x%02x public key must be %d bytes, got %d",
                    profile, n, data == null ? 0 : data.length));
            }
            try {
                OstrakonSeal.PublicKey.fromBytes(Arrays.copyOf(data, MLKEM1024_PK_LEN), OstrakonSeal.SUITE_MLKEM1024_AESGCM);
            } catch (OstrakonSeal.BadKey e) {
                throw new BadKey(String.format("invalid profile 0x%02x public key: %s", profile, e.getMessage()));
            }
            if (profile == PROFILE_MLKEM1024_P384 && !validP384Point(data, MLKEM1024_PK_LEN)) {
                throw new BadKey("invalid profile 0x02 public key: P-384 point is not an uncompressed point on the curve");
            }
            return new RecipientPublicKey(profile, data.clone(), null);
        }

        public int profile() { return profile; }
        public byte[] toBytes() { return bytes.clone(); }
        public byte[] keyId() { return OstrakonSealV2.keyId(this); }

        /** The IDENTITY_KID of the verified epoch bundle this key came from (epochRecipient), else null. */
        public byte[] epochIdentityKid() { return epochKid == null ? null : epochKid.clone(); }

        byte[] raw() { return bytes; }

        @Override public boolean equals(Object o) {
            return o instanceof RecipientPublicKey r && r.profile == profile && Arrays.equals(r.bytes, bytes);
        }

        @Override public int hashCode() { return 31 * profile + Arrays.hashCode(bytes); }

        @Override public String toString() {
            return String.format("RecipientPublicKey(profile=0x%02x, kid=%s…)", profile,
                HexFormat.of().formatHex(keyId(), 0, 8));
        }
    }

    /**
     * What an opener supplies: a private key held as its seed (profile 0x01:
     * the 64-byte FIPS 203 seed {@code d || z}; profile 0x02: the 32-byte
     * draft-ietf-hpke-pq MLKEM1024-P384 seed), an epoch key bound to its
     * verified bundle, or a decapsulator (the key stays with a custodian).
     */
    public static final class Identity {
        private final int profile;
        private final RecipientPublicKey publicKey;
        private final java.security.PrivateKey jdkKey;   // local identities: the ML-KEM-1024 key
        private final java.security.PrivateKey ecKey;    // local profile-0x02 identities: the SunEC P-384 key
        private final byte[] seed;                        // local identities
        private final KEM.Decapsulator custodian;         // decapsulator identities
        private final P384KeyExchange exchanger;          // profile-0x02 decapsulator identities
        private final byte[] epochKid;                    // epoch identities

        private Identity(int profile, RecipientPublicKey pk, java.security.PrivateKey jdkKey,
                         java.security.PrivateKey ecKey, byte[] seed, KEM.Decapsulator custodian,
                         P384KeyExchange exchanger, byte[] epochKid) {
            this.profile = profile;
            this.publicKey = pk;
            this.jdkKey = jdkKey;
            this.ecKey = ecKey;
            this.seed = seed;
            this.custodian = custodian;
            this.exchanger = exchanger;
            this.epochKid = epochKid;
        }

        /** The same key material bound to an epoch bundle's IDENTITY_KID. */
        private Identity withEpochKid(byte[] kid) {
            return new Identity(profile, publicKey, jdkKey, ecKey, seed, custodian, exchanger, kid);
        }

        /**
         * A fresh identity from a seed drawn from the OS CSPRNG: 64 bytes for
         * profile 0x01, 32 bytes for profile 0x02 (as Go's crypto/hpke
         * GenerateKey). Unknown profile: InvalidFormat.
         */
        public static Identity generate(int profile) {
            if (!knownProfile(profile)) throw new InvalidFormat(String.format("unknown profile 0x%02x", profile));
            byte[] s = new byte[profile == PROFILE_MLKEM1024 ? MLKEM1024_SEED_LEN : MLKEM1024_P384_SEED_LEN];
            OstrakonSeal.osRandom().nextBytes(s);
            try {
                return fromSeed(profile, s);
            } finally {
                Arrays.fill(s, (byte) 0);
            }
        }

        /**
         * Import an identity from its seed, the only private-key interchange
         * form (SPEC-v2.md 3.2): the 64-byte FIPS 203 seed for profile 0x01,
         * the 32-byte MLKEM1024-P384 seed for profile 0x02 (expanded with
         * SHAKE-256 exactly as Go's crypto/hpke does; see
         * SealV2Primitives for where that differs from the draft).
         * Any other length, an expanded key included, is BadKey. Unknown
         * profile: InvalidFormat.
         */
        public static Identity fromSeed(int profile, byte[] seed) {
            if (profile == PROFILE_MLKEM1024_P384) return fromSeedP384(seed);
            if (profile != PROFILE_MLKEM1024) throw new InvalidFormat(String.format("unknown profile 0x%02x", profile));
            if (seed == null || seed.length != MLKEM1024_SEED_LEN) {
                throw new BadKey("profile 0x01 private key is the 64-byte seed, got "
                    + (seed == null ? 0 : seed.length) + " bytes");
            }
            OstrakonSeal.KeyPair kp = mlkemFromSeed(seed);
            try {
                RecipientPublicKey pk = RecipientPublicKey.fromBytes(profile, kp.pub.bytes);
                return new Identity(profile, pk, OstrakonSeal.jdkKeyOf(kp.priv), null, seed.clone(), null, null, null);
            } finally {
                // The v1 key pair holds its own copies of the seed and expanded key.
                Arrays.fill(kp.priv.seed, (byte) 0);
                Arrays.fill(kp.priv.bytes, (byte) 0);
            }
        }

        private static OstrakonSeal.KeyPair mlkemFromSeed(byte[] seed64) {
            try {
                return OstrakonSeal.generateKeypairFromSeed(seed64, OstrakonSeal.SUITE_MLKEM1024_AESGCM);
            } catch (OstrakonSeal.BadKey e) {
                throw new BadKey(e.getMessage());
            } catch (OstrakonSeal.OstrakonSealError e) {
                throw new SealV2Error(e.getMessage());
            }
        }

        private static Identity fromSeedP384(byte[] seed) {
            if (seed == null || seed.length != MLKEM1024_P384_SEED_LEN) {
                throw new BadKey("profile 0x02 private key is the " + MLKEM1024_P384_SEED_LEN + "-byte seed, got "
                    + (seed == null ? 0 : seed.length) + " bytes");
            }
            byte[][] parts = mlkem1024P384Expand(seed);   // {ML-KEM-1024 seed, P-384 scalar}
            OstrakonSeal.KeyPair kp = null;
            try {
                kp = mlkemFromSeed(parts[0]);
                java.security.KeyPair ec = p384KeyPairFromScalar(parts[1]);
                RecipientPublicKey pk = RecipientPublicKey.fromBytes(PROFILE_MLKEM1024_P384,
                    concat(kp.pub.bytes, p384Encode(ec.getPublic())));   // parsed: same path as a sender's
                return new Identity(PROFILE_MLKEM1024_P384, pk, OstrakonSeal.jdkKeyOf(kp.priv), ec.getPrivate(),
                    seed.clone(), null, null, null);
            } finally {
                Arrays.fill(parts[0], (byte) 0);
                Arrays.fill(parts[1], (byte) 0);
                if (kp != null) {
                    Arrays.fill(kp.priv.seed, (byte) 0);
                    Arrays.fill(kp.priv.bytes, (byte) 0);
                }
            }
        }

        /**
         * Best-effort wipe of a local identity's secrets: the seed, and the
         * JDK keys if they are Destroyable (SunJCE's ML-KEM and SunEC's EC
         * private keys are not; their copies stay until garbage collection).
         */
        void wipe() {
            if (seed != null) Arrays.fill(seed, (byte) 0);
            for (java.security.PrivateKey k : new java.security.PrivateKey[] { jdkKey, ecKey }) {
                if (k == null) continue;
                try {
                    k.destroy();
                } catch (javax.security.auth.DestroyFailedException | RuntimeException e) {
                    // Not destroyable; the seed copy is wiped above.
                }
            }
        }

        /**
         * An epoch identity (SPEC-v2.md 13): the epoch key imported from its
         * seed and bound to the bundle that published its public key. The
         * bundle's version, signature and IDENTITY_KID are verified against
         * {@code pinned}, and the seed must derive the bundle's EPOCH_PK; any
         * failure is BadKey. The validity window is not checked: a recipient
         * opens until it destroys the seed. The identity's recipient kid is
         * the bundle's IDENTITY_KID (issue I7). Pass in {@code pinned} only this
         * opener's OWN identity public key(s) (SPEC-v2.md 13, opener side): the
         * checks are the bundle signature, BVER = 0x01, the bundle PROFILE
         * equal to the key's profile, IDENTITY_KID the kid of a pinned key, and
         * the seed's public key equal to EPOCH_PK (TSEAL-00102).
         */
        public static Identity fromEpochSeed(byte[] seed, byte[] bundle, Collection<SignerPublicKey> pinned) {
            EpochBundle b = verifyBundle(bundle, pinned, null, null, null, null);
            Identity id = fromSeed(b.profile, seed);   // the seed's profile is the bundle's PROFILE
            if (id.profile != b.profile || !MessageDigest.isEqual(id.publicKey.bytes, b.epochPublicKey.bytes)) {
                id.wipe();   // TSEAL-00102 (B13): do not leave the refused seed behind
                throw new BadKey("epoch seed does not derive the bundle's epoch public key");
            }
            // The epoch identity takes over the throwaway identity's seed copy and JDK keys.
            return id.withEpochKid(b.identityKid.clone());
        }

        /**
         * An identity whose ML-KEM-1024 private key stays with a custodian
         * (KMS, HSM; SPEC-v2.md 14): a {@link KEM.Decapsulator} for the
         * recipient key, typically from an HSM provider's
         * {@code KEM.getInstance("ML-KEM-1024", hsm).newDecapsulator(key)}.
         * It must take 1 568-byte encapsulations and return 32-byte secrets
         * (else BadKey here) with FIPS 203 implicit rejection, so a v1
         * custodian serves v2 profile 0x01 unchanged. Opening calls it at most
         * once per candidate stanza and runs the HPKE key schedule and AEAD
         * here; any exception from it, or a secret that is null or not 32
         * bytes (a non-extractable secret key included), stops opening with
         * CustodyError. The custodian sees the shared secret: it is inside
         * the recipient's trust boundary. A Decapsulator object is not
         * assumed thread-safe: do not open with one identity concurrently
         * unless the provider documents that it is. Profile 0x01 only: a
         * profile 0x02 key needs the P-384 half too, see
         * {@link #fromDecapsulator(RecipientPublicKey, KEM.Decapsulator, P384KeyExchange)}
         * (BadKey here).
         *
         * <p>The public key is TRUSTED INPUT (SPEC-v2.md 14): the library cannot
         * check that the custodian holds the matching private key. A wrong key
         * makes every open fail and the derived recipient kid wrong; run a
         * one-time self-test when configuring (seal a random message to the
         * key, open it through the custodian).
         *
         * <p>For an EPOCH key use {@link #fromEpochDecapsulator}, which verifies
         * the bundle as the opener side of SPEC-v2.md 13 requires. A key that
         * came from {@link OstrakonSealV2#epochRecipient} (a verified bundle)
         * keeps its epoch flag here: the identity's recipient kid is the
         * bundle's IDENTITY_KID and a supplied recipient kid is refused
         * (TSEAL-00102, review B10).
         */
        public static Identity fromDecapsulator(RecipientPublicKey publicKey, KEM.Decapsulator decapsulator) {
            return fromDecapsulator(publicKey, decapsulator, null);
        }

        /**
         * A custodian identity for either profile (SPEC-v2.md 14). Profile
         * 0x01: {@code exchange} must be null. Profile 0x02 (MLKEM1024-P384):
         * {@code decapsulator} is the ML-KEM-1024 half exactly as for profile
         * 0x01, and {@code exchange} is the P-384 half (the recipient's P-384
         * private key stays with the custodian; see {@link P384KeyExchange});
         * a missing one is BadKey. The peer point is validated before either
         * custodian is called (issue I2) and the draft-ietf-hpke-pq combiner,
         * the HPKE key schedule and the AEAD run here. At most one
         * decapsulator call and one exchange call per candidate stanza; any
         * custodian failure, or a reply of the wrong length (32 bytes from the
         * decapsulator, 48 from the exchange), is CustodyError. Everything
         * else as {@link #fromDecapsulator(RecipientPublicKey, KEM.Decapsulator)},
         * the public key included: TRUSTED INPUT.
         */
        public static Identity fromDecapsulator(RecipientPublicKey publicKey, KEM.Decapsulator decapsulator,
                                                P384KeyExchange exchange) {
            if (publicKey == null || decapsulator == null) throw new BadKey("public key and decapsulator are required");
            checkCustodians(publicKey.profile, decapsulator, exchange);
            byte[] ek = publicKey.epochKid == null ? null : publicKey.epochKid.clone();
            return new Identity(publicKey.profile, new RecipientPublicKey(publicKey.profile, publicKey.bytes, null), null,
                null, null, decapsulator, exchange, ek);
        }

        /**
         * A decapsulator identity over an EPOCH key (SPEC-v2.md 13 and 14,
         * TSEAL-00102 review B10): the bundle is verified against {@code pinned}
         * (this opener's own identity public key(s)) exactly as in
         * {@link #fromEpochSeed}: signature, BVER, PROFILE, IDENTITY_KID the
         * kid of a pinned key; any failure BadKey. The identity's public key
         * is the bundle's EPOCH_PK, so "the public key given equals EPOCH_PK"
         * holds by construction (the custodian must hold that key: trusted,
         * see {@link #fromDecapsulator}). No validity window is checked. The
         * identity carries the epoch flag: its recipient kid is the bundle's
         * IDENTITY_KID and a supplied recipient kid is refused
         * (InvalidFormat). Profile 0x01 only (a profile 0x02 bundle is
         * BadKey here; use the overload with a {@link P384KeyExchange}).
         */
        public static Identity fromEpochDecapsulator(byte[] bundle, Collection<SignerPublicKey> pinned,
                                                     KEM.Decapsulator decapsulator) {
            return fromEpochDecapsulator(bundle, pinned, decapsulator, null);
        }

        /**
         * {@link #fromEpochDecapsulator(byte[], Collection, KEM.Decapsulator)}
         * for either profile: for a profile 0x02 bundle {@code exchange} is the
         * P-384 half of the epoch key's custodian (required), for profile
         * 0x01 it must be null.
         */
        public static Identity fromEpochDecapsulator(byte[] bundle, Collection<SignerPublicKey> pinned,
                                                     KEM.Decapsulator decapsulator, P384KeyExchange exchange) {
            if (decapsulator == null) throw new BadKey("decapsulator is required");
            EpochBundle b = verifyBundle(bundle, pinned, null, null, null, null);
            checkCustodians(b.profile, decapsulator, exchange);
            return new Identity(b.profile, new RecipientPublicKey(b.profile, b.epochPublicKey.bytes.clone(), null), null,
                null, null, decapsulator, exchange, b.identityKid.clone());
        }

        private static void checkCustodians(int profile, KEM.Decapsulator decapsulator, P384KeyExchange exchange) {
            if (profile == PROFILE_MLKEM1024 && exchange != null) {
                throw new BadKey("profile 0x01 decapsulator identities take no P-384 exchange");
            }
            if (profile == PROFILE_MLKEM1024_P384 && exchange == null) {
                throw new BadKey("profile 0x02 decapsulator identities need a P-384 exchange");
            }
            if (decapsulator.encapsulationSize() != MLKEM1024_CT_LEN || decapsulator.secretSize() != MLKEM1024_SS_LEN) {
                throw new BadKey("decapsulator is not ML-KEM-1024 (encapsulation " + decapsulator.encapsulationSize()
                    + " bytes, secret " + decapsulator.secretSize() + " bytes)");
            }
        }

        public int profile() { return profile; }
        public RecipientPublicKey publicKey() { return publicKey; }
        public boolean isDecapsulator() { return custodian != null; }

        /** The seed (64 bytes for profile 0x01, 32 for 0x02). BadKey for a decapsulator identity (the custodian holds the key). */
        public byte[] seed() {
            if (custodian != null) throw new BadKey("a decapsulator identity has no exportable seed (the custodian holds it)");
            return seed.clone();
        }

        /** IDENTITY_KID of the verified bundle for an epoch identity, else null. */
        public byte[] epochIdentityKid() { return epochKid == null ? null : epochKid.clone(); }

        /**
         * The kid this identity is checked under in a signer trailer's
         * recipient list (SPEC-v2.md 9.3 step 3): the bundle's IDENTITY_KID
         * for an epoch identity, the kid of its own public key otherwise. A
         * recipient that re-wraps an envelope to an archive key records this
         * value in its own archive record.
         */
        public byte[] recipientKid() {
            return epochKid != null ? epochKid.clone() : keyId(publicKey);
        }

        /**
         * The KEM step for one candidate stanza ({@code enc} = HPKE_ENC of
         * the identity's profile): the 32-byte KEM shared secret, or null if
         * a local key could not decapsulate (a failed candidate). A custodian
         * failure is CustodyError. For profile 0x02 the caller has validated
         * the P-384 half of {@code enc} (issue I2) before this call.
         */
        byte[] decapsulate(byte[] enc) {
            if (profile == PROFILE_MLKEM1024) return mlkemDecaps(enc);
            byte[] ctPq = Arrays.copyOf(enc, MLKEM1024_CT_LEN);
            byte[] ctT = Arrays.copyOfRange(enc, MLKEM1024_CT_LEN, enc.length);
            byte[] ssPq = mlkemDecaps(ctPq);
            if (ssPq == null) return null;
            byte[] ssT = null;
            try {
                ssT = p384Exchange(ctT);
                if (ssT == null) return null;
                return mlkem1024P384Combine(ssPq, ssT, ctT, Arrays.copyOfRange(publicKey.bytes, MLKEM1024_PK_LEN, publicKey.bytes.length));
            } finally {
                Arrays.fill(ssPq, (byte) 0);
                if (ssT != null) Arrays.fill(ssT, (byte) 0);
            }
        }

        /** ML-KEM-1024 Decaps of a 1 568-byte ciphertext, locally or through the custodian. */
        private byte[] mlkemDecaps(byte[] ct) {
            if (custodian == null) {
                try {
                    SecretKey k = mlkemDecapsulator(jdkKey).decapsulate(ct);
                    byte[] ss = k.getEncoded();
                    return ss != null && ss.length == MLKEM1024_SS_LEN ? ss : null;
                } catch (DecapsulateException | RuntimeException e) {
                    return null;
                }
            }
            SecretKey k;
            try {
                k = custodian.decapsulate(ct);
            } catch (DecapsulateException | RuntimeException e) {
                throw new CustodyError("ML-KEM-1024 custodian failed: " + e.getClass().getSimpleName() + ": " + e.getMessage());
            }
            byte[] ss = k == null ? null : k.getEncoded();
            if (ss == null || ss.length != MLKEM1024_SS_LEN) {
                throw new CustodyError("ML-KEM-1024 custodian did not return a 32-byte shared secret");
            }
            return ss;
        }

        /** The P-384 half: the 48-byte x-coordinate, locally in SunEC or through the custodian. */
        private byte[] p384Exchange(byte[] point) {
            if (exchanger == null) {
                java.security.PublicKey peer = p384PublicKey(point, 0);
                if (peer == null) return null;
                try {
                    return p384Agree(ecKey, peer);
                } catch (java.security.GeneralSecurityException | RuntimeException e) {
                    return null;
                }
            }
            byte[] z;
            try {
                z = exchanger.exchange(point.clone());
            } catch (Exception e) {
                throw new CustodyError("P-384 custodian failed: " + e.getClass().getSimpleName() + ": " + e.getMessage());
            }
            if (z == null || z.length != P384_SHARED_LEN) {
                throw new CustodyError("P-384 custodian did not return a 48-byte shared secret");
            }
            return z.clone();
        }

        @Override public String toString() {
            return String.format("Identity(profile=0x%02x, kid=%s…)", profile, HexFormat.of().formatHex(keyId(publicKey), 0, 8));
        }
    }

    /** An ML-DSA-87 public key (2 592 bytes). */
    public static final class SignerPublicKey {
        private final byte[] bytes;
        private final java.security.PublicKey jpub;

        private SignerPublicKey(byte[] bytes, java.security.PublicKey jpub) {
            this.bytes = bytes;
            this.jpub = jpub;
        }

        /** BadKey for a wrong length or a key the provider refuses. */
        public static SignerPublicKey fromBytes(byte[] data) {
            if (data == null || data.length != MLDSA87_PK_LEN) {
                throw new BadKey("ML-DSA-87 public key must be " + MLDSA87_PK_LEN + " bytes, got "
                    + (data == null ? 0 : data.length));
            }
            byte[] c = data.clone();
            return new SignerPublicKey(c, mldsaPublic(c));
        }

        public byte[] toBytes() { return bytes.clone(); }
        public byte[] keyId() { return OstrakonSealV2.keyId(this); }
        boolean verify(byte[] msg, byte[] sig) { return mldsaVerify(jpub, msg, sig); }

        @Override public boolean equals(Object o) {
            return o instanceof SignerPublicKey s && Arrays.equals(s.bytes, bytes);
        }

        @Override public int hashCode() { return Arrays.hashCode(bytes); }
    }

    /** An ML-DSA-87 signing key, held as its 32-byte FIPS 204 seed. */
    public static final class SignerKey {
        private final byte[] seed;
        private final java.security.PrivateKey jpriv;
        private final SignerPublicKey publicKey;

        private SignerKey(byte[] seed) {
            if (seed == null || seed.length != MLDSA87_SEED_LEN) {
                throw new BadKey("ML-DSA-87 seed must be " + MLDSA87_SEED_LEN + " bytes, got "
                    + (seed == null ? 0 : seed.length));
            }
            this.seed = seed.clone();
            this.jpriv = mldsaPrivateFromSeed(this.seed);
            this.publicKey = SignerPublicKey.fromBytes(mldsaPublicFromSeed(this.seed, jpriv));
        }

        public static SignerKey generate() {
            byte[] s = new byte[MLDSA87_SEED_LEN];
            OstrakonSeal.osRandom().nextBytes(s);
            try {
                return new SignerKey(s);
            } finally {
                Arrays.fill(s, (byte) 0);
            }
        }

        public static SignerKey fromSeed(byte[] seed) { return new SignerKey(seed); }
        public byte[] seed() { return seed.clone(); }
        public SignerPublicKey publicKey() { return publicKey; }

        /** Pure ML-DSA-87, hedged, empty context. */
        byte[] sign(byte[] msg) { return mldsaSign(jpriv, msg); }
    }

    /**
     * SPEC-v2.md 5: kid(ALG, pk) = SHA-384("ostrakon key id v1" ‖ 0x06 ‖ ALG ‖ pk),
     * 48 bytes; ALG is the profile for a recipient key. Public, never written
     * in clear on the wire.
     */
    public static byte[] keyId(RecipientPublicKey pk) {
        return sha384(KEY_ID_LABEL, new byte[] { (byte) VARIANT, (byte) pk.profile }, pk.bytes);
    }

    /** kid(0x81, pk) for an ML-DSA-87 public key. */
    public static byte[] keyId(SignerPublicKey pk) {
        return sha384(KEY_ID_LABEL, new byte[] { (byte) VARIANT, (byte) KEY_ID_ALG_ML_DSA_87 }, pk.bytes);
    }

    // ---- Epoch recipient keys (SPEC-v2.md 13) -------------------------------

    /**
     * A parsed epoch bundle. Parsing checks structure only; use
     * {@link #epochRecipient} / {@link #verifyEpochBundle} before trusting it.
     * The epoch public key is exposed only as raw bytes
     * ({@link #epochPublicKeyBytes}), never as a sealable
     * {@link RecipientPublicKey}: {@link #epochRecipient} is the only way to
     * get a sealable epoch key (SPEC-v2.md 13, TSEAL-00102 review B5).
     * Times are Unix seconds and, like SEQ, unsigned 64-bit values held in
     * Java longs (compare with {@link Long#compareUnsigned}).
     */
    public static final class EpochBundle {
        public final int version;
        public final int profile;
        private final byte[] identityKid;
        public final long notBefore;
        public final long notAfter;
        public final long seq;
        private final RecipientPublicKey epochPublicKey;
        private final byte[] signature;

        EpochBundle(int version, int profile, byte[] identityKid, long notBefore, long notAfter, long seq,
                    RecipientPublicKey epochPublicKey, byte[] signature) {
            this.version = version;
            this.profile = profile;
            this.identityKid = identityKid;
            this.notBefore = notBefore;
            this.notAfter = notAfter;
            this.seq = seq;
            this.epochPublicKey = epochPublicKey;
            this.signature = signature;
        }

        public byte[] identityKid() { return identityKid.clone(); }
        /** EPOCH_PK as raw bytes (not sealable; seal only through {@link OstrakonSealV2#epochRecipient}). */
        public byte[] epochPublicKeyBytes() { return epochPublicKey.bytes.clone(); }
        public byte[] signature() { return signature.clone(); }

        public byte[] signedPart() {
            return concat(new byte[] { (byte) version, (byte) profile }, identityKid,
                be(notBefore, 8), be(notAfter, 8), be(seq, 8), epochPublicKey.bytes);
        }

        public byte[] toBytes() { return concat(signedPart(), signature); }

        /** Structural parse; every failure is BadKey (section 13). */
        public static EpochBundle fromBytes(byte[] data) {
            if (data == null || data.length < EPOCH_HEAD_LEN + MLDSA87_SIG_LEN) throw new BadKey("epoch bundle too short");
            int bver = data[0] & 0xff, profile = data[1] & 0xff;
            if (bver != EPOCH_BUNDLE_VERSION) throw new BadKey(String.format("epoch bundle version 0x%02x is not 0x01", bver));
            if (!knownProfile(profile)) throw new BadKey(String.format("epoch bundle for unknown profile 0x%02x", profile));
            int n = npk(profile);
            if (data.length != EPOCH_HEAD_LEN + n + MLDSA87_SIG_LEN) throw new BadKey("epoch bundle has the wrong length for its profile");
            int o = 2;
            byte[] kid = Arrays.copyOfRange(data, o, o + KEY_ID_LEN);
            o += KEY_ID_LEN;
            long nb = readBe(data, o, 8), na = readBe(data, o + 8, 8), seq = readBe(data, o + 16, 8);
            o += 24;
            RecipientPublicKey pk = RecipientPublicKey.fromBytes(profile, Arrays.copyOfRange(data, o, o + n));
            return new EpochBundle(bver, profile, kid, nb, na, seq, pk, Arrays.copyOfRange(data, o + n, data.length));
        }
    }

    /** An identity's newly issued epoch key: the epoch identity (bound to the bundle) and the bundle. */
    public static final class IssuedEpoch {
        public final Identity identity;
        public final EpochBundle bundle;
        IssuedEpoch(Identity identity, EpochBundle bundle) {
            this.identity = identity;
            this.bundle = bundle;
        }
    }

    private static Map<ByteBuffer, SignerPublicKey> kidMap(Collection<SignerPublicKey> keys) {
        Map<ByteBuffer, SignerPublicKey> out = new HashMap<>();
        if (keys == null) return out;
        for (SignerPublicKey k : keys) {
            if (k == null) throw new BadKey("null signer public key");
            out.put(ByteBuffer.wrap(keyId(k)), k);
        }
        return out;
    }

    /** Section 13 checks; a null profile / now / maxLifetime / minSeq skips that check. */
    private static EpochBundle verifyBundle(byte[] bundle, Collection<SignerPublicKey> pinned, Integer profile,
                                            Long now, Long maxLifetime, Long minSeq) {
        EpochBundle b = EpochBundle.fromBytes(bundle);
        if (profile != null && b.profile != profile) {
            throw new BadKey(String.format("epoch bundle of profile 0x%02x under profile 0x%02x", b.profile, profile));
        }
        SignerPublicKey pk = kidMap(pinned).get(ByteBuffer.wrap(b.identityKid));
        if (pk == null) throw new BadKey("epoch bundle IDENTITY_KID is not a pinned identity key");
        if (!pk.verify(concat(EPOCH_LABEL, b.signedPart()), b.signature)) {
            throw new BadKey("epoch bundle signature does not verify");
        }
        if (now != null && !(Long.compareUnsigned(b.notBefore, now) <= 0 && Long.compareUnsigned(now, b.notAfter) < 0)) {
            throw new BadKey("epoch bundle is expired or not yet valid");
        }
        if (maxLifetime != null && !(Long.compareUnsigned(b.notAfter, b.notBefore) > 0
                && Long.compareUnsigned(b.notAfter - b.notBefore, maxLifetime) <= 0)) {
            throw new BadKey("epoch bundle lifetime exceeds the configured maximum");
        }
        if (minSeq != null && Long.compareUnsigned(b.seq, minSeq) < 0) {
            throw new BadKey("epoch bundle SEQ is below the highest seen for this (identity, profile)");
        }
        return b;
    }

    /**
     * Verify an epoch bundle as a sender must before sealing to it
     * (SPEC-v2.md 13): BVER = 0x01; PROFILE = {@code profile}; IDENTITY_KID is
     * the kid of a key in {@code pinned} and BSIG verifies under it;
     * NOT_BEFORE ≤ now < NOT_AFTER ({@code now} in Unix seconds, null = the
     * current time); 0 < NOT_AFTER − NOT_BEFORE ≤ {@code maxLifetime};
     * SEQ ≥ {@code minSeq} (pass the highest SEQ seen for this (identity, profile) to
     * refuse a rollback; remembering it is the caller's job). Any failure is
     * BadKey; never fall back to another key.
     */
    public static EpochBundle verifyEpochBundle(byte[] bundle, Collection<SignerPublicKey> pinned, int profile,
                                                Long now, long maxLifetime, long minSeq) {
        return verifyEpochBundle(bundle, pinned, profile, now, maxLifetime, minSeq, null);
    }

    /**
     * {@link #verifyEpochBundle(byte[], Collection, int, Long, long, long)}
     * plus the rollback rules of SPEC-v2.md 13 against {@code previous}, the
     * bundle this sender last accepted for the same (identity, profile)
     * (TSEAL-00102; null = none). SEQ is scoped per (identity, profile):
     * {@code previous} must parse (else BadKey) and carry the new bundle's
     * IDENTITY_KID and PROFILE (else InvalidFormat, a caller error); a new
     * SEQ below the previous one is BadKey (rollback); an equal SEQ is
     * compared on the SIGNED PART only (every byte but the trailing BSIG): a
     * different signed part is BadKey (equivocation), an identical one passes
     * even with a different BSIG (ML-DSA-87 signing is hedged, so an honest
     * re-signature differs); a higher SEQ passes. A sender that remembers nothing cannot detect a rollback: an
     * older captured bundle stays sealable until its NOT_AFTER (up to the
     * maximum lifetime); persist the previous bundle, or shorten the lifetime,
     * to close that window.
     */
    public static EpochBundle verifyEpochBundle(byte[] bundle, Collection<SignerPublicKey> pinned, int profile,
                                                Long now, long maxLifetime, long minSeq, byte[] previous) {
        long t = now != null ? now : System.currentTimeMillis() / 1000;
        EpochBundle b = verifyBundle(bundle, pinned, profile, t, maxLifetime, minSeq);
        if (previous != null) checkPrevious(b, previous);
        return b;
    }

    private static void checkPrevious(EpochBundle b, byte[] previous) {
        EpochBundle p = EpochBundle.fromBytes(previous);   // structural; BadKey
        if (p.profile != b.profile || !Arrays.equals(p.identityKid, b.identityKid)) {
            throw new InvalidFormat("previous epoch bundle is for another (identity, profile)");
        }
        int c = Long.compareUnsigned(b.seq, p.seq);
        if (c < 0) throw new BadKey("epoch bundle SEQ is below the highest seen for this (identity, profile)");
        if (c == 0 && !Arrays.equals(b.signedPart(), p.signedPart())) {
            throw new BadKey("epoch bundle has the same SEQ as the previous bundle for this (identity, profile) "
                + "but different signed content");
        }
    }

    /** {@link #verifyEpochBundle} with the current time, the 8-day default maximum lifetime and no SEQ floor. */
    public static EpochBundle verifyEpochBundle(byte[] bundle, Collection<SignerPublicKey> pinned, int profile) {
        return verifyEpochBundle(bundle, pinned, profile, null, DEFAULT_EPOCH_MAX_LIFETIME, 0);
    }

    /**
     * The recipient key to seal to, from a bundle that passes
     * {@link #verifyEpochBundle}. It carries the bundle's IDENTITY_KID, which
     * a signed seal lists in the trailer by default (section 9.3). Seal to an
     * epoch key only through this call, so the bundle is always verified.
     * The key carries the bundle's NOT_BEFORE and NOT_AFTER, and every seal
     * and rewrap checks NOT_BEFORE ≤ now < NOT_AFTER again (BadKey,
     * TSEAL-00102) against the real clock: {@code now} applies to this
     * verification only and is never stored or reused at sealing.
     */
    public static RecipientPublicKey epochRecipient(byte[] bundle, Collection<SignerPublicKey> pinned, int profile,
                                                    Long now, long maxLifetime, long minSeq) {
        return epochRecipient(bundle, pinned, profile, now, maxLifetime, minSeq, null);
    }

    /** {@link #epochRecipient(byte[], Collection, int, Long, long, long)} with the previous-bundle rollback rules of {@link #verifyEpochBundle(byte[], Collection, int, Long, long, long, byte[])}. */
    public static RecipientPublicKey epochRecipient(byte[] bundle, Collection<SignerPublicKey> pinned, int profile,
                                                    Long now, long maxLifetime, long minSeq, byte[] previous) {
        EpochBundle b = verifyEpochBundle(bundle, pinned, profile, now, maxLifetime, minSeq, previous);
        return new RecipientPublicKey(b.profile, b.epochPublicKey.bytes.clone(), b.identityKid.clone(), b.notBefore, b.notAfter);
    }

    public static RecipientPublicKey epochRecipient(byte[] bundle, Collection<SignerPublicKey> pinned, int profile) {
        return epochRecipient(bundle, pinned, profile, null, DEFAULT_EPOCH_MAX_LIFETIME, 0);
    }

    static EpochBundle signEpochBundle(SignerKey identityKey, RecipientPublicKey epochPk, long notBefore, long notAfter,
                                       long seq) {
        if (Long.compareUnsigned(notAfter, notBefore) <= 0) throw new InvalidFormat("not_after must be later than not_before");
        EpochBundle unsigned = new EpochBundle(EPOCH_BUNDLE_VERSION, epochPk.profile, keyId(identityKey.publicKey),
            notBefore, notAfter, seq, epochPk, new byte[0]);
        byte[] sig = identityKey.sign(concat(EPOCH_LABEL, unsigned.signedPart()));
        return new EpochBundle(unsigned.version, unsigned.profile, unsigned.identityKid, notBefore, notAfter, seq, epochPk, sig);
    }

    /**
     * Issue a new epoch key (SPEC-v2.md 13). The epoch private key comes from a
     * FRESH seed drawn from the OS CSPRNG, independent of {@code identityKey}
     * and every other secret; it is never derived from a long-term secret
     * (issue I1), so destroying it leaves nothing to recompute it from.
     * {@code seq} must increase with every bundle the identity issues (the
     * caller keeps the counter; unsigned). {@code notBefore} null = now (Unix
     * seconds); {@code lifetime} in seconds (default
     * {@link #DEFAULT_EPOCH_MAX_LIFETIME}). Keep the epoch seed only until
     * NOT_AFTER plus a grace period, re-wrap what must stay readable to an
     * archive key first, then destroy it. Both profiles; the epoch seed is
     * 64 bytes for profile 0x01 and 32 bytes for profile 0x02 (TSEAL-00116).
     */
    public static IssuedEpoch issueEpochKey(SignerKey identityKey, int profile, long seq, Long notBefore, long lifetime) {
        if (identityKey == null) throw new BadKey("identity key required");
        if (!knownProfile(profile)) throw new InvalidFormat(String.format("unknown profile 0x%02x", profile));
        if (lifetime <= 0) throw new InvalidFormat("lifetime must be positive");
        long nb = notBefore != null ? notBefore : System.currentTimeMillis() / 1000;
        long na = nb + lifetime;
        if (Long.compareUnsigned(na, nb) <= 0) throw new InvalidFormat("not_before + lifetime outside the 64-bit range");
        Identity epoch = Identity.generate(profile);   // fresh CSPRNG seed
        EpochBundle bundle = signEpochBundle(identityKey, epoch.publicKey, nb, na, seq);
        Identity bound = epoch.withEpochKid(bundle.identityKid.clone());
        return new IssuedEpoch(bound, bundle);
    }

    public static IssuedEpoch issueEpochKey(SignerKey identityKey, int profile, long seq) {
        return issueEpochKey(identityKey, profile, seq, null, DEFAULT_EPOCH_MAX_LIFETIME);
    }

    // ---- Small helpers ------------------------------------------------------

    /**
     * Padmé (Nikitin et al., PETS 2019), SPEC-v2.md 9.2; {@code length} ≥ 0.
     * Checked arithmetic (TSEAL-00102): ArithmeticException if the padded
     * size does not fit in a signed 64-bit value.
     */
    public static long padme(long length) {
        if (length < 0) throw new IllegalArgumentException("negative length");
        if (length <= 2) return length;
        int e = 63 - Long.numberOfLeadingZeros(length);   // floor(log2 L)
        int s = 32 - Integer.numberOfLeadingZeros(e);    // floor(log2 E) + 1
        int z = e - s;
        long mask = (1L << z) - 1;
        return Math.addExact(length, mask) & ~mask;
    }

    /** SPEC-v2.md 4.6 for a payload plaintext of the given length. */
    public static long envelopeSize(int profile, int nrecip, int adLen, long payloadPlaintextLen) {
        if (!knownProfile(profile)) throw new InvalidFormat(String.format("unknown profile 0x%02x", profile));
        long n = payloadPlaintextLen;
        return FIXED_LEN + (long) nrecip * stanzaLen(profile) + HEADER_MAC_LEN + adLen
            + SALT_LEN + COMMITMENT_LEN + n + AEAD_TAG_LEN * (n / CHUNK_SIZE + 1);
    }

    private static byte[] readExact(InputStream src, int n) throws IOException {
        return src.readNBytes(n);
    }

    private static byte[] fixedHeader(long tsMs, int profile, int flags, int adLen, int nrecip) {
        return concat(be(tsMs, 6), new byte[] { (byte) VARIANT, (byte) profile }, be(flags, 2), be(adLen, 4), be(nrecip, 2));
    }

    /** SPEC-v2.md 6.2: HKDF-SHA-384(salt = SHA-384(pkR), ikm = HPKE_ENC, info = "ostrakon-seal v2 tag", L = 4). */
    static byte[] stanzaTag(byte[] pk, byte[] stanza, int encOff, int encLen) {
        byte[] enc = Arrays.copyOfRange(stanza, encOff, encOff + encLen);
        return hkdfExpand(SHA384, hkdfExtract(SHA384, sha384(pk), enc), TAG_INFO, TAG_LEN);
    }

    /** SPEC-v2.md 6.1: HPKE SealBase(pkR, info = label ‖ FIXED, aad = "", file_key); TAG ‖ HPKE_ENC ‖ HPKE_CT. */
    static byte[] makeStanza(byte[] fileKey, RecipientPublicKey r, byte[] fixed, boolean anonymous) {
        byte[] info = concat(WRAP_INFO, fixed);
        byte[] out = r.profile == PROFILE_MLKEM1024_P384
            ? hpkeSealMlkem1024P384(r.bytes, info, fileKey)
            : hpkeSealMlkem1024(r.bytes, info, fileKey);
        int nenc = npk(r.profile);   // Nenc == Npk for both profiles
        if (out.length != nenc + HPKE_CT_LEN) throw new SealV2Error("HPKE produced an unexpected length");
        byte[] tag = anonymous ? new byte[TAG_LEN] : stanzaTag(r.bytes, out, 0, nenc);
        return concat(tag, out);
    }

    /** SPEC-v2.md 7: HMAC-SHA-512(HKDF-Expand-SHA-512(file_key, "ostrakon-seal v2 header", 64), FIXED ‖ stanzas ‖ AD). */
    static byte[] headerMac(byte[] fileKey, byte[] fixed, List<byte[]> stanzas, byte[] ad) {
        byte[] kHdr = hkdfExpand(SHA512, fileKey, HEADER_INFO, HEADER_MAC_LEN);
        try {
            Hmac m = new Hmac(SHA512, kHdr).update(fixed);
            for (byte[] s : stanzas) m.update(s);
            return m.update(ad).doFinal();
        } finally {
            Arrays.fill(kHdr, (byte) 0);
        }
    }

    /** SPEC-v2.md 8: context = SHA-512("ostrakon-seal v2 ctx\0" ‖ PREFIX ‖ AD). */
    static byte[] payloadContext(byte[] prefix, byte[] ad) {
        return sha512(CTX_LABEL, prefix, ad);
    }

    // ---- c2sp.org/chunked-encryption@v1, Cobblestone-256 (section 8) --------

    /** {key(32), base_nonce(12), commitment(32)} = HKDF-Expand-SHA-512(file_key, prefix ‖ salt ‖ context, 76). */
    static byte[][] cobblestoneKeys(byte[] fileKey, byte[] salt, byte[] context) {
        if (fileKey.length != FILE_KEY_LEN) throw new DecryptionError();   // the input key is exactly 32 bytes
        byte[] okm = hkdfExpand(SHA512, fileKey, concat(C2SP_INFO, salt, context), 32 + 12 + COMMITMENT_LEN);
        try {
            return new byte[][] { Arrays.copyOfRange(okm, 0, 32), Arrays.copyOfRange(okm, 32, 44), Arrays.copyOfRange(okm, 44, 76) };
        } finally {
            Arrays.fill(okm, (byte) 0);
        }
    }

    private static byte[] chunkNonce(byte[] base, long i) {
        byte[] n = base.clone();
        for (int k = 0; k < 8; k++) n[11 - k] ^= (byte) (i >>> (8 * k));
        return n;
    }

    /** Constant-memory chunk loop; {@link #finish} writes the final chunk, shorter than CHUNK_SIZE and possibly empty. */
    private static final class ChunkWriter {
        private final OutputStream dst;
        private final Gcm aead;
        private final byte[] base;
        private final byte[] buf = new byte[CHUNK_SIZE];
        private int fill;
        private long i;

        ChunkWriter(OutputStream dst, byte[] key, byte[] base) {
            this.dst = dst;
            this.aead = new Gcm(key);
            this.base = base;
        }

        private void emit(int len) throws IOException {
            if (i >= MAX_CHUNKS) throw new InvalidFormat("payload exceeds 2^38 chunks");
            dst.write(aead.seal(chunkNonce(base, i), buf, 0, len));
            i++;
            fill = 0;
        }

        void write(byte[] data, int off, int len) throws IOException {
            while (len > 0) {
                int n = Math.min(len, CHUNK_SIZE - fill);
                System.arraycopy(data, off, buf, fill, n);
                fill += n;
                off += n;
                len -= n;
                if (fill == CHUNK_SIZE) emit(CHUNK_SIZE);
            }
        }

        void write(byte[] data) throws IOException { write(data, 0, data.length); }

        void finish() throws IOException {
            emit(fill);
            Arrays.fill(buf, (byte) 0);
        }
    }

    /** Receives each verified chunk's plaintext. */
    interface Sink {
        void accept(byte[] data) throws IOException;
    }

    /**
     * Open a Cobblestone-256 payload from {@code src}: the commitment is
     * compared before any chunk is decrypted; a chunk's plaintext reaches the
     * sink only after its tag verified. Every failure is DecryptionError.
     */
    static void chunkedOpen(InputStream src, Sink sink, byte[] fileKey, byte[] context) throws IOException {
        byte[] head = readExact(src, SALT_LEN + COMMITMENT_LEN);
        if (head.length != SALT_LEN + COMMITMENT_LEN) throw new DecryptionError();
        byte[][] k = cobblestoneKeys(fileKey, Arrays.copyOf(head, SALT_LEN), context);
        try {
            if (!ctEq(Arrays.copyOfRange(head, SALT_LEN, head.length), k[2])) throw new DecryptionError();
            Gcm aead = new Gcm(k[0]);
            for (long i = 0; ; i++) {
                if (i >= MAX_CHUNKS) throw new DecryptionError();
                byte[] buf = readExact(src, SEALED_CHUNK);
                if (buf.length < AEAD_TAG_LEN) throw new DecryptionError();   // missing or truncated final chunk
                byte[] pt = aead.openOrNull(chunkNonce(k[1], i), buf, 0, buf.length);
                if (pt == null) throw new DecryptionError();
                if (buf.length < SEALED_CHUNK) {                              // short chunk: the final one
                    // SPEC-v2.md 11 step 8 (TSEAL-00102, review B3): end of input
                    // is checked BEFORE the final chunk's plaintext is released.
                    if (src.read() != -1) {
                        Arrays.fill(pt, (byte) 0);
                        throw new DecryptionError();                          // trailing data
                    }
                    sink.accept(pt);
                    return;
                }
                sink.accept(pt);
            }
        } finally {
            Arrays.fill(k[0], (byte) 0);
        }
    }

    // ---- Header parsing (opening step 1), no secrets ------------------------

    private static final class Header {
        final byte[] fixed;
        final long tsMs;
        final int profile, flags, adLen, nrecip;
        final List<byte[]> stanzas;
        final byte[] headerMac, ad;

        Header(byte[] fixed, List<byte[]> stanzas, byte[] headerMac, byte[] ad) {
            this.fixed = fixed;
            this.tsMs = readBe(fixed, 0, 6);
            this.profile = fixed[7] & 0xff;
            this.flags = (int) readBe(fixed, 8, 2);
            this.adLen = (int) readBe(fixed, 10, 4);
            this.nrecip = (int) readBe(fixed, 14, 2);
            this.stanzas = stanzas;
            this.headerMac = headerMac;
            this.ad = ad;
        }

        byte[] prefix() { return Arrays.copyOf(fixed, PREFIX_LEN); }
        int length() { return FIXED_LEN + nrecip * stanzaLen(profile) + HEADER_MAC_LEN + adLen; }
    }

    private static Header readHeader(InputStream src, int maxAnonymousStanzas) throws IOException {
        byte[] fixed = readExact(src, FIXED_LEN);
        if (fixed.length != FIXED_LEN) throw new InvalidFormat("truncated fixed header");
        if ((fixed[6] & 0xff) != VARIANT) {
            throw new InvalidFormat(String.format("variant byte 0x%02x is not OstrakonSeal v2 (0x06)", fixed[6] & 0xff));
        }
        int profile = fixed[7] & 0xff;
        if (!knownProfile(profile)) throw new InvalidFormat(String.format("unknown profile 0x%02x", profile));
        int flags = (int) readBe(fixed, 8, 2);
        if ((flags & RESERVED_FLAGS) != 0) throw new InvalidFormat("reserved FLAGS bit set");
        long adLen = readBe(fixed, 10, 4);
        if (adLen > MAX_AD_LEN) throw new InvalidFormat("AD_LEN exceeds 65 536");
        int nrecip = (int) readBe(fixed, 14, 2);
        if (nrecip < 1 || nrecip > MAX_RECIPIENTS) throw new InvalidFormat("NRECIP outside 1..1 024");
        boolean anonymous = (flags & FLAG_ANONYMOUS) != 0;
        if (maxAnonymousStanzas < 0) throw new InvalidFormat("max_anonymous_stanzas must be >= 0");
        if (anonymous && nrecip > maxAnonymousStanzas) {
            throw new InvalidFormat("anonymous envelope has more than " + maxAnonymousStanzas + " stanzas");
        }
        int sl = stanzaLen(profile);
        byte[] blob = readExact(src, nrecip * sl);
        if (blob.length != nrecip * sl) throw new InvalidFormat("truncated stanzas");
        List<byte[]> stanzas = new ArrayList<>(nrecip);
        for (int k = 0; k < nrecip; k++) stanzas.add(Arrays.copyOfRange(blob, k * sl, (k + 1) * sl));
        byte[] mac = readExact(src, HEADER_MAC_LEN);
        byte[] ad = readExact(src, (int) adLen);
        if (mac.length != HEADER_MAC_LEN || ad.length != adLen) throw new InvalidFormat("truncated header");
        if (anonymous) {
            for (byte[] s : stanzas) {
                if (s[0] != 0 || s[1] != 0 || s[2] != 0 || s[3] != 0) throw new InvalidFormat("ANONYMOUS envelope with a non-zero tag");
            }
        }
        return new Header(fixed, Collections.unmodifiableList(stanzas), mac, ad);
    }

    private static List<Identity> asIdentities(Collection<Identity> identities) {
        if (identities == null) throw new BadKey("no identities");
        List<Identity> out = new ArrayList<>(identities);
        for (Identity i : out) if (i == null) throw new BadKey("null identity");
        return out;
    }

    private static final class Opened0 {
        final Header h;
        final byte[] fileKey;
        final Identity identity;
        Opened0(Header h, byte[] fileKey, Identity identity) {
            this.h = h;
            this.fileKey = fileKey;
            this.identity = identity;
        }
    }

    /** Opening steps 1-5 (SPEC-v2.md 11). */
    private static Opened0 openHeader(InputStream src, List<Identity> identities, int maxAnonymousStanzas) throws IOException {
        Header h = readHeader(src, maxAnonymousStanzas);                               // step 1
        int nenc = npk(h.profile);
        List<Identity> kept = new ArrayList<>();
        for (Identity i : identities) if (i.profile == h.profile) kept.add(i);
        if (kept.isEmpty()) throw new BadKey(String.format("no identity of profile 0x%02x", h.profile));   // step 2
        List<Object[]> candidates = new ArrayList<>();                                 // step 3
        boolean anonymous = (h.flags & FLAG_ANONYMOUS) != 0;
        // Tagged mode: at most MAX_TAGGED_CANDIDATES tag-matching stanzas per
        // identity, the first ones in stanza order (SPEC-v2.md 6.5, TSEAL-00102).
        // Tags are public, so this bounds the decapsulations (custodian calls)
        // anyone holding the public key can force. The rest are never attempted.
        int[] matched = new int[kept.size()];
        for (byte[] s : h.stanzas) {
            for (int k = 0; k < kept.size(); k++) {
                Identity ident = kept.get(k);
                if (anonymous) {
                    candidates.add(new Object[] { ident, s });
                } else if (Arrays.equals(s, 0, TAG_LEN, stanzaTag(ident.publicKey.bytes, s, TAG_LEN, nenc), 0, TAG_LEN)) {
                    if (matched[k]++ < MAX_TAGGED_CANDIDATES) candidates.add(new Object[] { ident, s });
                }
            }
        }
        if (candidates.isEmpty()) throw new NoMatchingRecipient("no stanza tag matches any identity");
        byte[] info = concat(WRAP_INFO, h.fixed);
        for (Object[] c : candidates) {                                                // step 4
            Identity ident = (Identity) c[0];
            byte[] s = (byte[]) c[1];
            byte[] enc = Arrays.copyOfRange(s, TAG_LEN, TAG_LEN + nenc);
            if (h.profile == PROFILE_MLKEM1024_P384 && !validP384Point(enc, MLKEM1024_CT_LEN)) {
                // SPEC-v2.md 11 step 4 / 14 (issue I2): an invalid P-384 point is
                // a failed candidate, decided from public bytes before the KEM
                // step, so it can never surface as CustodyError.
                continue;
            }
            byte[] ss = ident.decapsulate(enc);       // CustodyError stops opening
            if (ss == null) continue;
            byte[] fileKey = hpkeOpenWithSecret(h.profile == PROFILE_MLKEM1024_P384 ? KEM_ID_MLKEM1024_P384 : KEM_ID_MLKEM1024,
                ss, info, new byte[0], Arrays.copyOfRange(s, TAG_LEN + nenc, s.length));
            Arrays.fill(ss, (byte) 0);
            if (fileKey == null) continue;
            if (fileKey.length != FILE_KEY_LEN) throw new DecryptionError();
            // Step 5: only the first stanza that opens is checked (no retry after a MAC failure).
            if (!ctEq(h.headerMac, headerMac(fileKey, h.fixed, h.stanzas, h.ad))) {
                Arrays.fill(fileKey, (byte) 0);
                throw new DecryptionError();
            }
            return new Opened0(h, fileKey, ident);
        }
        throw new DecryptionError();
    }

    // ---- Signer trailer (SPEC-v2.md 9.3) ---------------------------------------

    private static byte[] sigmsg(int profile, byte[] signerKid, byte[] ad, List<byte[]> kids, byte[] mSha512, long mLen) {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.writeBytes(SIG_LABEL);
        b.write(profile);
        b.writeBytes(signerKid);
        b.writeBytes(sha512(ad));
        b.writeBytes(be(kids.size(), 2));
        for (byte[] k : kids) b.writeBytes(k);
        b.writeBytes(mSha512);
        b.writeBytes(be(mLen, 8));
        return b.toByteArray();
    }

    private static List<byte[]> normaliseKids(List<byte[]> kids) {
        List<byte[]> out = new ArrayList<>();
        for (byte[] k : kids) {
            if (k == null) throw new InvalidFormat("null recipient kid");
            out.add(k.clone());
        }
        out.sort(Arrays::compareUnsigned);
        if (out.size() < 1 || out.size() > MAX_RECIPIENTS) throw new InvalidFormat("signer recipient list must have 1..1 024 kids");
        for (byte[] k : out) if (k.length != KEY_ID_LEN) throw new InvalidFormat("a recipient kid is not 48 bytes");
        for (int i = 1; i < out.size(); i++) {
            if (Arrays.equals(out.get(i - 1), out.get(i))) throw new InvalidFormat("duplicate recipient kid");
        }
        return out;
    }

    // ---- Sealing (SPEC-v2.md 10) ----------------------------------------------

    /** Sealing options. Fluent setters; defaults: unpadded, tagged, unsigned, TS = now. */
    public static final class SealOptions {
        boolean pad, anonymous;
        SignerKey signer;
        List<byte[]> signerRecipientKids;
        Long length, tsMs;

        /** Padmé padding (FLAGS.PADDED); needs the message length up front. */
        public SealOptions pad(boolean v) { pad = v; return this; }
        /** Zero tags (FLAGS.ANONYMOUS): recipients trial-open every stanza. */
        public SealOptions anonymous(boolean v) { anonymous = v; return this; }
        /** Sign with ML-DSA-87 (FLAGS.SIGNED). */
        public SealOptions signer(SignerKey v) { signer = v; return this; }
        /** The trailer's recipient kids; default the kids of the recipients (an epoch recipient's IDENTITY_KID). */
        public SealOptions signerRecipientKids(List<byte[]> v) { signerRecipientKids = v; return this; }
        /** The exact message length; required by pad for a stream. */
        public SealOptions length(long v) { length = v; return this; }
        /** Header TS in ms; default now; pass 0 to hide the sealing time. */
        public SealOptions tsMs(long v) { tsMs = v; return this; }
    }

    /**
     * The randomness and signing of sealing and re-wrapping, behind one
     * package-private interface so the in-package unit test can replay the
     * byte-exact KATs of conformance/vectors-v2-draft/unit/seal_kat.json.
     * Not public and not reachable from any runner: with a fixed file key
     * and salt two messages would share payload key and nonces (TSEAL-00063).
     */
    interface Seams {
        byte[] fileKey();
        byte[] salt();
        void shuffle(List<RecipientPublicKey> order);
        byte[] makeStanza(byte[] fileKey, RecipientPublicKey r, byte[] fixed, boolean anonymous);
        byte[] sign(SignerKey k, byte[] msg);
    }

    static final Seams PRODUCTION = new Seams() {
        @Override public byte[] fileKey() {
            byte[] b = new byte[FILE_KEY_LEN];
            OstrakonSeal.osRandom().nextBytes(b);
            return b;
        }
        @Override public byte[] salt() {
            byte[] b = new byte[SALT_LEN];
            OstrakonSeal.osRandom().nextBytes(b);
            return b;
        }
        @Override public void shuffle(List<RecipientPublicKey> order) {
            Collections.shuffle(order, OstrakonSeal.osRandom());
        }
        @Override public byte[] makeStanza(byte[] fk, RecipientPublicKey r, byte[] fixed, boolean anonymous) {
            return OstrakonSealV2.makeStanza(fk, r, fixed, anonymous);
        }
        @Override public byte[] sign(SignerKey k, byte[] msg) {
            return k.sign(msg);
        }
    };

    private static List<RecipientPublicKey> checkRecipients(int profile, List<RecipientPublicKey> recipients) {
        if (recipients == null || recipients.size() < 1 || recipients.size() > MAX_RECIPIENTS) {
            throw new InvalidFormat("number of recipients outside 1..1 024");
        }
        Set<ByteBuffer> seen = new HashSet<>();
        for (RecipientPublicKey r : recipients) {
            if (r == null) throw new BadKey("null recipient key");
            if (r.profile != profile) {
                throw new BadKey(String.format("recipient key of profile 0x%02x under profile 0x%02x", r.profile, profile));
            }
            if (!seen.add(ByteBuffer.wrap(r.bytes))) throw new BadKey("duplicate recipient public key");
        }
        for (RecipientPublicKey r : recipients) r.checkEpochWindow();   // TSEAL-00102 (B11)
        return new ArrayList<>(recipients);
    }

    /**
     * SPEC-v2.md 10 step 1 (TSEAL-00102, review B7): a declared length L, the
     * payload plaintext L + trailer and, padded, padme(8 + L + trailer) must
     * not overflow or exceed {@link #MAX_PAYLOAD_PLAINTEXT}; InvalidFormat,
     * before anything is written.
     */
    static void checkDeclaredLength(long length, long trailerLen, boolean pad) {
        try {
            if (length > MAX_PAYLOAD_PLAINTEXT) throw new ArithmeticException();
            long p = Math.addExact(length, trailerLen);
            if (pad) p = padme(Math.addExact(8L, p));
            if (p > MAX_PAYLOAD_PLAINTEXT) throw new ArithmeticException();
        } catch (ArithmeticException e) {
            throw new InvalidFormat("declared length exceeds the payload limit of (2^38 - 1) * 16 384 bytes");
        }
    }

    private static byte[] trailerKid(RecipientPublicKey r) {
        return r.epochKid != null ? r.epochKid.clone() : keyId(r);
    }

    /**
     * Seal the message read from {@code src} to {@code recipients}, writing the
     * envelope to {@code dst}, in constant memory. {@code pad} needs
     * {@code length}; a source that yields a different number of bytes than
     * {@code length}, or more than the payload limit, aborts with
     * InvalidFormat and leaves a partial, unopenable envelope in {@code dst}.
     * To seal to an epoch bundle, pass the key from {@link #epochRecipient}.
     */
    public static void sealStream(InputStream src, OutputStream dst, List<RecipientPublicKey> recipients, byte[] ad,
                                  int profile, SealOptions opts) throws IOException {
        sealStreamWith(src, dst, recipients, ad, profile, opts, PRODUCTION);
    }

    static void sealStreamWith(InputStream src, OutputStream dst, List<RecipientPublicKey> recipients, byte[] ad,
                               int profile, SealOptions opts, Seams seams) throws IOException {
        SealOptions o = opts != null ? opts : new SealOptions();
        if (!knownProfile(profile)) throw new InvalidFormat(String.format("unknown profile 0x%02x", profile));
        List<RecipientPublicKey> rs = checkRecipients(profile, recipients);                  // step 1
        byte[] adb = ad == null ? new byte[0] : ad.clone();
        if (adb.length > MAX_AD_LEN) throw new InvalidFormat("AD exceeds 65 536 bytes");
        long ts = o.tsMs != null ? o.tsMs : System.currentTimeMillis();
        if (ts < 0 || ts > MAX_TIMESTAMP_MS) throw new InvalidFormat("ts_ms outside the 48-bit range");
        List<byte[]> kids = null;
        if (o.signer != null) {
            List<byte[]> given = o.signerRecipientKids;
            if (given == null) {
                given = new ArrayList<>();
                for (RecipientPublicKey r : rs) given.add(trailerKid(r));
            }
            kids = normaliseKids(given);
        } else if (o.signerRecipientKids != null) {
            throw new InvalidFormat("signer_recipient_kids without a signer");
        }
        long trailerLen = kids == null ? 0 : TRAILER_FIXED_LEN + (long) KEY_ID_LEN * kids.size();
        if (o.pad && o.length == null) throw new InvalidFormat("pad needs a source of known length (SealOptions.length)");
        if (o.length != null && o.length < 0) throw new InvalidFormat("negative length");
        if (o.length != null) checkDeclaredLength(o.length, trailerLen, o.pad);

        int flags = (kids != null ? FLAG_SIGNED : 0) | (o.anonymous ? FLAG_ANONYMOUS : 0) | (o.pad ? FLAG_PADDED : 0);
        byte[] fixed = fixedHeader(ts, profile, flags, adb.length, rs.size());               // step 3
        byte[] fileKey = seams.fileKey();                                                     // step 2
        byte[][] keys = null;
        try {
            List<RecipientPublicKey> order = new ArrayList<>(rs);
            seams.shuffle(order);                                                             // step 4
            List<byte[]> stanzas = new ArrayList<>();
            for (RecipientPublicKey r : order) stanzas.add(seams.makeStanza(fileKey, r, fixed, o.anonymous));
            dst.write(fixed);                                                                 // step 5
            for (byte[] s : stanzas) dst.write(s);
            dst.write(headerMac(fileKey, fixed, stanzas, adb));
            dst.write(adb);

            byte[] salt = seams.salt();                                                       // step 6
            keys = cobblestoneKeys(fileKey, salt, payloadContext(Arrays.copyOf(fixed, PREFIX_LEN), adb));
            dst.write(salt);
            dst.write(keys[2]);
            ChunkWriter w = new ChunkWriter(dst, keys[0], keys[1]);                           // step 7
            if (o.pad) w.write(be(o.length + trailerLen, 8));
            MessageDigest mHash = kids != null ? digest("SHA-512") : null;
            long mLen = 0;
            byte[] block = new byte[IO_BLOCK];
            while (true) {
                int want = IO_BLOCK;
                if (o.length != null) want = (int) Math.min(IO_BLOCK, o.length - mLen + 1);
                int n = want == 0 ? -1 : src.read(block, 0, want);
                if (n < 0) break;
                if (n == 0) continue;
                mLen += n;
                if (o.length != null && mLen > o.length) throw new InvalidFormat("source is longer than the declared length");
                if (mLen > MAX_PAYLOAD_PLAINTEXT - trailerLen) throw new InvalidFormat("message exceeds the payload limit");
                if (mHash != null) mHash.update(block, 0, n);
                w.write(block, 0, n);
            }
            if (o.length != null && mLen != o.length) throw new InvalidFormat("source is shorter than the declared length");
            if (kids != null) {
                byte[] signerKid = keyId(o.signer.publicKey);
                byte[] sig = seams.sign(o.signer, sigmsg(profile, signerKid, adb, kids, mHash.digest(), mLen));
                w.write(signerKid);
                for (byte[] k : kids) w.write(k);
                w.write(be(kids.size(), 2));
                w.write(sig);
            }
            if (o.pad) {
                long plen = 8 + o.length + trailerLen;
                long zeros = padme(plen) - plen;
                byte[] z = new byte[IO_BLOCK];
                while (zeros > 0) {
                    int n = (int) Math.min(zeros, IO_BLOCK);
                    w.write(z, 0, n);
                    zeros -= n;
                }
            }
            w.finish();
        } finally {
            Arrays.fill(fileKey, (byte) 0);                                                   // step 8 (best effort)
            if (keys != null) Arrays.fill(keys[0], (byte) 0);
        }
    }

    // ---- Opening (SPEC-v2.md 11) ----------------------------------------------

    /**
     * Exactly one of: unsigned; signed and verified by signerKid (recipient
     * binding checked); signed by a signerKid not in trustedSigners (never
     * authenticated, recipient binding skipped, SPEC-v2.md 9.3 step 3).
     */
    public enum SignerStatus {
        UNSIGNED("unsigned"), VERIFIED("verified"), UNVERIFIED("unverified");
        private final String wire;
        SignerStatus(String wire) { this.wire = wire; }
        @Override public String toString() { return wire; }
    }

    /** Opening options. */
    public static final class OpenOptions {
        Collection<SignerPublicKey> trustedSigners;
        boolean requireSigner;
        byte[] recipientKid;
        int maxAnonymousStanzas = MAX_RECIPIENTS;

        /** Signers whose kid, when found in a trailer, must verify. */
        public OpenOptions trustedSigners(Collection<SignerPublicKey> v) { trustedSigners = v; return this; }
        /** An unsigned envelope or an untrusted signer is SignerError. */
        public OpenOptions requireSigner(boolean v) { requireSigner = v; return this; }
        /**
         * TRUSTED INPUT (SPEC-v2.md 9.3 step 3, issue I7): the recipient kid
         * for an envelope opened through an archive key after re-wrap. Take it
         * only from this identity's own archive record (written when it
         * re-wrapped an envelope it had itself opened), never from anything
         * received with the envelope or from its sender. It must be 48 bytes,
         * and the open must be given exactly ONE identity, the one it belongs
         * to (TSEAL-00102); otherwise InvalidFormat, before any secret is used.
         * Also refused (InvalidFormat) together with an epoch identity, whose
         * kid is derived from its bundle.
         */
        public OpenOptions recipientKid(byte[] v) { recipientKid = v == null ? null : v.clone(); return this; }
        /**
         * This opener's documented bound for ANONYMOUS envelopes (SPEC-v2.md
         * 6.3): not set = 1 024 (the format maximum); {@code n} ≥ 1 refuses an
         * anonymous envelope with NRECIP > n; 0 refuses every anonymous
         * envelope (InvalidFormat at parse). Negative: InvalidFormat here.
         * Tagged envelopes are bounded separately by
         * {@link OstrakonSealV2#MAX_TAGGED_CANDIDATES}.
         */
        public OpenOptions maxAnonymousStanzas(int v) {
            if (v < 0) throw new InvalidFormat("max_anonymous_stanzas must be >= 0");
            maxAnonymousStanzas = v;
            return this;
        }
    }

    /** What a successful open reports. */
    public static final class OpenResult {
        public final int profile, flags, nrecip;
        public final long tsMs, messageLength;
        public final SignerStatus signer;
        private final byte[] ad, recipientKid, signerKid;

        OpenResult(int profile, int flags, long tsMs, byte[] ad, int nrecip, byte[] recipientKid, long messageLength,
                   SignerStatus signer, byte[] signerKid) {
            this.profile = profile;
            this.flags = flags;
            this.tsMs = tsMs;
            this.ad = ad;
            this.nrecip = nrecip;
            this.recipientKid = recipientKid;
            this.messageLength = messageLength;
            this.signer = signer;
            this.signerKid = signerKid;
        }

        public byte[] ad() { return ad.clone(); }
        public byte[] recipientKid() { return recipientKid.clone(); }
        /** The trailer's signer kid; null for an unsigned envelope. Act on this kid, not on "verified" alone. */
        public byte[] signerKid() { return signerKid == null ? null : signerKid.clone(); }
    }

    /** A message and its open result. */
    public static final class Opened {
        public final byte[] message;
        public final OpenResult result;
        Opened(byte[] message, OpenResult result) {
            this.message = message;
            this.result = result;
        }
    }

    /** Removes padding and holds back the signer trailer (SPEC-v2.md 9). */
    private static final class Framer implements Sink {
        private final OutputStream out;
        private final boolean padded, signed;
        long pLen;
        private final byte[] prefix = new byte[8];
        private int prefixFill;
        private long bodyLen = -1;          // unsigned value from the wire; -1 = prefix not read yet
        private boolean bodyLenKnown;
        private long bodySeen;
        private boolean padOk = true;
        byte[] hold = new byte[TRAILER_MAX_LEN + CHUNK_SIZE];
        int holdLen;
        final MessageDigest mHash = digest("SHA-512");
        long mLen;

        Framer(OutputStream out, boolean padded, boolean signed) {
            this.out = out;
            this.padded = padded;
            this.signed = signed;
        }

        @Override public void accept(byte[] data) throws IOException {
            pLen += data.length;
            if (!padded) {
                body(data, 0, data.length);
                return;
            }
            int off = 0;
            if (!bodyLenKnown) {
                int need = Math.min(8 - prefixFill, data.length);
                System.arraycopy(data, 0, prefix, prefixFill, need);
                prefixFill += need;
                off = need;
                if (prefixFill < 8) return;
                bodyLen = readBe(prefix, 0, 8);
                bodyLenKnown = true;
            }
            int rem = data.length - off;
            // bodyLen is unsigned on the wire: a value >= 2^63 is larger than any payload.
            long left = bodyLen < 0 ? Long.MAX_VALUE : bodyLen - bodySeen;
            int take = (int) Math.min(rem, left);
            bodySeen += take;
            for (int i = off + take; i < data.length; i++) if (data[i] != 0) padOk = false;
            body(data, off, take);
        }

        private void body(byte[] data, int off, int len) throws IOException {
            if (!signed) {
                release(data, off, len);
                return;
            }
            System.arraycopy(data, off, hold, holdLen, len);
            holdLen += len;
            int excess = holdLen - TRAILER_MAX_LEN;
            if (excess > 0) {
                release(hold, 0, excess);
                System.arraycopy(hold, excess, hold, 0, holdLen - excess);
                holdLen -= excess;
            }
        }

        void release(byte[] data, int off, int len) throws IOException {
            if (len > 0) {
                mHash.update(data, off, len);
                mLen += len;
                out.write(data, off, len);
            }
        }

        void checkPadding() {
            if (!padded) return;
            boolean ok = bodyLenKnown && bodyLen >= 0 && bodyLen <= pLen - 8
                && pLen == padme(8 + bodyLen) && padOk;
            if (!ok) throw new DecryptionError();
        }
    }

    /**
     * Open an envelope from {@code src}, streaming the message to {@code dst}.
     *
     * <p><b>WARNING</b> (SPEC-v2.md 11, "Release of plaintext"): bytes are
     * written to {@code dst} as soon as their chunk verifies, after the header
     * MAC, AD and payload commitment verified. A failure at a later chunk, in
     * the padding or in the signer trailer throws and INVALIDATES everything
     * already written; the caller must discard it. With FLAGS.SIGNED the last
     * 53 829 message bytes are held back until the signature verified. Use
     * {@link #openFile} (temporary name + rename) or {@link #open} to never see
     * unauthenticated output.
     *
     * <p>{@code expectedAd} is compared in constant time with the envelope's
     * AD. The kid checked against a signed envelope's recipient list (only
     * when the signer is trusted and its signature verified) is the opening
     * identity's {@link Identity#recipientKid}, or the trusted
     * {@link OpenOptions#recipientKid} for an archive key (exactly one
     * identity). In a tagged envelope each identity attempts at most
     * {@link #MAX_TAGGED_CANDIDATES} tag-matching stanzas. The final chunk is
     * released only after end of input is confirmed.
     */
    public static OpenResult openStream(InputStream src, OutputStream dst, Collection<Identity> identities,
                                        byte[] expectedAd, OpenOptions opts) throws IOException {
        OpenOptions o = opts != null ? opts : new OpenOptions();
        Map<ByteBuffer, SignerPublicKey> trusted = kidMap(o.trustedSigners);
        if (o.recipientKid != null) {
            // SPEC-v2.md 9.3 step 3 (TSEAL-00102): a supplied kid applies to exactly one identity.
            if (o.recipientKid.length != KEY_ID_LEN) throw new InvalidFormat("recipient_kid must be 48 bytes");
            if (identities == null || identities.size() != 1) {
                throw new InvalidFormat("recipient_kid needs exactly one identity, got "
                    + (identities == null ? 0 : identities.size()));
            }
        }
        List<Identity> ids = asIdentities(identities);
        if (o.recipientKid != null) {
            for (Identity i : ids) {
                if (i.epochKid != null) {
                    throw new InvalidFormat("recipient_kid cannot be supplied for an epoch identity "
                        + "(its kid is derived from the verified bundle)");
                }
            }
        }
        Opened0 op = openHeader(src, ids, o.maxAnonymousStanzas);                              // steps 1-5
        Header h = op.h;
        try {
            byte[] exp = expectedAd == null ? new byte[0] : expectedAd;
            if (!ctEq(h.ad, exp)) throw new DecryptionError();                                  // step 6
            boolean signed = (h.flags & FLAG_SIGNED) != 0;
            Framer framer = new Framer(dst, (h.flags & FLAG_PADDED) != 0, signed);
            chunkedOpen(src, framer, op.fileKey, payloadContext(h.prefix(), h.ad));             // steps 7-8
            framer.checkPadding();                                                              // step 9
            byte[] myKid = o.recipientKid != null ? o.recipientKid.clone() : op.identity.recipientKid();
            SignerStatus status = SignerStatus.UNSIGNED;
            byte[] signerKid = null;
            if (signed) {
                Object[] st = finishTrailer(framer, h, trusted, myKid, o.requireSigner);
                status = (SignerStatus) st[0];
                signerKid = (byte[]) st[1];
            } else if (o.requireSigner) {
                throw new SignerError("envelope is not signed");
            }
            return new OpenResult(h.profile, h.flags, h.tsMs, h.ad.clone(), h.nrecip, myKid, framer.mLen, status, signerKid);
        } finally {
            Arrays.fill(op.fileKey, (byte) 0);
        }
    }

    private static Object[] finishTrailer(Framer f, Header h, Map<ByteBuffer, SignerPublicKey> trusted, byte[] myKid,
                                          boolean requireSigner) throws IOException {
        byte[] hold = Arrays.copyOf(f.hold, f.holdLen);
        if (hold.length < TRAILER_MIN_LEN) throw new SignerError("signer trailer too short");
        byte[] sig = Arrays.copyOfRange(hold, hold.length - MLDSA87_SIG_LEN, hold.length);
        int n = (int) readBe(hold, hold.length - MLDSA87_SIG_LEN - 2, 2);
        if (n < 1 || n > MAX_RECIPIENTS) throw new SignerError("signer trailer recipient count outside 1..1 024");
        int tlen = TRAILER_FIXED_LEN + KEY_ID_LEN * n;
        if (hold.length < tlen) throw new SignerError("signer trailer too short");
        int t0 = hold.length - tlen;
        byte[] signerKid = Arrays.copyOfRange(hold, t0, t0 + KEY_ID_LEN);
        List<byte[]> kids = new ArrayList<>(n);
        for (int k = 0; k < n; k++) {
            int a = t0 + KEY_ID_LEN + k * KEY_ID_LEN;
            kids.add(Arrays.copyOfRange(hold, a, a + KEY_ID_LEN));
        }
        for (int k = 1; k < n; k++) {
            if (Arrays.compareUnsigned(kids.get(k - 1), kids.get(k)) >= 0) {
                throw new SignerError("signer trailer recipient kids not strictly ascending");
            }
        }
        SignerPublicKey pk = trusted.get(ByteBuffer.wrap(signerKid));
        if (pk != null) {
            MessageDigest mh;
            try {
                mh = (MessageDigest) f.mHash.clone();
            } catch (CloneNotSupportedException e) {
                throw new SealV2Error("SHA-512 state cannot be cloned");
            }
            mh.update(hold, 0, t0);
            long mLen = f.mLen + t0;
            if (!pk.verify(sigmsg(h.profile, signerKid, h.ad, kids, mh.digest(), mLen), sig)) {
                throw new SignerError("signature does not verify");
            }
            // Recipient binding only for a verified trailer (SPEC-v2.md 9.3 step 3, TSEAL-00102).
            boolean listed = false;
            for (byte[] k : kids) listed |= Arrays.equals(k, myKid);
            if (!listed) throw new SignerError("this recipient is not in the signer's recipient list");
        } else if (requireSigner) {
            throw new SignerError("signer is not trusted");
        }
        // An unknown signer kid: the trailer is unauthenticated, binding is
        // skipped and the result is "unverified" (never SignerError from binding).
        f.release(hold, 0, t0);
        return new Object[] { pk != null ? SignerStatus.VERIFIED : SignerStatus.UNVERIFIED, signerKid };
    }

    /**
     * Open the envelope at {@code srcPath} into {@code dstPath} (the default
     * file API of SPEC-v2.md 11): the message goes to a temporary file in the
     * destination directory, renamed to {@code dstPath} only after the final
     * chunk (and, if signed, the signature and recipient binding) verified;
     * on any failure the temporary file is removed and {@code dstPath} is
     * untouched.
     *
     * <p>The temporary file (TSEAL-00102, review B2) is opened exactly once,
     * with CREATE_NEW (exclusive: an existing file or symbolic link of that
     * name is refused, a link is never followed) and, where the file system
     * supports POSIX attributes, mode 0600 set at creation; the message is
     * written through that one channel, which is forced to stable storage
     * before the rename. The renamed file keeps mode 0600.
     */
    public static OpenResult openFile(Path srcPath, Path dstPath, Collection<Identity> identities, byte[] expectedAd,
                                      OpenOptions opts) throws IOException {
        Path abs = dstPath.toAbsolutePath();
        Path tmp = null;
        java.nio.channels.FileChannel ch = null;
        for (int attempt = 0; ch == null; attempt++) {
            byte[] r = new byte[12];
            OstrakonSeal.osRandom().nextBytes(r);
            tmp = abs.resolveSibling("." + abs.getFileName() + "." + HexFormat.of().formatHex(r) + ".partial");
            try {
                ch = createExclusive(tmp);
            } catch (FileAlreadyExistsException e) {
                if (attempt >= 8) throw e;
            }
        }
        boolean done = false;
        try {
            OpenResult r;
            try (java.nio.channels.FileChannel c = ch;
                 InputStream in = new BufferedInputStream(Files.newInputStream(srcPath), 1 << 20)) {
                OutputStream out = new BufferedOutputStream(java.nio.channels.Channels.newOutputStream(c), 1 << 20);
                r = openStream(in, out, identities, expectedAd, opts);
                out.flush();
                c.force(true);
            }
            try {
                Files.move(tmp, abs, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, abs, StandardCopyOption.REPLACE_EXISTING);
            }
            done = true;
            return r;
        } finally {
            if (!done) Files.deleteIfExists(tmp);
        }
    }

    /**
     * Create {@code p} for writing, exclusively (CREATE_NEW: FileAlreadyExistsException
     * if anything, a symbolic link included, has that name), without following
     * links, and with mode 0600 set atomically where POSIX attributes exist.
     */
    static java.nio.channels.FileChannel createExclusive(Path p) throws IOException {
        Set<OpenOption> opts = Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
        Path dir = p.toAbsolutePath().getParent();
        if (Files.getFileStore(dir).supportsFileAttributeView(java.nio.file.attribute.PosixFileAttributeView.class)) {
            return java.nio.channels.FileChannel.open(p, opts, java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")));
        }
        return java.nio.channels.FileChannel.open(p, opts);
    }

    // ---- Random-access opening (SPEC-v2.md 11, "Random access"; TSEAL-00106) ---
    //
    // Mirrors open_random_access / RandomAccessReader in
    // ../../../../../../python/ostrakon_seal_v2.py, OpenRandomAccess in
    // go/v2/random_access.go and open_random_access in
    // rust/src/v2/random_access.rs (TSEAL-00099, with the TSEAL-00102 read bound).

    /**
     * The most bytes one {@link RandomAccessReader#readAt} call may request
     * (16 MiB, as the Rust port; SPEC-v2.md 11 "Random access" step 4 lets a
     * port bound a single read and requires it to document the bound). A larger
     * {@code length} is refused with InvalidFormat before any chunk is read,
     * and the reader stays usable; one call never allocates more than this.
     */
    public static final int MAX_RANDOM_ACCESS_READ = 1 << 24;

    /**
     * Options of {@link #openRandomAccess}. There is deliberately no
     * trustedSigners, requireSigner or recipientKid: a random-access reader
     * cannot honour them (SPEC-v2.md 11, "What random access does not give").
     */
    public static final class RandomAccessOptions {
        int maxAnonymousStanzas = MAX_RECIPIENTS;

        /**
         * As {@link OpenOptions#maxAnonymousStanzas}: not set = 1 024 (the
         * format maximum); {@code n} ≥ 1 refuses an anonymous envelope with
         * NRECIP > n; 0 refuses every anonymous envelope (InvalidFormat).
         * Negative: InvalidFormat here.
         */
        public RandomAccessOptions maxAnonymousStanzas(int v) {
            if (v < 0) throw new InvalidFormat("max_anonymous_stanzas must be >= 0");
            maxAnonymousStanzas = v;
            return this;
        }
    }

    /** Positional reads over the whole envelope; a short read means the source ended. */
    private interface RaSource {
        long size() throws IOException;
        /** Reads up to {@code len} bytes at {@code pos}; returns how many were read (fewer only at the end). */
        int readAt(long pos, byte[] b, int off, int len) throws IOException;
    }

    private static final class BytesSource implements RaSource {
        private final byte[] data;
        BytesSource(byte[] data) { this.data = data; }
        @Override public long size() { return data.length; }
        @Override public int readAt(long pos, byte[] b, int off, int len) {
            if (pos >= data.length) return 0;
            int n = (int) Math.min(len, data.length - pos);
            System.arraycopy(data, (int) pos, b, off, n);
            return n;
        }
    }

    /**
     * A SeekableByteChannel source. A FileChannel is read positionally
     * ({@code read(buffer, position)}, its shared position untouched); any
     * other channel is positioned, then read. A channel that returns 0 bytes
     * {@value #MAX_ZERO_READS} times in a row (no progress, no end of stream)
     * is an IOException, never a busy loop.
     */
    private static final class ChannelSource implements RaSource {
        static final int MAX_ZERO_READS = 16;
        private final java.nio.channels.SeekableByteChannel ch;
        ChannelSource(java.nio.channels.SeekableByteChannel ch) { this.ch = ch; }
        @Override public long size() throws IOException { return ch.size(); }
        @Override public int readAt(long pos, byte[] b, int off, int len) throws IOException {
            java.nio.channels.FileChannel fc = ch instanceof java.nio.channels.FileChannel f ? f : null;
            if (fc == null) ch.position(pos);
            ByteBuffer bb = ByteBuffer.wrap(b, off, len);
            int zeros = 0;
            while (bb.hasRemaining()) {
                int n = fc != null ? fc.read(bb, pos + (len - bb.remaining())) : ch.read(bb);
                if (n < 0) break;
                if (n == 0) {
                    if (++zeros >= MAX_ZERO_READS) throw new IOException("channel made no progress (read returned 0 repeatedly)");
                } else {
                    zeros = 0;
                }
            }
            return len - bb.remaining();
        }
    }

    /** A sequential view of a source from offset 0, for the header parser. */
    private static final class SourceStream extends InputStream {
        private final RaSource src;
        long pos;
        SourceStream(RaSource src) { this.src = src; }
        @Override public int read() throws IOException {
            byte[] b = new byte[1];
            return read(b, 0, 1) == 1 ? b[0] & 0xff : -1;
        }
        @Override public int read(byte[] b, int off, int len) throws IOException {
            if (len == 0) return 0;
            int n = src.readAt(pos, b, off, len);
            if (n <= 0) return -1;
            pos += n;
            return n;
        }
    }

    /**
     * The payload chunks of one envelope: verifies and decrypts chunk {@code i}
     * (nonce {@code i}; the final chunk with the length fixed at open). Not
     * thread-safe on its own: the reader calls it under its lock.
     */
    private static final class ChunkSource {
        private final RaSource src;
        private Gcm aead;
        private final byte[] base;
        private final long chunksStart, nChunks;
        private final int finalLen;                 // sealed length of the final chunk

        ChunkSource(RaSource src, Gcm aead, byte[] base, long chunksStart, long nChunks, int finalLen) {
            this.src = src;
            this.aead = aead;
            this.base = base;
            this.chunksStart = chunksStart;
            this.nChunks = nChunks;
            this.finalLen = finalLen;
        }

        /** Verify and decrypt chunk i; with {@code padStart} ≥ 0 the padding bytes in it must be zero. */
        byte[] chunk(long i, long padStart) throws IOException {
            int n = i == nChunks - 1 ? finalLen : SEALED_CHUNK;
            byte[] buf = new byte[n];
            if (src.readAt(chunksStart + i * SEALED_CHUNK, buf, 0, n) != n) {
                throw new DecryptionError();            // the source shrank since it was opened
            }
            byte[] pt = aead.openOrNull(chunkNonce(base, i), buf, 0, n);
            if (pt == null) throw new DecryptionError();
            if (padStart >= 0 && !zeroFrom(pt, padStart - i * CHUNK_SIZE)) {
                Arrays.fill(pt, (byte) 0);
                throw new DecryptionError();
            }
            return pt;
        }

        /** Payload plaintext bytes [start, end), every touched chunk verified; nothing returned on failure. */
        byte[] readP(long start, long end, long padStart) throws IOException {
            if (start >= end) return new byte[0];
            byte[] out = new byte[(int) (end - start)];
            boolean ok = false;
            try {
                int o = 0;
                for (long i = start / CHUNK_SIZE; i <= (end - 1) / CHUNK_SIZE; i++) {
                    byte[] pt = chunk(i, padStart);
                    long cb = i * CHUNK_SIZE;
                    int lo = (int) Math.max(start - cb, 0), hi = (int) Math.min(end - cb, pt.length);
                    System.arraycopy(pt, lo, out, o, hi - lo);
                    o += hi - lo;
                    Arrays.fill(pt, (byte) 0);
                }
                ok = true;
                return out;
            } finally {
                if (!ok) Arrays.fill(out, (byte) 0);
            }
        }

        /**
         * Wipe the base nonce, re-key the cipher with a throwaway all-zero key
         * and drop the reference to the real one. The JDK's own copies of the
         * key (inside SecretKeySpec and the SunJCE cipher state) cannot be
         * guaranteed wiped: SecretKeySpec.destroy() is not supported.
         */
        void wipe() {
            Arrays.fill(base, (byte) 0);
            if (aead != null) {
                aead.forgetKey();
                aead = null;
            }
        }
    }

    /**
     * A message opened for random access (SPEC-v2.md 11, "Random access").
     *
     * <p>Built by {@link #openRandomAccess}, which has already run opening
     * steps 1-7 (header MAC, AD, payload commitment), verified the final chunk
     * (which fixes the payload length) and located the message inside the
     * payload plaintext (padding prefix, signer trailer length).
     * {@link #readAt} then verifies and decrypts only the chunks a byte range
     * touches, and returns only bytes of chunks whose tag verified.
     *
     * <p>What it does NOT check, by design (SPEC-v2.md 11):
     * <ul>
     *   <li>the signer trailer: no signature, no recipient binding and no kid
     *       order is verified, and no signer is reported ({@link #signed} only
     *       says the flag is set). A signed envelope read this way has no
     *       sender authentication and no forwarding detection; a caller that
     *       needs either must use {@link OstrakonSealV2#openStream},
     *       {@link OstrakonSealV2#open} or {@link OstrakonSealV2#openFile};</li>
     *   <li>padding bytes in chunks it never decrypts (a full open rejects an
     *       envelope whose sender wrote non-zero padding; random access rejects
     *       it only when a read touches such a chunk).</li>
     * </ul>
     *
     * <p>After a failed read (DecryptionError, including a source that became
     * shorter than when it was opened) the reader is spent: every later read
     * throws DecryptionError too, and the caller must treat the envelope as
     * invalid. Bytes already returned came from chunks whose tags verified.
     *
     * <p>{@link #recipientKid} is the kid of the identity that opened the
     * stanza (for an epoch identity, its bundle's IDENTITY_KID). It is
     * reported only: no recipient binding happened on this path.
     *
     * <p>Thread safety: reads are serialised on a private lock, so one reader
     * may be used from several threads; the source must not be used by anyone
     * else (and must not change) while the reader is in use. Every layout field
     * is final and fixed before the reader is constructed.
     *
     * <p>{@link #close} wipes the base nonce, re-keys the cipher with a
     * throwaway key and drops the reader's reference to the payload key; later
     * reads are InvalidFormat. It does NOT guarantee that the key bytes are
     * gone from memory: the JDK keeps its own copies (SecretKeySpec cannot be
     * destroyed, and the cipher's internal key schedule is outside this
     * class's control). It does not close the source.
     */
    public static final class RandomAccessReader implements AutoCloseable {
        private final Object lock = new Object();
        private final ChunkSource chunks;
        private final long padStart;                // -1: not padded
        private final long msgStart, msgLen;
        private boolean failed, closed;             // guarded by lock

        public final int profile, flags, nrecip;
        public final long tsMs;
        /** FLAGS.SIGNED is set. The signature is NOT verified and no signer is reported. */
        public final boolean signed;
        private final byte[] ad, recipientKid;

        private RandomAccessReader(ChunkSource chunks, Header h, byte[] recipientKid, long padStart,
                                   long msgStart, long msgLen) {
            this.chunks = chunks;
            this.padStart = padStart;
            this.msgStart = msgStart;
            this.msgLen = msgLen;
            this.profile = h.profile;
            this.flags = h.flags;
            this.nrecip = h.nrecip;
            this.tsMs = h.tsMs;
            this.signed = (h.flags & FLAG_SIGNED) != 0;
            this.ad = h.ad.clone();
            this.recipientKid = recipientKid;
        }

        /** The length of the message M (padding and signer trailer excluded). */
        public long messageLength() { return msgLen; }
        public byte[] ad() { return ad.clone(); }
        public byte[] recipientKid() { return recipientKid.clone(); }

        /**
         * Message bytes [offset, offset + length), clamped to the message end
         * (an offset at or past the end returns an empty array).
         *
         * @throws InvalidFormat a negative argument, {@code length} above
         *         {@link OstrakonSealV2#MAX_RANDOM_ACCESS_READ} (the reader stays usable), or
         *         a closed reader
         * @throws DecryptionError a touched chunk failed (the reader is spent)
         * @throws UncheckedIOException the source failed to read
         */
        public byte[] readAt(long offset, int length) {
            if (offset < 0 || length < 0) throw new InvalidFormat("offset and length must be non-negative");
            synchronized (lock) {
                if (closed) throw new InvalidFormat("reader is closed");
                if (failed) throw new DecryptionError();
                if (length > MAX_RANDOM_ACCESS_READ) {
                    throw new InvalidFormat("readAt length above the " + MAX_RANDOM_ACCESS_READ + "-byte cap");
                }
                long start = Math.min(offset, msgLen);
                long end = offset > Long.MAX_VALUE - length ? msgLen : Math.min(offset + length, msgLen);
                try {
                    return chunks.readP(msgStart + start, msgStart + end, padStart);
                } catch (DecryptionError e) {
                    failed = true;
                    throw e;
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            }
        }

        /** See the class comment: best-effort key hygiene; idempotent; does not close the source. */
        @Override public void close() {
            synchronized (lock) {
                if (closed) return;
                closed = true;
                chunks.wipe();
            }
        }
    }

    private static boolean zeroFrom(byte[] pt, long lo) {
        if (lo < 0) lo = 0;
        int acc = 0;
        for (long k = lo; k < pt.length; k++) acc |= pt[(int) k];
        return acc == 0;
    }

    /**
     * Open an in-memory envelope for random access. See
     * {@link #openRandomAccess(java.nio.channels.SeekableByteChannel, Collection, byte[], RandomAccessOptions)}.
     * The array is not copied and must not change while the reader is used.
     */
    public static RandomAccessReader openRandomAccess(byte[] envelope, Collection<Identity> identities,
                                                      byte[] expectedAd, RandomAccessOptions opts) {
        if (envelope == null) throw new InvalidFormat("no envelope");
        try {
            return openRandomAccess(new BytesSource(envelope), identities, expectedAd, opts);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * Open an envelope for random access (SPEC-v2.md 11, "Random access").
     *
     * <p>{@code src} holds the whole envelope from position 0; its size is
     * {@code src.size()}, and it must stay open and unchanged while the reader
     * is used (the reader does not close it). A FileChannel is read with
     * positional reads; any other channel's position is moved. Before
     * returning, this runs opening steps 1-7 (structure, stanza, header MAC
     * compared in constant time before any payload byte, AD, payload
     * commitment), verifies the final chunk at the position the envelope
     * length gives (which fixes the payload length and rejects truncation and
     * extension) and locates the message: with FLAGS.PADDED the length prefix
     * in chunk 0 and the Padmé length rule are verified (and the padding bytes
     * of every chunk read must be zero); with FLAGS.SIGNED the trailer's
     * recipient count is read from the end of the body so the message length
     * excludes the trailer (a malformed count is SignerError). The signature
     * itself is NOT verified and no signer is reported; see
     * {@link RandomAccessReader}.
     *
     * <p>In a tagged envelope each identity attempts at most
     * {@link #MAX_TAGGED_CANDIDATES} tag-matching stanzas; an anonymous
     * envelope is bounded by {@link RandomAccessOptions#maxAnonymousStanzas}.
     *
     * <p>Errors: as {@link #openStream} steps 1-8 (InvalidFormat, BadKey,
     * NoMatchingRecipient, CustodyError, DecryptionError), plus SignerError for
     * a malformed trailer length.
     */
    public static RandomAccessReader openRandomAccess(java.nio.channels.SeekableByteChannel src,
                                                      Collection<Identity> identities, byte[] expectedAd,
                                                      RandomAccessOptions opts) throws IOException {
        if (src == null) throw new InvalidFormat("no envelope");
        return openRandomAccess(new ChannelSource(src), identities, expectedAd, opts);
    }

    private static RandomAccessReader openRandomAccess(RaSource src, Collection<Identity> identities,
                                                       byte[] expectedAd, RandomAccessOptions opts) throws IOException {
        RandomAccessOptions o = opts != null ? opts : new RandomAccessOptions();
        long total = src.size();
        SourceStream in = new SourceStream(src);
        Opened0 op = openHeader(in, asIdentities(identities), o.maxAnonymousStanzas);          // steps 1-5
        Header h = op.h;
        byte[][] k = null;
        try {
            byte[] exp = expectedAd == null ? new byte[0] : expectedAd;
            if (!ctEq(h.ad, exp)) throw new DecryptionError();                                  // step 6
            byte[] head = readExact(in, SALT_LEN + COMMITMENT_LEN);                             // step 7
            if (head.length != SALT_LEN + COMMITMENT_LEN) throw new DecryptionError();
            k = cobblestoneKeys(op.fileKey, Arrays.copyOf(head, SALT_LEN), payloadContext(h.prefix(), h.ad));
            if (!ctEq(Arrays.copyOfRange(head, SALT_LEN, head.length), k[2])) throw new DecryptionError();
            // Random access step 2: the payload length from the envelope length.
            long chunksStart = (long) h.length() + SALT_LEN + COMMITMENT_LEN;
            long c = total - chunksStart;
            if (c < 0) throw new DecryptionError();
            long full = c / SEALED_CHUNK;
            int finalLen = (int) (c % SEALED_CHUNK);
            // No valid final chunk: empty payload, a cut at a chunk boundary, or a cut inside the final tag.
            if (finalLen < AEAD_TAG_LEN || full >= MAX_CHUNKS) throw new DecryptionError();
            long pLen = full * CHUNK_SIZE + finalLen - AEAD_TAG_LEN;
            ChunkSource cs = new ChunkSource(src, new Gcm(k[0]), k[1].clone(), chunksStart, full + 1, finalLen);
            boolean ok = false;
            byte[] fin = null, first = null;
            try {
                fin = cs.chunk(full, -1);                                   // the final chunk, before any plaintext
                long bodyStart = 0, bodyLen = pLen, padStart = -1;
                if ((h.flags & FLAG_PADDED) != 0) {                         // step 3, PADDED
                    if (pLen < 8) throw new DecryptionError();
                    first = full == 0 ? fin : cs.chunk(0, -1);
                    long blen = readBe(first, 0, 8);
                    // blen is unsigned on the wire: a negative long is >= 2^63, larger than any payload.
                    if (blen < 0 || blen > pLen - 8 || pLen != padme(8 + blen)) throw new DecryptionError();
                    bodyStart = 8;
                    bodyLen = blen;
                    padStart = 8 + blen;
                    // Padding in the chunks already read must be zero.
                    if (!zeroFrom(first, padStart) || !zeroFrom(fin, padStart - full * CHUNK_SIZE)) {
                        throw new DecryptionError();
                    }
                }
                long msgLen = bodyLen;
                if ((h.flags & FLAG_SIGNED) != 0) {                         // step 3, SIGNED (structure only)
                    if (bodyLen < TRAILER_MIN_LEN) throw new SignerError("signer trailer too short");
                    long nAt = bodyStart + bodyLen - MLDSA87_SIG_LEN - 2;
                    int n = (int) readBe(cs.readP(nAt, nAt + 2, padStart), 0, 2);
                    if (n < 1 || n > MAX_RECIPIENTS) throw new SignerError("signer trailer recipient count outside 1..1 024");
                    long tlen = TRAILER_FIXED_LEN + (long) KEY_ID_LEN * n;
                    if (bodyLen < tlen) throw new SignerError("signer trailer too short");
                    msgLen = bodyLen - tlen;
                }
                RandomAccessReader r = new RandomAccessReader(cs, h, op.identity.recipientKid(), padStart, bodyStart, msgLen);
                ok = true;
                return r;
            } finally {
                if (fin != null) Arrays.fill(fin, (byte) 0);
                if (first != null) Arrays.fill(first, (byte) 0);
                if (!ok) cs.wipe();
            }
        } finally {
            Arrays.fill(op.fileKey, (byte) 0);
            if (k != null) {
                Arrays.fill(k[0], (byte) 0);
                Arrays.fill(k[1], (byte) 0);
            }
        }
    }

    // ---- Re-wrapping (SPEC-v2.md 12) ------------------------------------------

    /**
     * Re-wrap the envelope in {@code src} to {@code newRecipients}, writing it
     * to {@code dst}: opening steps 1-5 and the payload-commitment check
     * (step 7), the same file key wrapped to the new recipients under FIXED'
     * (NRECIP changed, every other field kept, ANONYMOUS kept), and the
     * payload copied byte for byte. For forward secrecy (section 13) a
     * recipient re-wraps what it received under an epoch key to its archive
     * key, records {@link Identity#recipientKid} in its own archive record
     * for later signed opens, and destroys the epoch seed at NOT_AFTER plus
     * its grace period.
     */
    public static void rewrapStream(InputStream src, OutputStream dst, Collection<Identity> identities,
                                    List<RecipientPublicKey> newRecipients, int maxAnonymousStanzas) throws IOException {
        rewrapStreamWith(src, dst, identities, newRecipients, maxAnonymousStanzas, PRODUCTION);
    }

    static void rewrapStreamWith(InputStream src, OutputStream dst, Collection<Identity> identities,
                                 List<RecipientPublicKey> newRecipients, int maxAnonymousStanzas, Seams seams)
            throws IOException {
        Opened0 op = openHeader(src, asIdentities(identities), maxAnonymousStanzas);
        Header h = op.h;
        try {
            List<RecipientPublicKey> rs = checkRecipients(h.profile, newRecipients);
            byte[] head = readExact(src, SALT_LEN + COMMITMENT_LEN);
            if (head.length != SALT_LEN + COMMITMENT_LEN) throw new DecryptionError();
            byte[][] k = cobblestoneKeys(op.fileKey, Arrays.copyOf(head, SALT_LEN), payloadContext(h.prefix(), h.ad));
            Arrays.fill(k[0], (byte) 0);
            if (!ctEq(Arrays.copyOfRange(head, SALT_LEN, head.length), k[2])) throw new DecryptionError();
            byte[] fixed2 = concat(h.prefix(), be(rs.size(), 2));
            List<RecipientPublicKey> order = new ArrayList<>(rs);
            seams.shuffle(order);
            boolean anonymous = (h.flags & FLAG_ANONYMOUS) != 0;
            List<byte[]> stanzas = new ArrayList<>();
            for (RecipientPublicKey r : order) stanzas.add(seams.makeStanza(op.fileKey, r, fixed2, anonymous));
            dst.write(fixed2);
            for (byte[] s : stanzas) dst.write(s);
            dst.write(headerMac(op.fileKey, fixed2, stanzas, h.ad));
            dst.write(h.ad);
            dst.write(head);
            src.transferTo(dst);
        } finally {
            Arrays.fill(op.fileKey, (byte) 0);
        }
    }

    // ---- One-shot wrappers and inspection ----------------------------------------

    /** One-shot {@link #sealStream} over an in-memory message. */
    public static byte[] seal(byte[] message, List<RecipientPublicKey> recipients, byte[] ad, int profile, SealOptions opts) {
        return sealWith(message, recipients, ad, profile, opts, PRODUCTION);
    }

    static byte[] sealWith(byte[] message, List<RecipientPublicKey> recipients, byte[] ad, int profile, SealOptions opts,
                           Seams seams) {
        byte[] m = message == null ? new byte[0] : message;
        SealOptions o = opts != null ? opts : new SealOptions();
        SealOptions c = new SealOptions().pad(o.pad).anonymous(o.anonymous).signer(o.signer)
            .signerRecipientKids(o.signerRecipientKids).length(m.length);
        c.tsMs = o.tsMs;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            sealStreamWith(new ByteArrayInputStream(m), out, recipients, ad, profile, c, seams);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return out.toByteArray();
    }

    /** One-shot open: the message and result; nothing is returned on failure. */
    public static Opened open(byte[] envelope, Collection<Identity> identities, byte[] expectedAd, OpenOptions opts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            OpenResult r = openStream(new ByteArrayInputStream(envelope), out, identities, expectedAd, opts);
            return new Opened(out.toByteArray(), r);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** One-shot {@link #rewrapStream}. */
    public static byte[] rewrap(byte[] envelope, Collection<Identity> identities, List<RecipientPublicKey> newRecipients) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            rewrapStream(new ByteArrayInputStream(envelope), out, identities, newRecipients, MAX_RECIPIENTS);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return out.toByteArray();
    }

    /** Public header fields. NOTHING here is authenticated: the header MAC needs a file key (open or rewrap). */
    public static final class Inspection {
        public final long tsMs;
        public final int profile, flags, nrecip, headerLength;
        public final boolean signed, anonymous, padded;
        public final Long payloadLength;
        private final List<byte[]> tags;
        private final byte[] ad;
        private final List<List<Integer>> matchingStanzas;

        Inspection(Header h, Long payloadLength, List<List<Integer>> matching) {
            this.tsMs = h.tsMs;
            this.profile = h.profile;
            this.flags = h.flags;
            this.nrecip = h.nrecip;
            this.headerLength = h.length();
            this.signed = (h.flags & FLAG_SIGNED) != 0;
            this.anonymous = (h.flags & FLAG_ANONYMOUS) != 0;
            this.padded = (h.flags & FLAG_PADDED) != 0;
            this.payloadLength = payloadLength;
            List<byte[]> t = new ArrayList<>();
            for (byte[] s : h.stanzas) t.add(Arrays.copyOf(s, TAG_LEN));
            this.tags = t;
            this.ad = h.ad.clone();
            this.matchingStanzas = matching;
        }

        public List<byte[]> tags() {
            List<byte[]> out = new ArrayList<>();
            for (byte[] t : tags) out.add(t.clone());
            return out;
        }

        public byte[] ad() { return ad.clone(); }

        /** Per recipient given to inspect: the stanza indices whose tag matches (empty for ANONYMOUS envelopes). */
        public List<List<Integer>> matchingStanzas() { return matchingStanzas; }
    }

    /**
     * Parse the header without secrets. With {@code recipients}, also report
     * the stanza indices whose tag matches each recipient public key (what
     * anyone holding that public key can learn, SPEC-v2.md 19).
     */
    public static Inspection inspect(byte[] envelope, List<RecipientPublicKey> recipients) {
        try {
            Header h = readHeader(new ByteArrayInputStream(envelope), MAX_RECIPIENTS);
            return new Inspection(h, (long) envelope.length - h.length(), matching(h, recipients));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** {@link #inspect(byte[], List)} over a stream; reads only the header, so payloadLength is null. */
    public static Inspection inspect(InputStream envelope, List<RecipientPublicKey> recipients) throws IOException {
        Header h = readHeader(envelope, MAX_RECIPIENTS);
        return new Inspection(h, null, matching(h, recipients));
    }

    private static List<List<Integer>> matching(Header h, List<RecipientPublicKey> recipients) {
        List<List<Integer>> matches = new ArrayList<>();
        if ((h.flags & FLAG_ANONYMOUS) == 0 && recipients != null) {
            int nenc = npk(h.profile);
            for (RecipientPublicKey r : recipients) {
                List<Integer> m = new ArrayList<>();
                if (r.profile == h.profile) {
                    for (int k = 0; k < h.stanzas.size(); k++) {
                        byte[] s = h.stanzas.get(k);
                        if (Arrays.equals(s, 0, TAG_LEN, stanzaTag(r.bytes, s, TAG_LEN, nenc), 0, TAG_LEN)) m.add(k);
                    }
                }
                matches.add(Collections.unmodifiableList(m));
            }
        }
        return Collections.unmodifiableList(matches);
    }
}
