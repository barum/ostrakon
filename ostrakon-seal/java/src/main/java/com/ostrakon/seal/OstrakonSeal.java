/*
 * OstrakonSeal v1 — Java reference implementation.
 *
 * Pure post-quantum encryption envelope: ML-KEM-1024 + AES-256-GCM (or
 * ChaCha20-Poly1305) + a 32-byte UtC commitment tag, with deterministic
 * AEAD nonce derived via HKDF-SHA3-256.
 *
 * Uses Java 24+ stdlib (tested on JDK 24 and 27, no JVM flags needed):
 *   - javax.crypto.KEM (JEP 452, ML-KEM-1024 via SunJCE)
 *   - javax.crypto.Cipher AES/GCM/NoPadding and ChaCha20-Poly1305
 *   - java.security.MessageDigest SHA3-256
 *   - javax.crypto.Mac HmacSHA3-256
 * plus SHAKE-256 from the shared com.ostrakon.common.Keccak (../../common/java).
 *
 * No external dependencies. No "Kyber" naming leaks: the SunJCE service is
 * registered as "ML-KEM-1024" and we use that name throughout.
 *
 * Authority order: whitepaper -> python/ostrakon_seal.py -> c/ostrakon_seal.h -> THIS.
 * KAT vectors at ../../conformance/vectors/ are consumed byte-identical.
 */
package com.ostrakon.seal;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.*;
import java.security.spec.*;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.*;
import com.ostrakon.common.Keccak;

public final class OstrakonSeal {
    public static final byte   VARIANT_SEAL             = 0x04;
    public static final byte   SUITE_MLKEM1024_AESGCM   = 0x01;
    public static final byte   SUITE_MLKEM1024_CHACHA   = 0x02;
    public static final int    HEADER_BYTES             = 16;
    public static final int    MLKEM1024_PK_BYTES       = 1568;
    public static final int    MLKEM1024_SK_BYTES       = 3168;
    public static final int    MLKEM1024_CT_BYTES       = 1568;
    public static final int    MLKEM1024_SS_BYTES       = 32;
    public static final int    MLKEM1024_SEED_BYTES     = 64;
    public static final int    AEAD_NONCE_BYTES         = 12;
    public static final int    AEAD_TAG_BYTES           = 16;
    public static final int    COMMIT_BYTES             = 32;
    public static final int    MAX_KEM_CT_LEN           = 4096;
    public static final int    MAX_AD_LEN               = 65_536;
    public static final long   MAX_PLAINTEXT            = 4L * 1024 * 1024 * 1024;

    // frozen v1 wire tags — not rebrandable names (hashed into the envelope; must stay verbatim)
    private static final byte[] SALT_LABEL     = "pqcrypt v1 header".getBytes();     // frozen v1 wire tag — not a rebrandable name
    private static final byte[] INFO_AEAD_KEY  = "pqcrypt v1 aead k".getBytes();     // frozen v1 wire tag — not a rebrandable name
    private static final byte[] INFO_AEAD_NONCE= "pqcrypt v1 aead n".getBytes();     // frozen v1 wire tag — not a rebrandable name
    private static final byte[] INFO_COMMIT_KEY= "pqcrypt v1 commit".getBytes();     // frozen v1 wire tag — not a rebrandable name
    private static final byte[] INFO_TIMING_PAD= "pqcrypt v1 timing pad".getBytes(); // frozen v1 wire tag — not a rebrandable name

    // Test-only clock override (null = wall clock). Package-private
    // (TESS-00062): only the unit tests in this package can set it.
    private static volatile Long clockOverride = null;

    static void setNowMsForTesting(Long value) {
        clockOverride = value;
    }

    private static long nowMs() {
        Long o = clockOverride;
        return o == null ? System.currentTimeMillis() : o;
    }

    // ---- Errors ------------------------------------------------------------

    public static class OstrakonSealError extends RuntimeException {
        public OstrakonSealError(String m) { super(m); }
    }
    public static class UnknownVariant extends OstrakonSealError {
        public final int variant;
        public UnknownVariant(int v) { super("unknown variant byte 0x" + Integer.toHexString(v)); this.variant = v; }
    }
    public static class UnknownSuite extends OstrakonSealError {
        public final int suite;
        public UnknownSuite(int v) { super("unknown suite byte 0x" + Integer.toHexString(v)); this.suite = v; }
    }
    public static class InvalidLength extends OstrakonSealError {
        public InvalidLength(String m) { super(m); }
    }
    /**
     * Suite/key consistency failure (whitepaper sec02, sec09): the key's
     * suite tag does not match the requested suite (encrypt) or the envelope
     * header's suite (decrypt). Structural, BadKey-class — raised before any
     * KEM/AEAD work and deliberately distinct from the auth-class
     * {@link DecryptionError} (the check is on the public suite byte, not on
     * secret-correlated bytes, so distinguishing it is safe). Mirrors Python
     * {@code BadKey}, Go {@code ErrBadKey}, Rust {@code Error::BadKey}, C
     * {@code OSTRAKON_SEAL_E_BAD_KEY}.
     */
    public static class BadKey extends OstrakonSealError {
        public BadKey(String m) { super(m); }
    }
    /**
     * Single class for every authentication-class failure. The decrypt path
     * is constant-time across these — see whitepaper sec09.
     */
    public static class DecryptionError extends OstrakonSealError {
        public DecryptionError() { super("envelope failed authentication"); }
    }

    // ---- Keys --------------------------------------------------------------

    public static final class PublicKey {
        public final byte[] bytes;
        public final byte suite;
        PublicKey(byte[] bytes, byte suite) {
            this.bytes = Arrays.copyOf(bytes, bytes.length);
            this.suite = suite;
        }
        public static PublicKey fromBytes(byte[] pk, byte suite) {
            checkSuite(suite);
            if (pk.length != MLKEM1024_PK_BYTES) {
                throw new OstrakonSealError("public key must be 1568 bytes");
            }
            return new PublicKey(pk, suite);
        }
    }

    /**
     * ML-KEM-1024 private key.
     *
     * <p>{@link #seed} (the 64-byte FIPS 203 {@code d || z}) is the canonical
     * private-key form whenever it is known: it is what every other language
     * derives keys from and what the KAT vectors pin. {@link #bytes} is the
     * 3168-byte expanded decapsulation key. It is zero-length when the key was
     * generated from a seed on a JDK whose ML-KEM provider emits seed-only
     * PKCS#8 (JDK 25.0.4 and later by default) — the standard JCA API offers no
     * way to obtain the expanded form there, and none is needed: decapsulation
     * uses the provider key object held internally.
     */
    public static final class PrivateKey {
        public final byte[] bytes;    // 3168-byte expanded form, or empty (see class doc)
        public final byte[] seed;     // 64-byte d || z, or empty when imported from an expanded key only
        public final byte suite;
        private final java.security.PrivateKey jdkKey;  // provider key used for decapsulation
        PrivateKey(byte[] bytes, byte[] seed, byte suite, java.security.PrivateKey jdkKey) {
            this.bytes = bytes == null ? new byte[0] : Arrays.copyOf(bytes, bytes.length);
            this.seed = seed == null ? new byte[0] : Arrays.copyOf(seed, seed.length);
            this.suite = suite;
            this.jdkKey = jdkKey;
        }
    }

    private static void checkSuite(byte suite) {
        if (suite != SUITE_MLKEM1024_AESGCM && suite != SUITE_MLKEM1024_CHACHA) {
            throw new UnknownSuite(suite & 0xff);
        }
    }

    public static class KeyPair {
        public final PrivateKey priv;
        public final PublicKey pub;
        public KeyPair(PrivateKey p, PublicKey k) { this.priv = p; this.pub = k; }
    }

    /**
     * Generate a fresh keypair: a 64-byte seed from the OS CSPRNG
     * ({@link SecureRandom}), expanded with {@link #generateKeypairFromSeed}.
     * The returned private key carries that seed.
     */
    public static KeyPair generateKeypair(byte suite) {
        checkSuite(suite);
        byte[] seed = new byte[MLKEM1024_SEED_BYTES];
        try {
            SecureRandom.getInstanceStrong().nextBytes(seed);
        } catch (NoSuchAlgorithmException e) {
            new SecureRandom().nextBytes(seed);
        }
        try {
            return generateKeypairFromSeed(seed, suite);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    /**
     * Derive the ML-KEM-1024 keypair determined by a 64-byte seed
     * ({@code d || z}, FIPS 203 ML-KEM.KeyGen_internal). The same seed yields
     * the same public key and the same decapsulation behaviour as Python / C /
     * Go / Rust; the frozen KAT seed records are reproduced byte for byte.
     *
     * <p>TSEAL-00052: before this release the seed was ignored and a fresh
     * random keypair returned (finding seed_seal-6, GitHub issue #3).
     *
     * <p>The JCA has no seed-import API for ML-KEM that every supported JDK
     * accepts (JDK 24 rejects seed-form PKCS#8). The SunJCE key-pair generator
     * draws exactly {@code d} then {@code z} (64 bytes) from the
     * {@link SecureRandom} it is initialised with, so the seed is supplied
     * through a one-shot source that serves exactly these 64 bytes and fails
     * on any further request. The result is checked fail-closed: the source
     * must be fully consumed, and every seed or {@code z} the provider echoes
     * back in its PKCS#8 encoding must equal ours.
     */
    public static KeyPair generateKeypairFromSeed(byte[] seed, byte suite) {
        checkSuite(suite);
        if (seed == null || seed.length != MLKEM1024_SEED_BYTES) {
            throw new OstrakonSealError("seed must be 64 bytes");
        }
        java.security.KeyPair jkp;
        OneShotRandom src = new OneShotRandom(seed);
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM-1024");
            g.initialize(new NamedParameterSpec("ML-KEM-1024"), src);
            jkp = g.generateKeyPair();
        } catch (GeneralSecurityException | IllegalStateException e) {
            throw new OstrakonSealError("ML-KEM keygen from seed: " + e.getMessage());
        } finally {
            src.wipe();
        }
        if (!src.fullyConsumed()) {
            throw new OstrakonSealError("ML-KEM keygen did not consume the 64-byte seed");
        }
        byte[] pk = extractRawPublicKey(jkp.getPublic());
        MlKemPkcs8 enc = parseMlKemPkcs8(jkp.getPrivate().getEncoded());
        if (enc.seed != null && !MessageDigest.isEqual(enc.seed, seed)) {
            throw new OstrakonSealError("ML-KEM keygen did not honour the seed");
        }
        if (enc.expanded != null && !expandedMatches(enc.expanded, pk, seed)) {
            throw new OstrakonSealError("ML-KEM keygen did not honour the seed");
        }
        return new KeyPair(
            new PrivateKey(enc.expanded, seed, suite, jkp.getPrivate()),
            new PublicKey(pk, suite)
        );
    }

    /**
     * Import a keypair from its seed, its expanded 3168-byte decapsulation
     * key, or both.
     *
     * <ul>
     *   <li>seed only: same as {@link #generateKeypairFromSeed}.</li>
     *   <li>expanded only: the key is imported as PKCS#8 (expanded form, which
     *       every supported JDK accepts); the public key is the {@code ek}
     *       embedded at offset 1536 (FIPS 203 §7.2).</li>
     *   <li>both: the keypair is derived from the seed and the expanded key
     *       must belong to it, or {@link BadKey} is thrown.</li>
     * </ul>
     */
    public static KeyPair importKeypair(byte[] seed, byte[] expandedSk, byte suite) {
        checkSuite(suite);
        if (expandedSk != null && expandedSk.length != MLKEM1024_SK_BYTES) {
            throw new OstrakonSealError("expanded sk must be 3168 bytes");
        }
        if (seed != null) {
            KeyPair kp = generateKeypairFromSeed(seed, suite);
            if (expandedSk == null) return kp;
            if (kp.priv.bytes.length == MLKEM1024_SK_BYTES) {
                if (!MessageDigest.isEqual(kp.priv.bytes, expandedSk)) {
                    throw new BadKey("expanded sk does not match the seed");
                }
                return kp;
            }
            // Seed-only JDK: the dk_pke part cannot be read back, so check the
            // public parts directly and dk_pke functionally (one encapsulation
            // decapsulated by both keys must agree).
            if (!expandedMatches(expandedSk, kp.pub.bytes, seed)) {
                throw new BadKey("expanded sk does not match the seed");
            }
            java.security.PrivateKey jExpanded = importExpanded(expandedSk);
            byte[][] ct = new byte[1][];
            byte[] ss = mlkemEncaps(kp.pub.bytes, ct);
            if (!MessageDigest.isEqual(ss, mlkemDecaps(jExpanded, ct[0]))
                    || !MessageDigest.isEqual(ss, mlkemDecaps(kp.priv.jdkKey, ct[0]))) {
                throw new BadKey("expanded sk does not match the seed");
            }
            return new KeyPair(new PrivateKey(expandedSk, seed, suite, kp.priv.jdkKey), kp.pub);
        }
        if (expandedSk == null) {
            throw new OstrakonSealError("importKeypair needs a seed or an expanded sk");
        }
        java.security.PrivateKey jpriv = importExpanded(expandedSk);
        byte[] pk = Arrays.copyOfRange(expandedSk, MLKEM1024_DKPKE_BYTES,
                                       MLKEM1024_DKPKE_BYTES + MLKEM1024_PK_BYTES);
        return new KeyPair(
            new PrivateKey(expandedSk, null, suite, jpriv),
            new PublicKey(pk, suite)
        );
    }

    /**
     * One-shot {@link SecureRandom} serving exactly the bytes it was built
     * with. Used only to hand a caller-supplied seed to the ML-KEM key-pair
     * generator; any request past the end (or for seed material) throws, so it
     * can never silently produce predictable bytes for anything else.
     */
    private static final class OneShotRandom extends SecureRandom {
        private static final long serialVersionUID = 1L;
        private final Spi spi;
        private OneShotRandom(byte[] material) { this(new Spi(material)); }
        private OneShotRandom(Spi spi) { super(spi, null); this.spi = spi; }
        boolean fullyConsumed() { return spi.off == spi.len; }
        void wipe() { spi.wipe(); }

        private static final class Spi extends SecureRandomSpi {
            private static final long serialVersionUID = 1L;
            private final byte[] buf;
            private final int len;
            private int off;
            Spi(byte[] material) { buf = Arrays.copyOf(material, material.length); len = buf.length; }
            @Override protected synchronized void engineNextBytes(byte[] out) {
                if (out.length > len - off) {
                    off = -1;  // poison: fullyConsumed() can no longer succeed
                    throw new IllegalStateException("seed source exhausted");
                }
                System.arraycopy(buf, off, out, 0, out.length);
                off += out.length;
            }
            @Override protected void engineSetSeed(byte[] s) {
                throw new IllegalStateException("seed source cannot be reseeded");
            }
            @Override protected byte[] engineGenerateSeed(int n) {
                throw new IllegalStateException("seed source cannot generate seeds");
            }
            synchronized void wipe() { Arrays.fill(buf, (byte) 0); }
        }
    }

    // FIPS 203 §7.2 expanded decapsulation key for ML-KEM-1024:
    //   dk = dk_pke (1536) || ek (1568) || H(ek) (32) || z (32) = 3168 bytes.
    private static final int MLKEM1024_DKPKE_BYTES = 1536;

    /** Public parts of an expanded key agree with (pk, seed): ek, H(ek), z. */
    private static boolean expandedMatches(byte[] expanded, byte[] pk, byte[] seed) {
        if (expanded.length != MLKEM1024_SK_BYTES) return false;
        int o = MLKEM1024_DKPKE_BYTES;
        byte[] ek = Arrays.copyOfRange(expanded, o, o + MLKEM1024_PK_BYTES);
        byte[] h  = Arrays.copyOfRange(expanded, o + MLKEM1024_PK_BYTES, o + MLKEM1024_PK_BYTES + 32);
        byte[] z  = Arrays.copyOfRange(expanded, MLKEM1024_SK_BYTES - 32, MLKEM1024_SK_BYTES);
        byte[] hEk;
        try {
            hEk = MessageDigest.getInstance("SHA3-256").digest(ek);
        } catch (NoSuchAlgorithmException e) {
            throw new OstrakonSealError("SHA3-256 not available: " + e.getMessage());
        }
        boolean ok = MessageDigest.isEqual(ek, pk);
        ok &= MessageDigest.isEqual(h, hEk);
        ok &= MessageDigest.isEqual(z, Arrays.copyOfRange(seed, 32, 64));
        return ok;
    }

    // ---- PKCS#8 / X.509 (RFC 5958 / RFC 5280, ML-KEM per the IETF LAMPS profile)

    // AlgorithmIdentifier: SEQUENCE { OID 2.16.840.1.101.3.4.4.3 (id-alg-ml-kem-1024) },
    // parameters absent.
    private static final byte[] MLKEM1024_ALG_ID = new byte[] {
        0x30, 0x0b, 0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x04, 0x03,
    };

    private static final int X509_HEADER_LEN  = 22;

    private static final byte[] X509_HEADER_BYTES = new byte[] {
        // SEQUENCE [0x82] length 0x0632 (1586)
        0x30, (byte) 0x82, 0x06, 0x32,
        // SEQUENCE (algorithm) OID 2.16.840.1.101.3.4.4.3
        0x30, 0x0b, 0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x04, 0x03,
        // BIT STRING [0x82] length 0x0621 (1569: 1 unused-bits-byte + 1568)
        0x03, (byte) 0x82, 0x06, 0x21, 0x00,
    };

    // PKCS#8 for the expanded form: SEQUENCE { INTEGER 0, AlgId,
    // OCTET STRING { OCTET STRING (3168) } } — accepted by JDK 24 through 27.
    private static final byte[] PKCS8_EXPANDED_HEADER = new byte[] {
        0x30, (byte) 0x82, 0x0c, 0x78,
        0x02, 0x01, 0x00,
        0x30, 0x0b, 0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x04, 0x03,
        0x04, (byte) 0x82, 0x0c, 0x64,
        0x04, (byte) 0x82, 0x0c, 0x60,
    };

    /** Raw key material carried by an ML-KEM-1024 PKCS#8 encoding. */
    static final class MlKemPkcs8 {
        final byte[] seed;      // 64 bytes or null
        final byte[] expanded;  // 3168 bytes or null
        MlKemPkcs8(byte[] seed, byte[] expanded) { this.seed = seed; this.expanded = expanded; }
    }

    /**
     * Parse an ML-KEM-1024 PKCS#8 {@code OneAsymmetricKey} (version 0) in any
     * of the three private-key forms a JDK may emit or accept:
     * <pre>
     *   ML-KEM-PrivateKey ::= CHOICE {
     *     seed        [0] IMPLICIT OCTET STRING (SIZE (64)),   -- JDK 25.0.4+ default
     *     expandedKey OCTET STRING (SIZE (3168)),              -- JDK 24 default
     *     both        SEQUENCE { seed OCTET STRING (SIZE (64)),
     *                            expandedKey OCTET STRING (SIZE (3168)) } }
     * </pre>
     * Strict DER: definite minimal lengths, exact algorithm identifier, no
     * attributes, no trailing bytes. Anything else throws.
     */
    static MlKemPkcs8 parseMlKemPkcs8(byte[] der) {
        if (der == null) throw new OstrakonSealError("PKCS#8: no encoding");
        Der top = new Der(der, 0, der.length);
        Der seq = top.next(0x30);
        top.end();
        Der ver = seq.next(0x02);
        if (ver.len != 1 || der[ver.start] != 0) throw new OstrakonSealError("PKCS#8: version");
        int algStart = seq.pos;
        Der alg = seq.next(0x30);
        if (alg.end - algStart != MLKEM1024_ALG_ID.length
                || !Arrays.equals(der, algStart, alg.end, MLKEM1024_ALG_ID, 0, MLKEM1024_ALG_ID.length)) {
            throw new OstrakonSealError("PKCS#8: not ML-KEM-1024");
        }
        Der priv = seq.next(0x04);
        seq.end();
        int tag = priv.peekTag();
        byte[] seed = null, expanded = null;
        if (tag == 0x80) {
            Der s = priv.next(0x80);
            seed = s.bytes(MLKEM1024_SEED_BYTES);
        } else if (tag == 0x04) {
            Der e = priv.next(0x04);
            expanded = e.bytes(MLKEM1024_SK_BYTES);
        } else if (tag == 0x30) {
            Der both = priv.next(0x30);
            seed = both.next(0x04).bytes(MLKEM1024_SEED_BYTES);
            expanded = both.next(0x04).bytes(MLKEM1024_SK_BYTES);
            both.end();
        } else {
            throw new OstrakonSealError("PKCS#8: unknown ML-KEM private key form");
        }
        priv.end();
        return new MlKemPkcs8(seed, expanded);
    }

    /** Minimal strict DER reader over der[pos, end). */
    private static final class Der {
        final byte[] buf;
        final int start, end, len;
        int pos;
        Der(byte[] buf, int start, int end) {
            this.buf = buf; this.start = start; this.end = end; this.len = end - start; this.pos = start;
        }
        int peekTag() {
            if (pos >= end) throw new OstrakonSealError("PKCS#8: truncated");
            return buf[pos] & 0xff;
        }
        Der next(int tag) {
            if (peekTag() != tag) throw new OstrakonSealError("PKCS#8: unexpected tag");
            int p = pos + 1;
            if (p >= end) throw new OstrakonSealError("PKCS#8: truncated");
            int first = buf[p++] & 0xff;
            int l;
            if (first < 0x80) {
                l = first;
            } else if (first == 0x81) {
                if (p + 1 > end) throw new OstrakonSealError("PKCS#8: truncated");
                l = buf[p++] & 0xff;
                if (l < 0x80) throw new OstrakonSealError("PKCS#8: non-minimal length");
            } else if (first == 0x82) {
                if (p + 2 > end) throw new OstrakonSealError("PKCS#8: truncated");
                l = ((buf[p] & 0xff) << 8) | (buf[p + 1] & 0xff);
                p += 2;
                if (l < 0x100) throw new OstrakonSealError("PKCS#8: non-minimal length");
            } else {
                throw new OstrakonSealError("PKCS#8: unsupported length form");
            }
            if (l > end - p) throw new OstrakonSealError("PKCS#8: truncated");
            pos = p + l;
            return new Der(buf, p, p + l);
        }
        byte[] bytes(int expectLen) {
            if (len != expectLen) throw new OstrakonSealError("PKCS#8: wrong key length " + len);
            return Arrays.copyOfRange(buf, start, end);
        }
        void end() {
            if (pos != end) throw new OstrakonSealError("PKCS#8: trailing bytes");
        }
    }

    private static byte[] extractRawPublicKey(java.security.PublicKey jpub) {
        byte[] enc = jpub.getEncoded();   // X.509 SubjectPublicKeyInfo
        if (enc.length != X509_HEADER_LEN + MLKEM1024_PK_BYTES
                || !Arrays.equals(enc, 0, X509_HEADER_LEN, X509_HEADER_BYTES, 0, X509_HEADER_LEN)) {
            throw new OstrakonSealError("unexpected X.509 encoding (" + enc.length + " bytes)");
        }
        return Arrays.copyOfRange(enc, X509_HEADER_LEN, enc.length);
    }

    private static java.security.PrivateKey importExpanded(byte[] rawSk) {
        byte[] enc = new byte[PKCS8_EXPANDED_HEADER.length + MLKEM1024_SK_BYTES];
        System.arraycopy(PKCS8_EXPANDED_HEADER, 0, enc, 0, PKCS8_EXPANDED_HEADER.length);
        System.arraycopy(rawSk, 0, enc, PKCS8_EXPANDED_HEADER.length, MLKEM1024_SK_BYTES);
        try {
            KeyFactory kf = KeyFactory.getInstance("ML-KEM-1024");
            return kf.generatePrivate(new PKCS8EncodedKeySpec(enc));
        } catch (GeneralSecurityException e) {
            throw new OstrakonSealError("ML-KEM expanded key import: " + e.getMessage());
        } finally {
            Arrays.fill(enc, (byte) 0);
        }
    }

    private static java.security.PublicKey x509ToPublicKey(byte[] rawPk) throws GeneralSecurityException {
        byte[] enc = new byte[X509_HEADER_LEN + MLKEM1024_PK_BYTES];
        System.arraycopy(X509_HEADER_BYTES, 0, enc, 0, X509_HEADER_LEN);
        System.arraycopy(rawPk, 0, enc, X509_HEADER_LEN, MLKEM1024_PK_BYTES);
        KeyFactory kf = KeyFactory.getInstance("ML-KEM-1024");
        return kf.generatePublic(new X509EncodedKeySpec(enc));
    }

    // ---- ML-KEM Encaps / Decaps via JCA ------------------------------------

    private static byte[] mlkemEncaps(byte[] pk, byte[][] kemCtOut) {
        try {
            java.security.PublicKey jpub = x509ToPublicKey(pk);
            KEM kem = KEM.getInstance("ML-KEM-1024");
            KEM.Encapsulator enc = kem.newEncapsulator(jpub);
            KEM.Encapsulated out = enc.encapsulate();
            kemCtOut[0] = out.encapsulation();
            return out.key().getEncoded();
        } catch (GeneralSecurityException e) {
            throw new OstrakonSealError("ML-KEM encaps: " + e.getMessage());
        }
    }

    private static byte[] mlkemDecaps(java.security.PrivateKey jpriv, byte[] kemCt) {
        try {
            KEM kem = KEM.getInstance("ML-KEM-1024");
            KEM.Decapsulator dec = kem.newDecapsulator(jpriv);
            return dec.decapsulate(kemCt).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new OstrakonSealError("ML-KEM decaps: " + e.getMessage());
        }
    }

    // ---- Header pack/unpack ------------------------------------------------

    public static final class DecodedHeader {
        public final long timestampMs;
        public final int variant, suite, counter, kemCtLen;
        public final long adLen;
        DecodedHeader(long ts, int v, int s, int c, int kcl, long al) {
            this.timestampMs = ts; this.variant = v; this.suite = s;
            this.counter = c; this.kemCtLen = kcl; this.adLen = al;
        }
    }

    static void packHeader(byte[] out, long tsMs, byte variant, byte suite,
                           int counter, int kemCtLen, int adLen) {
        out[0] = (byte) (tsMs >>> 40);
        out[1] = (byte) (tsMs >>> 32);
        out[2] = (byte) (tsMs >>> 24);
        out[3] = (byte) (tsMs >>> 16);
        out[4] = (byte) (tsMs >>> 8);
        out[5] = (byte) tsMs;
        out[6] = variant;
        out[7] = suite;
        out[8] = (byte) (counter >>> 8);
        out[9] = (byte) counter;
        out[10] = (byte) (kemCtLen >>> 8);
        out[11] = (byte) kemCtLen;
        out[12] = (byte) (adLen >>> 24);
        out[13] = (byte) (adLen >>> 16);
        out[14] = (byte) (adLen >>> 8);
        out[15] = (byte) adLen;
    }

    static DecodedHeader unpackHeader(byte[] in) {
        long ts = ((long) (in[0] & 0xff) << 40)
                | ((long) (in[1] & 0xff) << 32)
                | ((long) (in[2] & 0xff) << 24)
                | ((long) (in[3] & 0xff) << 16)
                | ((long) (in[4] & 0xff) << 8)
                | (long) (in[5] & 0xff);
        return new DecodedHeader(
            ts,
            in[6] & 0xff, in[7] & 0xff,
            ((in[8] & 0xff) << 8) | (in[9] & 0xff),
            ((in[10] & 0xff) << 8) | (in[11] & 0xff),
            ((long)(in[12] & 0xff) << 24) | ((in[13] & 0xff) << 16)
                | ((in[14] & 0xff) << 8) | (in[15] & 0xff)
        );
    }

    public static DecodedHeader peekHeader(byte[] env) {
        if (env.length < HEADER_BYTES) throw new InvalidLength("shorter than header");
        DecodedHeader h = unpackHeader(env);
        if ((byte)h.variant != VARIANT_SEAL) throw new UnknownVariant(h.variant);
        if (h.suite != (SUITE_MLKEM1024_AESGCM & 0xff) &&
            h.suite != (SUITE_MLKEM1024_CHACHA & 0xff)) {
            throw new UnknownSuite(h.suite);
        }
        // TSEAL-00049: pin KEM_CT_LEN to the suite-required ML-KEM-1024 ciphertext
        // size (1568 for the pure-PQ suites 0x01/0x02 this port supports), not just
        // the structural field cap. Accepting any other value let a fixed-size KEM
        // read run past the envelope buffer (CWE-125). MAX_KEM_CT_LEN stays the cap.
        if (h.kemCtLen != MLKEM1024_CT_BYTES) throw new InvalidLength("kem_ct_len");
        if (h.adLen > MAX_AD_LEN) throw new InvalidLength("ad_len");
        return h;
    }

    /**
     * Structural AD peek (TSEAL-00047): returns a copy of the
     * cleartext-on-wire associated-data bytes WITHOUT decrypting — the
     * routing-before-decrypt companion to {@link #peekHeader}. Canonical use
     * case is the OstrakonID-as-AD pattern: route an envelope by the 41-byte
     * OstrakonID it is bound to, then decrypt.
     *
     * <p><b>WARNING:</b> the returned bytes are UNAUTHENTICATED until
     * {@link #decrypt} succeeds — every byte is attacker-controlled. Use
     * them only for routing/lookup; never act on them as trusted data.
     *
     * <p>Rejects exactly what peekHeader rejects (unknown variant/suite, bad
     * declared lengths) plus {@link InvalidLength} when the declared AD
     * region extends past the envelope (truncated input).
     */
    public static byte[] peekAd(byte[] env) {
        DecodedHeader h = peekHeader(env);
        int start = HEADER_BYTES + h.kemCtLen;
        long end = (long) start + h.adLen;
        if (env.length < end) throw new InvalidLength("ad region extends past envelope end");
        return Arrays.copyOfRange(env, start, (int) end);
    }

    public static boolean validate(byte[] env) {
        try {
            DecodedHeader h = peekHeader(env);
            long need = HEADER_BYTES + h.kemCtLen + h.adLen
                + AEAD_NONCE_BYTES + AEAD_TAG_BYTES + COMMIT_BYTES;
            return env.length >= need;
        } catch (OstrakonSealError e) {
            return false;
        }
    }

    public static boolean validateMinTimestamp(byte[] env, long minMs) {
        try {
            return peekHeader(env).timestampMs >= minMs;
        } catch (OstrakonSealError e) {
            return false;
        }
    }

    public static long envelopeSize(int ptLen, int adLen) {
        return (long) HEADER_BYTES + MLKEM1024_CT_BYTES + adLen
            + AEAD_NONCE_BYTES + ptLen + AEAD_TAG_BYTES + COMMIT_BYTES;
    }

    // ---- SHAKE-256, HKDF-SHA3-256, HMAC-SHA3-256 ---------------------------

    private static byte[] shake256(byte[] in, int outLen) {
        // Shared common/java Keccak (TSEAL-00052). JDK 24 registers no
        // "SHAKE256" MessageDigest at all, and the alias that later JDKs
        // expose is a fixed 64-byte-output provider detail, so the stdlib is
        // not relied on for SHAKE-256 (umbrella CLAUDE.md: Java uses common/).
        return Keccak.shake256(in, outLen);
    }

    private static byte[] hmacSha3_256(byte[] key, byte[] msg) {
        try {
            Mac mac = Mac.getInstance("HmacSHA3-256");
            mac.init(new SecretKeySpec(key, "HmacSHA3-256"));
            return mac.doFinal(msg);
        } catch (GeneralSecurityException e) {
            throw new OstrakonSealError("HmacSHA3-256: " + e.getMessage());
        }
    }

    private static byte[] hkdfExtract(byte[] salt, byte[] ikm) {
        if (salt == null || salt.length == 0) salt = new byte[32];
        return hmacSha3_256(salt, ikm);
    }

    private static byte[] hkdfExpand(byte[] prk, byte[] info, int length) {
        int n = (length + 31) / 32;
        if (n > 255) throw new OstrakonSealError("HKDF expand too large");
        byte[] out = new byte[length];
        byte[] t = new byte[0];
        int written = 0;
        for (int i = 1; i <= n; i++) {
            byte[] mInput = new byte[t.length + info.length + 1];
            System.arraycopy(t, 0, mInput, 0, t.length);
            System.arraycopy(info, 0, mInput, t.length, info.length);
            mInput[mInput.length - 1] = (byte) i;
            t = hmacSha3_256(prk, mInput);
            int take = Math.min(32, length - written);
            System.arraycopy(t, 0, out, written, take);
            written += take;
        }
        return out;
    }

    // ---- Session keys ------------------------------------------------------

    private static class SessionKeys {
        byte[] kAead, nonce, kCommit;
    }

    private static SessionKeys deriveSessionKeys(byte[] header, byte[] ssMLKEM) {
        byte[] saltInput = new byte[SALT_LABEL.length + header.length];
        System.arraycopy(SALT_LABEL, 0, saltInput, 0, SALT_LABEL.length);
        System.arraycopy(header, 0, saltInput, SALT_LABEL.length, header.length);
        byte[] salt = shake256(saltInput, 32);
        byte[] prk = hkdfExtract(salt, ssMLKEM);
        SessionKeys s = new SessionKeys();
        s.kAead = hkdfExpand(prk, INFO_AEAD_KEY, 32);
        s.nonce = hkdfExpand(prk, INFO_AEAD_NONCE, AEAD_NONCE_BYTES);
        s.kCommit = hkdfExpand(prk, INFO_COMMIT_KEY, 32);
        return s;
    }

    // Optional "timing pad" key schedule (whitepaper §9). Non-normative since
    // TSEAL-00064: not required, not a timing defence (it adds work to
    // failures only), never run on structural failures; changes no output.
    private static SessionKeys deriveSyntheticKeys(byte[] header) {
        byte[] saltInput = new byte[SALT_LABEL.length + header.length + INFO_TIMING_PAD.length];
        int o = 0;
        System.arraycopy(SALT_LABEL, 0, saltInput, o, SALT_LABEL.length); o += SALT_LABEL.length;
        System.arraycopy(header, 0, saltInput, o, header.length); o += header.length;
        System.arraycopy(INFO_TIMING_PAD, 0, saltInput, o, INFO_TIMING_PAD.length);
        byte[] salt = shake256(saltInput, 32);
        byte[] prk = hkdfExtract(salt, new byte[32]);
        SessionKeys s = new SessionKeys();
        s.kAead = hkdfExpand(prk, INFO_AEAD_KEY, 32);
        s.nonce = hkdfExpand(prk, INFO_AEAD_NONCE, AEAD_NONCE_BYTES);
        s.kCommit = hkdfExpand(prk, INFO_COMMIT_KEY, 32);
        return s;
    }

    // ---- AEAD dispatch -----------------------------------------------------

    private static byte[] aeadEncrypt(byte suite, byte[] key, byte[] nonce, byte[] aad, byte[] pt) {
        try {
            Cipher c;
            if (suite == SUITE_MLKEM1024_AESGCM) {
                c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(AEAD_TAG_BYTES * 8, nonce));
            } else if (suite == SUITE_MLKEM1024_CHACHA) {
                c = Cipher.getInstance("ChaCha20-Poly1305");
                c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"),
                    new IvParameterSpec(nonce));
            } else {
                throw new UnknownSuite(suite & 0xff);
            }
            c.updateAAD(aad);
            return c.doFinal(pt);
        } catch (GeneralSecurityException e) {
            throw new OstrakonSealError("AEAD encrypt: " + e.getMessage());
        }
    }

    private static byte[] aeadDecryptOrNull(byte suite, byte[] key, byte[] nonce, byte[] aad, byte[] ctTag) {
        try {
            Cipher c;
            if (suite == SUITE_MLKEM1024_AESGCM) {
                c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(AEAD_TAG_BYTES * 8, nonce));
            } else if (suite == SUITE_MLKEM1024_CHACHA) {
                c = Cipher.getInstance("ChaCha20-Poly1305");
                c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "ChaCha20"),
                    new IvParameterSpec(nonce));
            } else {
                return null;
            }
            c.updateAAD(aad);
            return c.doFinal(ctTag);
        } catch (GeneralSecurityException e) {
            return null;
        }
    }

    // ---- UtC commit --------------------------------------------------------

    // Package-private (not public API) so the in-package test suite can feed
    // conformance/vectors/commitment.json to the library's own commitment
    // code (TSEAL-00067).
    static byte[] utcCommit(byte[] kCommit, byte[] header, byte[] kemCt, byte[] ad, byte[] aeadCt) {
        try {
            Mac mac = Mac.getInstance("HmacSHA3-256");
            mac.init(new SecretKeySpec(kCommit, "HmacSHA3-256"));
            mac.update(header);
            mac.update(kemCt);
            mac.update(ad);
            mac.update(aeadCt);
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new OstrakonSealError("HmacSHA3-256: " + e.getMessage());
        }
    }

    private static boolean ctEq(byte[] a, byte[] b) {
        if (a.length != b.length) {
            int d = 0;
            for (byte x : a) d |= x ^ x;
            if (d != 0) throw new AssertionError();
            return false;
        }
        return MessageDigest.isEqual(a, b);
    }

    // ---- Encrypt / Decrypt -------------------------------------------------

    public static byte[] encrypt(byte[] pt, PublicKey recipient, byte suite, byte[] ad,
                                  Long tsMs, int counter) {
        checkSuite(suite);
        if (recipient == null) throw new BadKey("recipient public key is null");
        // Suite/key consistency (whitepaper sec02, sec09). Reject a recipient
        // key whose suite tag does not match the requested suite — structural
        // BadKey, before any KEM work. Defends the documented suite-confusion
        // attack. Mirrors go/ostrakon_seal.go Encrypt and python _encrypt.
        if (recipient.suite != suite) {
            throw new BadKey(String.format(
                "recipient public key suite 0x%02x != requested suite 0x%02x",
                recipient.suite & 0xff, suite & 0xff));
        }
        if (ad.length > MAX_AD_LEN) throw new InvalidLength("ad too large");
        if (pt.length > MAX_PLAINTEXT) throw new InvalidLength("pt too large");
        long ts = tsMs == null ? nowMs() : tsMs;
        if (ts >= (1L << 48)) throw new InvalidLength("ts overflow");

        byte[][] kemCtOut = new byte[1][];
        byte[] ss = mlkemEncaps(recipient.bytes, kemCtOut);
        byte[] kemCt = kemCtOut[0];

        byte[] header = new byte[HEADER_BYTES];
        packHeader(header, ts, VARIANT_SEAL, suite, counter, MLKEM1024_CT_BYTES, ad.length);

        SessionKeys sk = deriveSessionKeys(header, ss);
        byte[] aad = concat(header, kemCt, ad);
        byte[] aeadBlob = aeadEncrypt(suite, sk.kAead, sk.nonce, aad, pt);
        if (aeadBlob.length != pt.length + AEAD_TAG_BYTES) {
            throw new OstrakonSealError("unexpected AEAD output length");
        }
        byte[] aeadCt = Arrays.copyOfRange(aeadBlob, 0, pt.length);
        byte[] aeadTag = Arrays.copyOfRange(aeadBlob, pt.length, aeadBlob.length);
        byte[] commit = utcCommit(sk.kCommit, header, kemCt, ad, aeadCt);
        return concat(header, kemCt, ad, sk.nonce, aeadCt, aeadTag, commit);
    }

    public static byte[] decrypt(byte[] env, PrivateKey priv, byte[] expectedAd) {
        if (priv == null) throw new BadKey("private key is null");
        if (env.length < HEADER_BYTES) throw new InvalidLength("short");
        DecodedHeader h = peekHeader(env);
        // Suite/key consistency (whitepaper sec02, sec09). Reject a private
        // key whose suite tag does not match the envelope header's suite —
        // structural BadKey, before any KEM/AEAD work. Distinguishable-but-
        // safe: the check is on the public suite byte, not on secret-
        // correlated bytes. Mirrors go/ostrakon_seal.go Decrypt and python
        // decrypt.
        if ((priv.suite & 0xff) != h.suite) {
            throw new BadKey(String.format(
                "private key suite 0x%02x != envelope header suite 0x%02x",
                priv.suite & 0xff, h.suite));
        }
        long need = (long) HEADER_BYTES + h.kemCtLen + h.adLen
            + AEAD_NONCE_BYTES + AEAD_TAG_BYTES + COMMIT_BYTES;
        if (env.length < need) throw new InvalidLength("truncated");
        int aeadCtLen = (int) (env.length - need);

        byte[] header = Arrays.copyOfRange(env, 0, HEADER_BYTES);
        int p = HEADER_BYTES;
        byte[] kemCt = Arrays.copyOfRange(env, p, p + h.kemCtLen); p += h.kemCtLen;
        byte[] ad    = Arrays.copyOfRange(env, p, (int) (p + h.adLen)); p += (int) h.adLen;
        byte[] nonceWire = Arrays.copyOfRange(env, p, p + AEAD_NONCE_BYTES); p += AEAD_NONCE_BYTES;
        byte[] aeadCt    = Arrays.copyOfRange(env, p, p + aeadCtLen); p += aeadCtLen;
        byte[] aeadTag   = Arrays.copyOfRange(env, p, p + AEAD_TAG_BYTES); p += AEAD_TAG_BYTES;
        byte[] commitW   = Arrays.copyOfRange(env, p, p + COMMIT_BYTES);

        byte[] ss;
        boolean ssOk = true;
        try {
            ss = mlkemDecaps(priv.jdkKey, kemCt);
        } catch (OstrakonSealError e) {
            ss = new byte[MLKEM1024_SS_BYTES];
            ssOk = false;
        }
        SessionKeys sk = deriveSessionKeys(header, ss);
        boolean nonceMatch = ctEq(nonceWire, sk.nonce);
        boolean adMatch;
        if (ad.length == expectedAd.length) {
            adMatch = ctEq(ad, expectedAd);
        } else {
            // Run equal-length compare to keep timing flat, then fail.
            ctEq(ad, ad);
            adMatch = false;
        }
        byte[] expectedCommit = utcCommit(sk.kCommit, header, kemCt, ad, aeadCt);
        boolean commitMatch = ctEq(commitW, expectedCommit);

        byte[] aad = concat(header, kemCt, ad);
        byte[] ctTag = concat(aeadCt, aeadTag);
        byte[] pt = aeadDecryptOrNull(h.suite == (SUITE_MLKEM1024_AESGCM & 0xff)
            ? SUITE_MLKEM1024_AESGCM : SUITE_MLKEM1024_CHACHA,
            sk.kAead, nonceWire, aad, ctTag);
        boolean aeadOk = pt != null;
        // TSEAL-00064: NOT VERIFIED CONSTANT-TIME. The JCE AEADs verify the
        // tag before decrypting, so which check failed shows in the timing
        // for large payloads (finding seal-ts-java-7, ChaCha20-Poly1305 most
        // visibly). Permitted by whitepaper §9 ("failure class is determined
        // by attacker-chosen bytes"); no measurement backs this port.
        if (ssOk & nonceMatch & adMatch & commitMatch & aeadOk) {
            return pt;
        }
        // Non-normative since TSEAL-00064; kept, it changes no output.
        deriveSyntheticKeys(header);
        throw new DecryptionError();
    }

    private static byte[] concat(byte[]... arrs) {
        int total = 0;
        for (byte[] a : arrs) total += a.length;
        byte[] out = new byte[total];
        int off = 0;
        for (byte[] a : arrs) {
            System.arraycopy(a, 0, out, off, a.length);
            off += a.length;
        }
        return out;
    }

    // ---- Sender context (TSEAL-00047, parity with Go/Rust/Python/TS) -------

    /**
     * Stateful, internally-locked source of monotonic (timestamp_ms,
     * counter) pairs. Use it when issuing many envelopes from the same
     * logical sender. Mirrors Go's {@code SenderContext} shape: same-ms
     * issues increment the 16-bit counter; a counter wrap within one
     * millisecond bumps the timestamp by 1 ms to stay monotonic.
     *
     * <p>Counter semantics: the per-envelope {@code K_session} is fresh (new
     * KEM encapsulation per envelope), so CTR is informational —
     * uniqueness/security never depend on it — but monotonic (ts, ctr) per
     * sender is the documented sender discipline (whitepaper sec03) and what
     * receivers may use for coarse ordering/dedup hints.
     */
    public static final class SenderContext {
        public final byte suite;
        private long lastTs;
        private int counter;

        /** @throws UnknownSuite for a suite this port does not implement
         *          (including hybrid 0x06; TSEAL-00033 is not planned). */
        public SenderContext(byte suite) {
            checkSuite(suite);
            this.suite = suite;
        }

        private synchronized long[] nextTsCtr() {
            long now = nowMs();
            if (now > lastTs) {
                lastTs = now;
                counter = 0;
            } else {
                counter = (counter + 1) & 0xFFFF;
                if (counter == 0) lastTs++;  // wrapped within the same ms
            }
            return new long[] { lastTs, counter };
        }

        /** Convenience wrapper pulling a monotonic ts/counter pair from the
         *  context — mirrors Go's {@code (*SenderContext).Encrypt}. */
        public byte[] encrypt(byte[] pt, PublicKey pub, byte[] ad) {
            long[] tc = nextTsCtr();
            return OstrakonSeal.encrypt(pt, pub, suite, ad, tc[0], (int) tc[1]);
        }
    }
}
