// SPDX-License-Identifier: Apache-2.0

/*
 * OstrakonSeal v2 DRAFT — primitives for the Java port (TSEAL-00096).
 * Package-private: the public surface is OstrakonSealV2.
 *
 * Every JCA object comes from a named, class-checked JDK provider object
 * (OstrakonSeal.sunJce() / OstrakonSeal.sun(), TSEAL-00079), never from
 * whichever provider is registered first:
 *
 *   - SHA-384 / SHA-512            SUN MessageDigest
 *   - HMAC-SHA-384 / HMAC-SHA-512  written here over SUN's SHA-384 / SHA-512
 *   - HKDF (RFC 5869)              written here over that HMAC
 *   - HPKE base mode (RFC 9180)    key schedule written here (KEM 0x0042)
 *   - ML-KEM-1024                  SunJCE KEM (JEP 496)
 *   - AES-256-GCM                  SunJCE Cipher
 *   - ML-DSA-87                    SUN Signature / KeyFactory / KeyPairGenerator (JEP 497)
 *   - P-384 (profile 0x02 only)    SunEC KeyPairGenerator / KeyFactory / KeyAgreement /
 *                                  AlgorithmParameters (TSEAL-00116), beside ML-KEM-1024
 *   - SHA3-256 (KEM 0x0051 combiner) SUN MessageDigest
 *   - SHAKE-256 (0x0051 seed expansion) com.ostrakon.common.Keccak (../../common/java)
 *   - randomness                   OstrakonSeal.osRandom() (NativePRNGNonBlocking / Windows-PRNG)
 *
 * Why HMAC and HKDF are written here instead of taken from SunJCE's Mac and
 * the JDK 25 KDF API (decision TSEAL-00093 named the KDF API): on JDK 27
 * SunJCE's "HmacSHA384" / "HmacSHA512" look their digest up by name alone,
 * and SunJCE's KDF "HKDF-SHA384" looks its Mac up by name alone, so a
 * provider registered ahead of the JDK ones supplies the hash or the whole
 * HMAC inside the key derivation (checked: a fake first-position "Mac
 * HmacSHA384" made SunJCE's HKDF-SHA384 output all zeros). SunJCE's HKDF
 * also refuses a PRK shorter than the hash output ("prk must be at least 64
 * bytes"), and SPEC-v2 sections 7 and 8 expand from the 32-byte file key.
 * The written-out HMAC is the TSEAL-00079 pattern (v1's HMAC-SHA3-256).
 *
 * Not verified constant-time (../../docs/side-channel-disclaimer.md); secret
 * comparisons use MessageDigest.isEqual.
 */
package com.ostrakon.seal;

import java.nio.charset.StandardCharsets;
import java.math.BigInteger;
import java.security.*;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.*;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.*;

final class SealV2Primitives {
    private SealV2Primitives() {}

    static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        int o = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, o, p.length);
            o += p.length;
        }
        return out;
    }

    static byte[] be(long v, int width) {
        byte[] out = new byte[width];
        for (int i = width - 1; i >= 0; i--) {
            out[i] = (byte) v;
            v >>>= 8;
        }
        return out;
    }

    static long readBe(byte[] b, int off, int width) {
        long v = 0;
        for (int i = 0; i < width; i++) v = (v << 8) | (b[off + i] & 0xffL);
        return v;
    }

    /** Constant-time equality for equal-length inputs (lengths are public). */
    static boolean ctEq(byte[] a, byte[] b) {
        return a.length == b.length && MessageDigest.isEqual(a, b);
    }

    static RuntimeException internal(String what, Exception e) {
        return new OstrakonSealV2.SealV2Error(what + ": " + e.getMessage());
    }

    // ---- Hashes (SUN) -------------------------------------------------------

    static MessageDigest digest(String alg) {
        try {
            return MessageDigest.getInstance(alg, OstrakonSeal.sun());
        } catch (NoSuchAlgorithmException e) {
            throw internal(alg + " not available from SUN", e);
        } catch (OstrakonSeal.OstrakonSealError e) {
            throw new OstrakonSealV2.SealV2Error(e.getMessage());
        }
    }

    static byte[] sha384(byte[]... parts) {
        MessageDigest md = digest("SHA-384");
        for (byte[] p : parts) md.update(p);
        return md.digest();
    }

    static byte[] sha512(byte[]... parts) {
        MessageDigest md = digest("SHA-512");
        for (byte[] p : parts) md.update(p);
        return md.digest();
    }

    // ---- HMAC (RFC 2104) over SUN's SHA-384 / SHA-512 -----------------------

    static final String SHA384 = "SHA-384";
    static final String SHA512 = "SHA-512";
    private static final int SHA2_64_BLOCK = 128;   // SHA-384 and SHA-512 block size

    static final class Hmac {
        private final MessageDigest inner, outer;

        Hmac(String hash, byte[] key) {
            inner = digest(hash);
            outer = digest(hash);
            byte[] k = key.length > SHA2_64_BLOCK ? inner.digest(key) : key;
            byte[] ipad = new byte[SHA2_64_BLOCK];
            byte[] opad = new byte[SHA2_64_BLOCK];
            for (int i = 0; i < SHA2_64_BLOCK; i++) {
                byte b = i < k.length ? k[i] : 0;
                ipad[i] = (byte) (b ^ 0x36);
                opad[i] = (byte) (b ^ 0x5c);
            }
            inner.update(ipad);
            outer.update(opad);
            Arrays.fill(ipad, (byte) 0);
            Arrays.fill(opad, (byte) 0);
        }

        Hmac update(byte[] m) {
            inner.update(m);
            return this;
        }

        Hmac update(byte[] m, int off, int len) {
            inner.update(m, off, len);
            return this;
        }

        byte[] doFinal() {
            outer.update(inner.digest());
            return outer.digest();
        }
    }

    static byte[] hmac(String hash, byte[] key, byte[]... parts) {
        Hmac m = new Hmac(hash, key);
        for (byte[] p : parts) m.update(p);
        return m.doFinal();
    }

    // ---- HKDF (RFC 5869) ------------------------------------------------------

    static int hashLen(String hash) {
        return SHA384.equals(hash) ? 48 : 64;
    }

    /** HKDF-Extract; an empty salt is HashLen zero bytes (same HMAC key). */
    static byte[] hkdfExtract(String hash, byte[] salt, byte[] ikm) {
        return hmac(hash, salt.length == 0 ? new byte[hashLen(hash)] : salt, ikm);
    }

    /**
     * HKDF-Expand. Any PRK length is accepted, as HMAC accepts any key: SPEC-v2
     * sections 7 and 8 expand from the 32-byte file key, as
     * c2sp.org/chunked-encryption does.
     */
    static byte[] hkdfExpand(String hash, byte[] prk, byte[] info, int length) {
        int hl = hashLen(hash);
        if (length < 0 || length > 255 * hl) {
            throw new IllegalArgumentException("HKDF-Expand length");
        }
        byte[] out = new byte[length];
        byte[] t = new byte[0];
        int o = 0;
        for (int i = 1; o < length; i++) {
            t = new Hmac(hash, prk).update(t).update(info).update(new byte[] { (byte) i }).doFinal();
            int n = Math.min(t.length, length - o);
            System.arraycopy(t, 0, out, o, n);
            o += n;
        }
        Arrays.fill(t, (byte) 0);
        return out;
    }

    // ---- HPKE base mode, single shot (RFC 9180 + draft-ietf-hpke-pq) ------
    //
    // KEM 0x0042 ML-KEM-1024 (the KEM shared secret is the ML-KEM shared
    // secret; enc is the ML-KEM ciphertext) or KEM 0x0051 MLKEM1024-P384
    // (below), KDF 0x0002 HKDF-SHA384, AEAD 0x0002 AES-256-GCM. The JDK's
    // HPKE Cipher (JDK 26) accepts only the DHKEM ids, so the schedule is
    // written here, as in the Rust port.

    static final int HPKE_NK = 32;
    static final int HPKE_NN = 12;
    private static final byte[] HPKE_V1 = ascii("HPKE-v1");

    static byte[] hpkeSuiteId(int kemId) {
        return concat(ascii("HPKE"), be(kemId, 2), be(0x0002, 2), be(0x0002, 2));
    }

    static byte[] labeledExtract(byte[] suiteId, byte[] salt, String label, byte[] ikm) {
        return hkdfExtract(SHA384, salt, concat(HPKE_V1, suiteId, ascii(label), ikm));
    }

    static byte[] labeledExpand(byte[] suiteId, byte[] prk, String label, byte[] info, int l) {
        return hkdfExpand(SHA384, prk, concat(be(l, 2), HPKE_V1, suiteId, ascii(label), info), l);
    }

    /** KeySchedule(mode_base, shared_secret, info, psk = "", psk_id = ""): {key, base_nonce}. */
    static byte[][] hpkeKeySchedule(int kemId, byte[] sharedSecret, byte[] info) {
        byte[] sid = hpkeSuiteId(kemId);
        byte[] ctx = concat(new byte[] { 0x00 },
            labeledExtract(sid, new byte[0], "psk_id_hash", new byte[0]),
            labeledExtract(sid, new byte[0], "info_hash", info));
        byte[] secret = labeledExtract(sid, sharedSecret, "secret", new byte[0]);
        byte[] key = labeledExpand(sid, secret, "key", ctx, HPKE_NK);
        byte[] nonce = labeledExpand(sid, secret, "base_nonce", ctx, HPKE_NN);
        Arrays.fill(secret, (byte) 0);
        return new byte[][] { key, nonce };
    }

    /**
     * OpenBase at sequence 0 over a decapsulated shared secret; null if the
     * tag fails. v2 stanzas use aad = ""; the Wycheproof HPKE records (unit
     * test) carry an AAD.
     */
    static byte[] hpkeOpenWithSecret(int kemId, byte[] sharedSecret, byte[] info, byte[] aad, byte[] ct) {
        byte[][] kn = hpkeKeySchedule(kemId, sharedSecret, info);
        try {
            return aesGcmDecryptOrNull(kn[0], kn[1], aad, ct);
        } finally {
            Arrays.fill(kn[0], (byte) 0);
        }
    }

    /** SealBase to an ML-KEM-1024 public key: returns enc ‖ ct (1 568 + len(pt) + 16 bytes). */
    static byte[] hpkeSealMlkem1024(byte[] pk, byte[] info, byte[] pt) {
        byte[][] enc = new byte[1][];
        byte[] ss = mlkemEncaps(pk, enc);
        byte[][] kn = hpkeKeySchedule(0x0042, ss, info);
        Arrays.fill(ss, (byte) 0);
        try {
            return concat(enc[0], aesGcmEncrypt(kn[0], kn[1], pt));
        } finally {
            Arrays.fill(kn[0], (byte) 0);
        }
    }

    // ---- ML-KEM-1024 (SunJCE) ------------------------------------------------

    static byte[] mlkemEncaps(byte[] pk, byte[][] ctOut) {
        java.security.PublicKey jpub;
        try {
            jpub = OstrakonSeal.x509ToPublicKey(pk);
        } catch (GeneralSecurityException e) {
            throw new OstrakonSealV2.BadKey("ML-KEM-1024 public key refused: " + e.getMessage());
        }
        try {
            KEM kem = KEM.getInstance("ML-KEM-1024", OstrakonSeal.sunJce());
            // Encapsulation randomness from the OS CSPRNG, named explicitly.
            KEM.Encapsulated out = kem.newEncapsulator(jpub, null, OstrakonSeal.osRandom()).encapsulate();
            ctOut[0] = out.encapsulation();
            return out.key().getEncoded();
        } catch (GeneralSecurityException e) {
            throw internal("ML-KEM encaps", e);
        }
    }

    static KEM.Decapsulator mlkemDecapsulator(java.security.PrivateKey jpriv) {
        try {
            return KEM.getInstance("ML-KEM-1024", OstrakonSeal.sunJce()).newDecapsulator(jpriv);
        } catch (GeneralSecurityException e) {
            throw internal("ML-KEM decapsulator", e);
        }
    }

    // ---- AES-256-GCM (SunJCE) -------------------------------------------------
    //
    // An explicit nonce draws no randomness, but Cipher.init without a
    // SecureRandom would create the JCA default one (first-registered
    // provider), so the OS CSPRNG is passed explicitly, as in v1.

    static final class Gcm {
        private final Cipher c;
        private SecretKeySpec key;   // null after forgetKey()
        private final SecureRandom rnd;

        Gcm(byte[] key) {
            try {
                this.c = Cipher.getInstance("AES/GCM/NoPadding", OstrakonSeal.sunJce());
            } catch (GeneralSecurityException e) {
                throw internal("AES-GCM", e);
            }
            this.key = new SecretKeySpec(key, "AES");
            this.rnd = OstrakonSeal.osRandom();
        }

        byte[] seal(byte[] nonce, byte[] pt, int off, int len) {
            try {
                c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce), rnd);
                return c.doFinal(pt, off, len);
            } catch (GeneralSecurityException e) {
                throw internal("AES-GCM encrypt", e);
            }
        }

        /**
         * Random-access reader close (TSEAL-00106): re-initialise the cipher
         * with a throwaway all-zero key, so its state no longer holds the real
         * key schedule, and drop this object's reference to the real key. The
         * JDK's own copies cannot be guaranteed wiped: SecretKeySpec.destroy()
         * throws DestroyFailedException on current JDKs, and the garbage
         * collector may have copied the key bytes. The object is unusable
         * afterwards.
         */
        void forgetKey() {
            try {
                c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(new byte[32], "AES"),
                    new GCMParameterSpec(128, new byte[12]), rnd);
            } catch (GeneralSecurityException e) {
                // Nothing more can be done; the reference is still dropped.
            }
            key = null;
        }

        /** Null when the tag does not verify. */
        byte[] openOrNull(byte[] nonce, byte[] ct, int off, int len) {
            return openOrNull(nonce, new byte[0], ct, off, len);
        }

        byte[] openOrNull(byte[] nonce, byte[] aad, byte[] ct, int off, int len) {
            try {
                c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, nonce), rnd);
                if (aad.length > 0) c.updateAAD(aad);
                return c.doFinal(ct, off, len);
            } catch (AEADBadTagException e) {
                return null;
            } catch (GeneralSecurityException e) {
                throw internal("AES-GCM decrypt", e);
            }
        }
    }

    static byte[] aesGcmEncrypt(byte[] key, byte[] nonce, byte[] pt) {
        return new Gcm(key).seal(nonce, pt, 0, pt.length);
    }

    static byte[] aesGcmDecryptOrNull(byte[] key, byte[] nonce, byte[] aad, byte[] ct) {
        if (ct.length < 16) return null;
        return new Gcm(key).openOrNull(nonce, aad, ct, 0, ct.length);
    }

    // ---- ML-DSA-87 (SUN) -------------------------------------------------------

    static final int MLDSA87_SEED_LEN = 32;
    static final int MLDSA87_PK_LEN = 2_592;
    static final int MLDSA87_SIG_LEN = 4_627;

    // OneAsymmetricKey { version 0, AlgId id-ml-dsa-87 (2.16.840.1.101.3.4.3.19),
    // privateKey OCTET STRING { [0] IMPLICIT seed (32) } }: the seed-only
    // PKCS#8 of the IETF LAMPS ML-DSA profile. JDK 25+ imports it.
    private static final byte[] MLDSA87_PKCS8_SEED_PREFIX = {
        0x30, 0x34, 0x02, 0x01, 0x00,
        0x30, 0x0b, 0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
        0x04, 0x22, (byte) 0x80, 0x20,
    };
    // SubjectPublicKeyInfo { AlgId id-ml-dsa-87, BIT STRING (2 592 bytes) }.
    private static final byte[] MLDSA87_X509_PREFIX = {
        0x30, (byte) 0x82, 0x0a, 0x32,
        0x30, 0x0b, 0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
        0x03, (byte) 0x82, 0x0a, 0x21, 0x00,
    };

    /** The signing key from the 32-byte FIPS 204 seed, through the seed-only PKCS#8. */
    static java.security.PrivateKey mldsaPrivateFromSeed(byte[] seed) {
        byte[] p8 = concat(MLDSA87_PKCS8_SEED_PREFIX, seed);
        try {
            return KeyFactory.getInstance("ML-DSA-87", OstrakonSeal.sun())
                .generatePrivate(new PKCS8EncodedKeySpec(p8));
        } catch (GeneralSecurityException e) {
            throw internal("ML-DSA-87 seed import", e);
        } finally {
            Arrays.fill(p8, (byte) 0);
        }
    }

    /**
     * The 2 592-byte public key of a seed. The JCA has no "public key from
     * private key" call, so the SUN key-pair generator is run over a one-shot
     * source that serves exactly the 32-byte seed (FIPS 204 KeyGen draws one
     * 32-byte xi) and fails on any further request; the result is checked
     * fail-closed: the source must be fully consumed, and the generated
     * private key must be the PKCS#8 key the seed imports to (or, if the JDK
     * emits another encoding, sign a probe that verifies under the derived
     * public key).
     */
    static byte[] mldsaPublicFromSeed(byte[] seed, java.security.PrivateKey imported) {
        java.security.KeyPair kp;
        OstrakonSeal.OneShotRandom src = new OstrakonSeal.OneShotRandom(seed);
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("ML-DSA-87", OstrakonSeal.sun());
            g.initialize(NamedParameterSpec.ML_DSA_87, src);
            kp = g.generateKeyPair();
        } catch (GeneralSecurityException | IllegalStateException e) {
            throw new OstrakonSealV2.SealV2Error("ML-DSA-87 keygen from seed: " + e.getMessage());
        } finally {
            src.wipe();
        }
        if (!src.fullyConsumed()) {
            throw new OstrakonSealV2.SealV2Error("ML-DSA-87 keygen did not consume the 32-byte seed");
        }
        byte[] pk = mldsaRawPublic(kp.getPublic());
        byte[] genEnc = kp.getPrivate().getEncoded();
        byte[] impEnc = imported.getEncoded();
        boolean same = genEnc != null && impEnc != null && MessageDigest.isEqual(genEnc, impEnc);
        if (genEnc != null) Arrays.fill(genEnc, (byte) 0);
        if (impEnc != null) Arrays.fill(impEnc, (byte) 0);
        if (!same) {
            byte[] probe = ascii("ostrakon-seal v2 java seed check");
            if (!mldsaVerify(mldsaPublic(pk), probe, mldsaSign(imported, probe))) {
                throw new OstrakonSealV2.SealV2Error("ML-DSA-87 keygen did not honour the seed");
            }
        }
        return pk;
    }

    static byte[] mldsaRawPublic(java.security.PublicKey pub) {
        byte[] enc = pub.getEncoded();
        if (enc == null || enc.length != MLDSA87_X509_PREFIX.length + MLDSA87_PK_LEN
                || !Arrays.equals(enc, 0, MLDSA87_X509_PREFIX.length, MLDSA87_X509_PREFIX, 0, MLDSA87_X509_PREFIX.length)) {
            throw new OstrakonSealV2.SealV2Error("unexpected ML-DSA-87 X.509 encoding");
        }
        return Arrays.copyOfRange(enc, MLDSA87_X509_PREFIX.length, enc.length);
    }

    /** Import a raw 2 592-byte public key; BadKey if the provider refuses it. */
    static java.security.PublicKey mldsaPublic(byte[] raw) {
        if (raw.length != MLDSA87_PK_LEN) {
            throw new OstrakonSealV2.BadKey("ML-DSA-87 public key must be " + MLDSA87_PK_LEN + " bytes, got " + raw.length);
        }
        try {
            return KeyFactory.getInstance("ML-DSA-87", OstrakonSeal.sun())
                .generatePublic(new X509EncodedKeySpec(concat(MLDSA87_X509_PREFIX, raw)));
        } catch (InvalidKeySpecException e) {
            throw new OstrakonSealV2.BadKey("invalid ML-DSA-87 public key: " + e.getMessage());
        } catch (GeneralSecurityException e) {
            throw internal("ML-DSA-87 KeyFactory", e);
        }
    }

    /** Pure ML-DSA-87, hedged (randomness from the OS CSPRNG), empty context string. */
    static byte[] mldsaSign(java.security.PrivateKey sk, byte[] msg) {
        try {
            Signature s = Signature.getInstance("ML-DSA-87", OstrakonSeal.sun());
            s.initSign(sk, OstrakonSeal.osRandom());
            s.update(msg);
            byte[] sig = s.sign();
            if (sig.length != MLDSA87_SIG_LEN) {
                throw new OstrakonSealV2.SealV2Error("ML-DSA-87 signature of " + sig.length + " bytes");
            }
            return sig;
        } catch (GeneralSecurityException e) {
            throw internal("ML-DSA-87 sign", e);
        }
    }

    static boolean mldsaVerify(java.security.PublicKey pk, byte[] msg, byte[] sig) {
        if (sig.length != MLDSA87_SIG_LEN) return false;
        try {
            Signature s = Signature.getInstance("ML-DSA-87", OstrakonSeal.sun());
            s.initVerify(pk);
            s.update(msg);
            return s.verify(sig);
        } catch (SignatureException e) {
            return false;
        } catch (GeneralSecurityException e) {
            throw internal("ML-DSA-87 verify", e);
        }
    }

    // ---- P-384 and HPKE KEM 0x0051 MLKEM1024-P384 (profile 0x02, TSEAL-00116) --
    //
    // draft-ietf-hpke-pq-05 hybrid KEM, as Go's crypto/hpke (pq.go), the
    // Python reference and the Rust port implement it:
    //   seed (Nsk = 32) -> SHAKE-256(seed) stream: the first 64 bytes are the
    //     ML-KEM-1024 seed d || z; then 48-byte big-endian P-384 scalar
    //     candidates are read until one is in [1, n - 1] (zero and values
    //     >= n are skipped, never reduced). This keep-reading rule is Go's,
    //     not the draft's: the draft fixes the SHAKE-256 output at 112 bytes
    //     (one candidate) and its RandomScalar FAILS when that candidate is
    //     rejected. The two differ only for seeds whose first candidate is
    //     rejected (probability about 2^-190); this port follows Go so its
    //     keys match every other port's;
    //   pk  = ek_PQ (1 568) || SEC 1 uncompressed P-384 point (97)  (Npk  1 665)
    //   enc = ct_PQ (1 568) || ephemeral uncompressed point (97)    (Nenc 1 665)
    //   ss  = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384"),
    //     ss_T the 48-byte x-coordinate of the P-384 shared point.
    //
    // Every P-384 operation on a secret runs inside the JDK's SunEC provider,
    // obtained like SunJCE and SUN (named provider object, class and module
    // checked; TSEAL-00079): key generation, the public key of a private
    // scalar, and key agreement ("ECDH"). The JCA has no "public key from a
    // private scalar" call, so the seed's scalar d is turned into a key pair
    // by running SunEC's own key-pair generator over a one-shot source that
    // serves exactly the 56 bytes its "extra random bits" scalar generation
    // (FIPS 186-5 A.2.1) draws: d in little-endian order followed by 8 zero
    // bytes, which SunEC reads as the little-endian integer d and reduces
    // modulo n to d itself (d < n). SunEC then computes d * G with its own
    // scalar multiplication. No P-384 arithmetic on a secret is written
    // here. The result is checked fail-closed on every call: the source must
    // be consumed exactly, and the generated private key's S must equal d
    // (compared with MessageDigest.isEqual); a known-answer self-check
    // (d = 1 gives G, d = n - 1 gives -G) runs once before first use. A JDK
    // whose generator draws differently fails these checks and is refused
    // rather than producing a wrong key.
    //
    // Residual (like SunJCE's ML-KEM digest lookups, TSEAL-00079): SunEC
    // resolves curve names internally through AlgorithmParameters
    // .getInstance("EC") by name alone, so a provider registered ahead of the
    // JDK's is asked for the curve parameters. Every key SunEC returns is
    // therefore checked to lie on P-384 exactly (onP384), against parameters
    // obtained from the named SunEC provider object and compared with the
    // constants here (p384Params).
    //
    // The BigInteger code in this section touches PUBLIC data only (point
    // validation and encoding); the one exception is the BigInteger that
    // SunEC's ECPrivateKey.getS() itself returns, converted to bytes for the
    // fail-closed comparison above.
    //
    // Wiping: the seed, the SHAKE-256 output, d and every shared secret are
    // byte arrays wiped here. SunEC keeps its own copies of d (the key's
    // internal arrays, its PKCS#8 encoding, the BigInteger cached by
    // getS(), and the 56-byte seedArr in ECKeyPairGenerator
    // .generatePrivateScalar, a little-endian copy of d that SunEC never
    // zeroes); its EC private keys do not support destroy(), so those copies
    // live until garbage collection and cannot be guaranteed wiped.

    static final int P384_SCALAR_LEN = 48;
    static final int P384_SS_LEN = 48;
    static final int MLKEM1024_P384_SEED_LEN = 32;
    private static final int SUNEC_SEED_LEN = 56;            // (384 + 64) / 8
    private static final int MLKEM_SEED_LEN = 64;
    private static final int MLKEM_EK_LEN = 1_568;
    private static final int PT_LEN = 97;                    // SEC 1 uncompressed P-384 point
    static final int KEM_ID_MLKEM1024_P384 = 0x0051;
    private static final byte[] HYBRID_KEM_LABEL = ascii("MLKEM1024-P384");   // draft-ietf-hpke-pq combiner label

    private static final BigInteger P384_P = new BigInteger(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff", 16);
    private static final BigInteger P384_B = new BigInteger(
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef", 16);
    private static final BigInteger P384_GX = new BigInteger(
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7", 16);
    private static final BigInteger P384_GY = new BigInteger(
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f", 16);
    // The group order n, big-endian, for the constant-time range check of a scalar candidate.
    private static final byte[] P384_N = java.util.HexFormat.of().parseHex(
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");

    /** SunEC, the JDK's EC provider (in java.base since JDK 22), class- and module-checked. */
    static Provider sunEc() {
        Provider p = Security.getProvider("SunEC");
        if (p == null || !p.getClass().getName().equals("sun.security.ec.SunEC")
                || p.getClass().getModule() == null || !"java.base".equals(p.getClass().getModule().getName())) {
            throw new OstrakonSealV2.SealV2Error("JDK provider SunEC (sun.security.ec.SunEC) is not installed; "
                + "refusing to use another provider");
        }
        return p;
    }

    private static volatile ECParameterSpec curveParams;

    /** The P-384 domain parameters as SunEC names them, checked against the constants here. */
    static ECParameterSpec p384Params() {
        ECParameterSpec c = curveParams;
        if (c != null) return c;
        try {
            AlgorithmParameters ap = AlgorithmParameters.getInstance("EC", sunEc());
            ap.init(new ECGenParameterSpec("secp384r1"));
            c = ap.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException e) {
            throw internal("P-384 parameters from SunEC", e);
        }
        // Every domain parameter against the constants here (SEC 2 / FIPS 186-5),
        // the generator included: the d = 1 self-check compares with this G.
        if (!c.getOrder().equals(new BigInteger(1, P384_N)) || c.getCofactor() != 1
                || !(c.getCurve().getField() instanceof ECFieldFp f) || !f.getP().equals(P384_P)
                || !c.getCurve().getA().equals(P384_P.subtract(BigInteger.valueOf(3)))
                || !c.getCurve().getB().equals(P384_B)
                || !c.getGenerator().getAffineX().equals(P384_GX) || !c.getGenerator().getAffineY().equals(P384_GY)) {
            throw new OstrakonSealV2.SealV2Error("SunEC secp384r1 parameters are not P-384");
        }
        curveParams = c;
        return c;
    }

    /**
     * Fail closed unless a key SunEC returned is on P-384 exactly (field,
     * coefficients, generator, order, cofactor). SunEC resolves curve names
     * internally through AlgorithmParameters.getInstance("EC") by name alone
     * (sun.security.util.ECUtil), the EC counterpart of the documented
     * ML-KEM residual of TSEAL-00079, so every key it hands back is checked.
     */
    private static <K extends java.security.Key> K onP384(K key) {
        ECParameterSpec want = p384Params();
        ECParameterSpec got = key instanceof java.security.interfaces.ECKey ek ? ek.getParams() : null;
        if (got == null || !got.getCurve().equals(want.getCurve()) || !got.getGenerator().equals(want.getGenerator())
                || !got.getOrder().equals(want.getOrder()) || got.getCofactor() != want.getCofactor()) {
            throw new OstrakonSealV2.SealV2Error("SunEC returned a key that is not on P-384");
        }
        return key;
    }

    /**
     * SEC 1 uncompressed point 0x04 ‖ X ‖ Y with X, Y < p and
     * Y^2 = X^3 - 3X + b (mod p), read from {@code b[off..]} (exactly 97
     * bytes). P-384 has cofactor 1, so every point on the curve is in the
     * prime-order group; the point at infinity has no uncompressed encoding.
     * Public data only (recipient keys and the P-384 half of HPKE_ENC).
     */
    static boolean validP384Point(byte[] b, int off) {
        if (b.length - off != PT_LEN || b[off] != 0x04) return false;
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(b, off + 1, off + 49));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(b, off + 49, off + 97));
        if (x.compareTo(P384_P) >= 0 || y.compareTo(P384_P) >= 0) return false;
        BigInteger lhs = y.multiply(y).mod(P384_P);
        BigInteger rhs = x.multiply(x).multiply(x).subtract(x.multiply(BigInteger.valueOf(3))).add(P384_B).mod(P384_P);
        return lhs.equals(rhs);
    }

    /** A SunEC public key for a valid uncompressed point at {@code b[off..]}; null if the point is invalid. */
    static java.security.PublicKey p384PublicKey(byte[] b, int off) {
        if (!validP384Point(b, off)) return null;
        ECPoint w = new ECPoint(new BigInteger(1, Arrays.copyOfRange(b, off + 1, off + 49)),
            new BigInteger(1, Arrays.copyOfRange(b, off + 49, off + 97)));
        try {
            return onP384(KeyFactory.getInstance("EC", sunEc()).generatePublic(new ECPublicKeySpec(w, p384Params())));
        } catch (InvalidKeySpecException e) {
            return null;
        } catch (GeneralSecurityException e) {
            throw internal("P-384 KeyFactory", e);
        }
    }

    private static byte[] fixed48(BigInteger v) {
        byte[] raw = v.toByteArray();
        boolean fits = v.signum() >= 0
            && (raw.length <= P384_SCALAR_LEN || (raw.length == P384_SCALAR_LEN + 1 && raw[0] == 0));
        byte[] out = new byte[P384_SCALAR_LEN];
        int n = Math.min(raw.length, P384_SCALAR_LEN);
        System.arraycopy(raw, raw.length - n, out, P384_SCALAR_LEN - n, n);
        Arrays.fill(raw, (byte) 0);
        if (!fits) throw new OstrakonSealV2.SealV2Error("P-384 value out of range");
        return out;
    }

    /** SEC 1 uncompressed encoding of a P-384 public key (public data). */
    static byte[] p384Encode(java.security.PublicKey pub) {
        if (!(pub instanceof ECPublicKey ek) || !ek.getParams().getOrder().equals(p384Params().getOrder())) {
            throw new OstrakonSealV2.SealV2Error("not a P-384 public key");
        }
        ECPoint w = ek.getW();
        if (ECPoint.POINT_INFINITY.equals(w)) throw new OstrakonSealV2.SealV2Error("P-384 public key is the point at infinity");
        return concat(new byte[] { 0x04 }, fixed48(w.getAffineX()), fixed48(w.getAffineY()));
    }

    /**
     * Whether the 48-byte big-endian candidate at {@code k[off..]} is a valid
     * P-384 private scalar, 1 <= k < n, without a data-dependent branch or
     * early exit over the secret bytes (the caller branches on the result,
     * as every implementation of this rejection rule does).
     */
    static boolean p384ScalarInRange(byte[] k, int off) {
        int borrow = 0, any = 0;
        for (int i = P384_SCALAR_LEN - 1; i >= 0; i--) {
            int d = (k[off + i] & 0xff) - (P384_N[i] & 0xff) - borrow;
            borrow = (d >>> 31) & 1;
            any |= k[off + i] & 0xff;
        }
        int nonZero = 1 ^ (((any - 1) >>> 31) & 1);
        return (borrow & nonZero) == 1;
    }

    /**
     * Expand a 32-byte MLKEM1024-P384 seed into {ML-KEM-1024 seed d || z
     * (64 bytes), P-384 scalar (48 bytes)}. The caller wipes both.
     */
    static byte[][] mlkem1024P384Expand(byte[] seed) {
        if (seed.length != MLKEM1024_P384_SEED_LEN) throw new IllegalArgumentException("seed length");
        for (int n = 4; n <= 1 << 12; n *= 4) {
            byte[] s = com.ostrakon.common.Keccak.shake256(seed, MLKEM_SEED_LEN + P384_SCALAR_LEN * n);
            try {
                for (int k = 0; k < n; k++) {
                    int off = MLKEM_SEED_LEN + P384_SCALAR_LEN * k;
                    if (p384ScalarInRange(s, off)) {
                        return new byte[][] { Arrays.copyOf(s, MLKEM_SEED_LEN),
                            Arrays.copyOfRange(s, off, off + P384_SCALAR_LEN) };
                    }
                }
            } finally {
                Arrays.fill(s, (byte) 0);
            }
        }
        // Each candidate is refused with probability below 2^-190. (The
        // draft would already fail after the first one; Go keeps reading.)
        throw new OstrakonSealV2.SealV2Error("no valid P-384 scalar in the seed's SHAKE-256 stream");
    }

    /** The SunEC key pair of the scalar d (48 bytes big-endian, 1 <= d < n). See the section comment. */
    static java.security.KeyPair p384KeyPairFromScalar(byte[] d) {
        P384SelfCheck.require();
        return p384KeyPairFromScalarChecked(d);
    }

    private static java.security.KeyPair p384KeyPairFromScalarChecked(byte[] d) {
        if (d.length != P384_SCALAR_LEN || !p384ScalarInRange(d, 0)) {
            throw new IllegalArgumentException("P-384 scalar outside [1, n - 1]");
        }
        byte[] le = new byte[SUNEC_SEED_LEN];
        for (int i = 0; i < P384_SCALAR_LEN; i++) le[i] = d[P384_SCALAR_LEN - 1 - i];
        OstrakonSeal.OneShotRandom src = new OstrakonSeal.OneShotRandom(le);
        Arrays.fill(le, (byte) 0);
        java.security.KeyPair kp;
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC", sunEc());
            g.initialize(new ECGenParameterSpec("secp384r1"), src);
            kp = g.generateKeyPair();
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new OstrakonSealV2.SealV2Error("P-384 key from scalar (SunEC): " + e.getMessage());
        } finally {
            src.wipe();
        }
        if (!src.fullyConsumed()) {
            throw new OstrakonSealV2.SealV2Error("SunEC P-384 key generation did not draw exactly 56 bytes");
        }
        if (!(kp.getPrivate() instanceof ECPrivateKey sk) || !(kp.getPublic() instanceof ECPublicKey)) {
            throw new OstrakonSealV2.SealV2Error("SunEC returned a key pair that is not EC");
        }
        onP384(kp.getPrivate());
        onP384(kp.getPublic());
        byte[] got = fixed48(sk.getS());
        boolean same = MessageDigest.isEqual(got, d);
        Arrays.fill(got, (byte) 0);
        if (!same) throw new OstrakonSealV2.SealV2Error("SunEC P-384 key generation did not honour the scalar");
        return kp;
    }

    /**
     * Known-answer check of the scalar-to-key path, run once before first
     * use: d = 1 must give the generator G and d = n - 1 must give -G
     * (public values). Failure refuses every profile-0x02 key derivation.
     */
    static final class P384SelfCheck {
        private static volatile boolean passed;

        static void require() {
            if (passed) return;
            synchronized (P384SelfCheck.class) {
                if (passed) return;
                ECPoint g = p384Params().getGenerator();
                byte[] one = new byte[P384_SCALAR_LEN];
                one[P384_SCALAR_LEN - 1] = 1;
                byte[] nm1 = P384_N.clone();
                nm1[P384_SCALAR_LEN - 1] -= 1;   // n is odd: no borrow
                ECPoint w1 = ((ECPublicKey) p384KeyPairFromScalarChecked(one).getPublic()).getW();
                ECPoint w2 = ((ECPublicKey) p384KeyPairFromScalarChecked(nm1).getPublic()).getW();
                if (!w1.equals(g) || !w2.getAffineX().equals(g.getAffineX())
                        || !w2.getAffineY().equals(P384_P.subtract(g.getAffineY()))) {
                    throw new OstrakonSealV2.SealV2Error("SunEC P-384 scalar-to-key self-check failed");
                }
                passed = true;
            }
        }
    }

    /** A fresh P-384 key pair from SunEC, randomness from the OS CSPRNG (the HPKE ephemeral). */
    static java.security.KeyPair p384Generate() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC", sunEc());
            g.initialize(new ECGenParameterSpec("secp384r1"), OstrakonSeal.osRandom());
            java.security.KeyPair kp = g.generateKeyPair();
            onP384(kp.getPrivate());
            onP384(kp.getPublic());
            return kp;
        } catch (GeneralSecurityException e) {
            throw internal("P-384 key generation", e);
        }
    }

    /** P-384 key agreement in SunEC: the 48-byte x-coordinate of sk * peer. Throws on any failure. */
    static byte[] p384Agree(java.security.PrivateKey sk, java.security.PublicKey peer) throws GeneralSecurityException {
        KeyAgreement ka = KeyAgreement.getInstance("ECDH", sunEc());
        ka.init(sk, OstrakonSeal.osRandom());
        ka.doPhase(peer, true);
        byte[] z = ka.generateSecret();
        if (z.length != P384_SS_LEN) {
            Arrays.fill(z, (byte) 0);
            throw new GeneralSecurityException("P-384 shared secret of unexpected length");
        }
        return z;
    }

    /** draft-ietf-hpke-pq combiner: SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ "MLKEM1024-P384"). */
    static byte[] mlkem1024P384Combine(byte[] ssPq, byte[] ssT, byte[] ctT, byte[] ekT) {
        MessageDigest md = digest("SHA3-256");
        md.update(ssPq);
        md.update(ssT);
        md.update(ctT);
        md.update(ekT);
        md.update(HYBRID_KEM_LABEL);
        return md.digest();
    }

    /**
     * SealBase to an MLKEM1024-P384 public key (1 665 bytes, validated by
     * the caller): returns enc ‖ ct (1 665 + len(pt) + 16 bytes). A fresh
     * ML-KEM-1024 encapsulation and a fresh P-384 ephemeral, both from the OS
     * CSPRNG.
     */
    static byte[] hpkeSealMlkem1024P384(byte[] pk, byte[] info, byte[] pt) {
        byte[] ekT = Arrays.copyOfRange(pk, MLKEM_EK_LEN, pk.length);
        java.security.PublicKey peer = p384PublicKey(ekT, 0);
        if (peer == null) throw new OstrakonSealV2.BadKey("invalid profile 0x02 public key: P-384 point");
        java.security.KeyPair eph = p384Generate();
        byte[] ssT;
        try {
            ssT = p384Agree(eph.getPrivate(), peer);
        } catch (GeneralSecurityException e) {
            throw new OstrakonSealV2.BadKey("P-384 key agreement refused the recipient key: " + e.getMessage());
        }
        byte[] ctT = p384Encode(eph.getPublic());
        byte[][] ctPq = new byte[1][];
        byte[] ssPq = mlkemEncaps(Arrays.copyOf(pk, MLKEM_EK_LEN), ctPq);
        byte[] ss = mlkem1024P384Combine(ssPq, ssT, ctT, ekT);
        Arrays.fill(ssPq, (byte) 0);
        Arrays.fill(ssT, (byte) 0);
        byte[][] kn = hpkeKeySchedule(KEM_ID_MLKEM1024_P384, ss, info);
        Arrays.fill(ss, (byte) 0);
        try {
            return concat(ctPq[0], ctT, aesGcmEncrypt(kn[0], kn[1], pt));
        } finally {
            Arrays.fill(kn[0], (byte) 0);
        }
    }
}
