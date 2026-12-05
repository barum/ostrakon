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
    // secret; enc is the ML-KEM ciphertext), KDF 0x0002 HKDF-SHA384, AEAD
    // 0x0002 AES-256-GCM. The JDK's HPKE Cipher (JDK 26) accepts only the
    // DHKEM ids, so the schedule is written here, as in the Rust port.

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

    // ---- P-384 point check (public data only) ---------------------------------
    //
    // SEC 1 uncompressed point 0x04 ‖ X ‖ Y with X, Y < p and
    // Y^2 = X^3 - 3X + b (mod p). P-384 has cofactor 1, so every point on the
    // curve is in the prime-order group; the point at infinity has no
    // uncompressed encoding. Used to validate profile 0x02 public keys and
    // epoch bundles; the Java port does not seal or open profile 0x02.

    private static final BigInteger P384_P = new BigInteger(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff", 16);
    private static final BigInteger P384_B = new BigInteger(
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef", 16);

    static boolean validP384Point(byte[] b, int off) {
        if (b.length - off != 97 || b[off] != 0x04) return false;
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(b, off + 1, off + 49));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(b, off + 49, off + 97));
        if (x.compareTo(P384_P) >= 0 || y.compareTo(P384_P) >= 0) return false;
        BigInteger lhs = y.multiply(y).mod(P384_P);
        BigInteger rhs = x.multiply(x).multiply(x).subtract(x.multiply(BigInteger.valueOf(3))).add(P384_B).mod(P384_P);
        return lhs.equals(rhs);
    }
}
