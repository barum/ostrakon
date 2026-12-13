// SPDX-License-Identifier: Apache-2.0
package com.ostrakon.claims;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.SecureRandomSpi;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * An independent OstrakonSeal v1 (suites 0x01/0x02) re-derivation from JDK
 * primitives only, sharing no code with the Java port: ML-KEM-1024 from
 * SunJCE (seed-form PKCS#8 import), SHAKE-256 from the SUN provider's
 * SHAKE256 digest (not common/java Keccak), HMAC-SHA3-256 from SunJCE's Mac
 * (not the port's hand-written HMAC), HKDF written from RFC 5869, AEADs from
 * SunJCE. Labels and layout from the whitepaper / Python reference.
 */
final class IndepSeal {
    private IndepSeal() {}

    // frozen v1 wire labels (pre-date both renames; hashed into the envelope)
    static final byte[] SALT_LABEL = ascii("pqcrypt v1 header");
    static final byte[] INFO_K = ascii("pqcrypt v1 aead k");
    static final byte[] INFO_N = ascii("pqcrypt v1 aead n");
    static final byte[] INFO_C = ascii("pqcrypt v1 commit");

    static byte[] ascii(String s) { return s.getBytes(StandardCharsets.US_ASCII); }

    /** PKCS#8 seed form (IETF LAMPS ML-KEM): seed [0] IMPLICIT OCTET STRING (SIZE (64)). */
    static PrivateKey seedKey(byte[] seed) throws Exception {
        byte[] head = {0x30, 0x54, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01,
            0x65, 0x03, 0x04, 0x04, 0x03, 0x04, 0x42, (byte) 0x80, 0x40};
        byte[] der = Arrays.copyOf(head, head.length + 64);
        System.arraycopy(seed, 0, der, head.length, 64);
        return KeyFactory.getInstance("ML-KEM-1024", "SunJCE").generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    static byte[] decaps(PrivateKey k, byte[] ct) throws Exception {
        return KEM.getInstance("ML-KEM-1024", "SunJCE").newDecapsulator(k).decapsulate(ct).getEncoded();
    }

    static byte[] hmac(byte[] key, byte[]... parts) throws Exception {
        Mac m = Mac.getInstance("HmacSHA3-256", "SunJCE");
        m.init(new SecretKeySpec(key, "HmacSHA3-256"));
        for (byte[] p : parts) m.update(p);
        return m.doFinal();
    }

    static byte[] hkdfExpand(byte[] prk, byte[] info, int len) throws Exception {
        byte[] out = new byte[len];
        byte[] t = new byte[0];
        int off = 0;
        for (int i = 1; off < len; i++) {
            t = hmac(prk, t, info, new byte[] {(byte) i});
            int n = Math.min(t.length, len - off);
            System.arraycopy(t, 0, out, off, n);
            off += n;
        }
        return out;
    }

    static byte[] cat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] o = new byte[n];
        int off = 0;
        for (byte[] p : parts) { System.arraycopy(p, 0, o, off, p.length); off += p.length; }
        return o;
    }

    /** Parsed envelope plus the independently derived session values. */
    static final class Opened {
        byte[] header, kemCt, ad, nonceWire, aeadCt, tag, commitWire;
        byte[] ss, kAead, nonce, kCommit, commitCalc, pt;
        int suite;
    }

    static Opened open(byte[] env, byte[] seed) throws Exception {
        Opened o = new Opened();
        o.header = Arrays.copyOf(env, 16);
        o.suite = env[7] & 0xff;
        int kemLen = ((env[10] & 0xff) << 8) | (env[11] & 0xff);
        int adLen = (int) (((env[12] & 0xffL) << 24) | ((env[13] & 0xff) << 16) | ((env[14] & 0xff) << 8) | (env[15] & 0xff));
        int p = 16;
        o.kemCt = Arrays.copyOfRange(env, p, p += kemLen);
        o.ad = Arrays.copyOfRange(env, p, p += adLen);
        o.nonceWire = Arrays.copyOfRange(env, p, p += 12);
        int ctLen = env.length - p - 16 - 32;
        o.aeadCt = Arrays.copyOfRange(env, p, p += ctLen);
        o.tag = Arrays.copyOfRange(env, p, p += 16);
        o.commitWire = Arrays.copyOfRange(env, p, p + 32);
        o.ss = decaps(seedKey(seed), o.kemCt);
        byte[] salt = Arrays.copyOf(Util.jdkShake256_64(cat(SALT_LABEL, o.header)), 32); // SHAKE-256 is an XOF: 32-byte prefix
        byte[] prk = hmac(salt, o.ss);
        o.kAead = hkdfExpand(prk, INFO_K, 32);
        o.nonce = hkdfExpand(prk, INFO_N, 12);
        o.kCommit = hkdfExpand(prk, INFO_C, 32);
        o.commitCalc = hmac(o.kCommit, o.header, o.kemCt, o.ad, o.aeadCt);
        try {
            Cipher c = aead(o.suite, Cipher.DECRYPT_MODE, o.kAead, o.nonceWire);
            c.updateAAD(cat(o.header, o.kemCt, o.ad));
            o.pt = c.doFinal(cat(o.aeadCt, o.tag));
        } catch (javax.crypto.AEADBadTagException e) {
            o.pt = null;
        }
        return o;
    }

    static Cipher aead(int suite, int mode, byte[] key, byte[] nonce) throws Exception {
        Cipher c;
        if (suite == 1) {
            c = Cipher.getInstance("AES/GCM/NoPadding", "SunJCE");
            c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        } else if (suite == 2) {
            c = Cipher.getInstance("ChaCha20-Poly1305", "SunJCE");
            c.init(mode, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
        } else {
            throw new IllegalArgumentException("suite " + suite);
        }
        return c;
    }

    /** Rebuild the whole envelope from (header, KEM output, ad, plaintext) alone. */
    static byte[] rebuild(Opened o) throws Exception {
        Cipher c = aead(o.suite, Cipher.ENCRYPT_MODE, o.kAead, o.nonce);
        c.updateAAD(cat(o.header, o.kemCt, o.ad));
        byte[] ctTag = c.doFinal(o.pt);
        byte[] ct = Arrays.copyOf(ctTag, o.pt.length);
        byte[] commit = hmac(o.kCommit, o.header, o.kemCt, o.ad, ct);
        return cat(o.header, o.kemCt, o.ad, o.nonce, ctTag, commit);
    }

    /** A SecureRandom that serves a fixed byte string (for FIPS 203 Encaps determinism). */
    static SecureRandom fixed(byte[] bytes) {
        return new SecureRandom(new SecureRandomSpi() {
            private static final long serialVersionUID = 1L;
            private int off;

            @Override protected void engineSetSeed(byte[] s) {}

            @Override protected void engineNextBytes(byte[] out) {
                for (int k = 0; k < out.length; k++) out[k] = bytes[(off++) % bytes.length];
            }

            @Override protected byte[] engineGenerateSeed(int n) { byte[] b = new byte[n]; engineNextBytes(b); return b; }
        }, null) {
            private static final long serialVersionUID = 1L;
        };
    }

    static boolean eq(byte[] a, byte[] b) { return MessageDigest.isEqual(a, b); }
}
