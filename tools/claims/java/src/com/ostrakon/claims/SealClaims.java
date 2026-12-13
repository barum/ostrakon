// SPDX-License-Identifier: Apache-2.0
package com.ostrakon.claims;

import static com.ostrakon.claims.Util.check;
import static com.ostrakon.claims.Util.hex;
import static com.ostrakon.claims.Util.str;

import com.ostrakon.id.StandardGenerator;
import com.ostrakon.seal.OstrakonSeal;
import com.ostrakon.seal.OstrakonSeal.KeyPair;
import com.ostrakon.seal.SealHooks;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** OstrakonSeal v1 claims (Java port: suites 0x01/0x02 only; 0x06 is UNKNOWN_SUITE by design). */
final class SealClaims {
    private SealClaims() {}

    static final String V = "ostrakon-seal/conformance/vectors/";
    static final byte S1 = OstrakonSeal.SUITE_MLKEM1024_AESGCM, S2 = OstrakonSeal.SUITE_MLKEM1024_CHACHA;

    static KeyPair key(byte[] seed, byte suite) { return OstrakonSeal.importKeypair(seed, null, suite); }

    static KeyPair fresh(byte suite) { return OstrakonSeal.generateKeypair(suite); }

    static String errClass(Runnable r) {
        try {
            r.run();
            return "ok";
        } catch (RuntimeException e) {
            return e.getClass().getSimpleName();
        }
    }

    static String errFull(Runnable r) {
        try {
            r.run();
            return "ok";
        } catch (RuntimeException e) {
            return e.getClass().getName() + ": " + e.getMessage();
        }
    }

    /** Every positive decrypt record of decrypt.json and ad_binding.json. */
    static List<Map<String, Object>> positives() throws Exception {
        List<Map<String, Object>> out = new ArrayList<>();
        for (String f : new String[] {"decrypt.json", "ad_binding.json"}) {
            for (Map<String, Object> r : Util.vectors(V + f)) if ("decrypt".equals(r.get("op"))) out.add(r);
        }
        return out;
    }

    static byte suiteOf(byte[] env) { return env[7]; }

    static R layout() {
        int n = 0;
        for (byte suite : new byte[] {S1, S2}) {
            KeyPair kp = fresh(suite);
            for (int pt : new int[] {0, 1, 1024}) {
                for (int ad : new int[] {0, 41, 65_536}) {
                    byte[] env = OstrakonSeal.encrypt(Util.rand(pt), kp.pub, suite, Util.rand(ad));
                    int kemLen = ((env[10] & 0xff) << 8) | (env[11] & 0xff);
                    long adLen = ((env[12] & 0xffL) << 24) | ((env[13] & 0xff) << 16) | ((env[14] & 0xff) << 8) | (env[15] & 0xff);
                    check(env[6] == 4 && env[7] == suite && kemLen == 1568 && adLen == ad, "header fields");
                    check(env.length == 16 + kemLen + adLen + 12 + pt + 16 + 32, "total length");
                    check(env.length - pt - ad == 1644, "fixed overhead");
                    n++;
                }
            }
        }
        return R.confirmed(n + " envelopes (suites 0x01, 0x02; pt 0/1/1024 B; AD 0/41/65536 B): total = 16 + 1568 + AD + 12 + pt + 16 + 32, "
            + "fixed overhead 1644 B, byte 6 = 0x04", "Suite 0x06 (+32 B, KEM_CT_LEN 1600) is not implemented in Java and was not measured here.");
    }

    static R independentDerivation() throws Exception {
        int n = 0;
        for (Map<String, Object> r : positives()) {
            byte[] env = Util.hex(str(r, "envelope_hex"));
            IndepSeal.Opened o = IndepSeal.open(env, Util.hex(str(r, "private_key_seed_hex")));
            check(o.pt != null && hex(o.pt).equals(str(r, "expected_plaintext_hex")), "plaintext " + r.get("name"));
            check(IndepSeal.eq(o.nonce, o.nonceWire) && IndepSeal.eq(o.commitCalc, o.commitWire), "nonce/commit " + r.get("name"));
            check(hex(o.ad).equals(str(r, "expected_ad_hex")), "ad");
            n++;
        }
        return R.confirmed(n + "/" + n + " decrypt.json + ad_binding.json records (suites 0x01 and 0x02) opened from JDK primitives alone "
            + "(SunJCE ML-KEM-1024 seed-form import, SUN SHAKE256, SunJCE HmacSHA3-256 + RFC 5869 HKDF, SunJCE AES-256-GCM / ChaCha20-Poly1305): "
            + "plaintext, nonce and commitment reproduced", "Hybrid 0x06 is out of scope for Java.");
    }

    static R suiteSweep() throws Exception {
        Map<String, Object> r = Util.vectors(V + "decrypt.json").get(0);
        byte[] env = Util.hex(str(r, "envelope_hex"));
        byte[] seed = Util.hex(str(r, "private_key_seed_hex"));
        check(env[7] == S1, "base suite 0x01");
        KeyPair k1 = key(seed, S1), k2 = key(seed, S2);
        Set<Integer> peekOk = new HashSet<>(), decrypted = new HashSet<>();
        int unknown = 0;
        Map<Integer, String> other = new LinkedHashMap<>();
        for (int v = 0; v < 256; v++) {
            byte[] e = env.clone();
            e[7] = (byte) v;
            String p = errClass(() -> OstrakonSeal.peekHeader(e));
            if (p.equals("ok")) peekOk.add(v);
            String d1 = errClass(() -> OstrakonSeal.decrypt(e, k1.priv, new byte[0]));
            String d2 = errClass(() -> OstrakonSeal.decrypt(e, k2.priv, new byte[0]));
            if (d1.equals("ok") || d2.equals("ok")) decrypted.add(v);
            if (p.equals("UnknownSuite") && d1.equals("UnknownSuite") && d2.equals("UnknownSuite")) unknown++;
            else other.put(v, "peek " + p + ", key0x01 " + d1 + ", key0x02 " + d2);
        }
        check(peekOk.equals(Set.of(1, 2)) && decrypted.equals(Set.of(1)) && unknown == 254, "sweep " + other);
        return R.confirmed("byte 7 over 256 values: peek_header accepts {0x01, 0x02}; 254 values (0x06 included) UnknownSuite at peek and decrypt; "
            + "only the envelope's own suite decrypts (" + other + ")", "");
    }

    static R variantSweep() throws Exception {
        Map<String, Object> r = Util.vectors(V + "decrypt.json").get(0);
        byte[] env = Util.hex(str(r, "envelope_hex"));
        KeyPair k = key(Util.hex(str(r, "private_key_seed_hex")), suiteOf(env));
        Set<Integer> acc = new HashSet<>();
        int unknown = 0;
        for (int v = 0; v < 256; v++) {
            byte[] e = env.clone();
            e[6] = (byte) v;
            String p = errClass(() -> OstrakonSeal.peekHeader(e));
            String a = errClass(() -> OstrakonSeal.peekAd(e));
            String d = errClass(() -> OstrakonSeal.decrypt(e, k.priv, new byte[0]));
            boolean val = OstrakonSeal.validate(e);
            if (p.equals("ok") && a.equals("ok") && d.equals("ok") && val) acc.add(v);
            else if (p.equals("UnknownVariant") && a.equals("UnknownVariant") && d.equals("UnknownVariant") && !val) unknown++;
        }
        check(acc.equals(Set.of(4)) && unknown == 255, "variant sweep " + acc + " " + unknown);
        return R.confirmed("byte 6 over 256 values through peek_header, peek_ad, validate and decrypt: only 0x04 accepted; 255 values "
            + "(0x06, the v2 draft byte, included) UnknownVariant / validate false", "");
    }

    static R suiteRewrite() throws Exception {
        Map<String, Object> r = Util.vectors(V + "decrypt.json").get(1);
        byte[] env = Util.hex(str(r, "envelope_hex"));
        byte[] seed = Util.hex(str(r, "private_key_seed_hex"));
        KeyPair k1 = key(seed, S1), k2 = key(seed, S2);
        List<String> res = new ArrayList<>();
        byte[] e2 = env.clone();
        e2[7] = S2;
        res.add("0x01->0x02 key0x01 " + errClass(() -> OstrakonSeal.decrypt(e2, k1.priv, new byte[0])));
        res.add("0x01->0x02 key0x02 " + errClass(() -> OstrakonSeal.decrypt(e2, k2.priv, new byte[0])));
        byte[] e6 = env.clone();
        e6[7] = 6;
        res.add("0x01->0x06 " + errClass(() -> OstrakonSeal.decrypt(e6, k1.priv, new byte[0])));
        Map<String, Object> h = Util.vectors(V + "hybrid_decrypt.json").get(1);
        byte[] he = Util.hex(str(h, "envelope_hex"));
        byte[] hseed = Arrays.copyOf(Util.hex(str(h, "private_key_seed_hex")), 64);
        he[7] = S1;
        KeyPair hk = key(hseed, S1);
        res.add("hybrid 0x06->0x01 " + errClass(() -> OstrakonSeal.decrypt(he, hk.priv, new byte[0])));
        res.add("suite/key mismatch " + errClass(() -> OstrakonSeal.decrypt(env, k2.priv, new byte[0])));
        for (String s : res) check(!s.endsWith(" ok"), "never decrypts: " + s);
        check(res.get(4).endsWith("BadKey"), "mismatch BadKey");
        return R.confirmed(String.join("; ", res), "");
    }

    static R commitment() throws Exception {
        int a = 0, flips = 0, unrelated = 0;
        KeyPair other1 = fresh(S1), other2 = fresh(S2);
        for (Map<String, Object> r : positives()) {
            byte[] env = Util.hex(str(r, "envelope_hex"));
            IndepSeal.Opened o = IndepSeal.open(env, Util.hex(str(r, "private_key_seed_hex")));
            check(IndepSeal.eq(o.commitCalc, o.commitWire), "commit recomputed");
            a++;
            KeyPair k = key(Util.hex(str(r, "private_key_seed_hex")), suiteOf(env));
            byte[] ad = Util.hex(str(r, "expected_ad_hex"));
            for (int i = 0; i < 32; i++) {
                byte[] e = env.clone();
                e[e.length - 32 + i] ^= 0x01;
                check(errClass(() -> OstrakonSeal.decrypt(e, k.priv, ad)).equals("DecryptionError"), "flip commit");
                flips++;
            }
            KeyPair u = suiteOf(env) == S1 ? other1 : other2;
            check(errClass(() -> OstrakonSeal.decrypt(env, u.priv, ad)).equals("DecryptionError"), "unrelated key");
            unrelated++;
        }
        int d = 0;
        for (Map<String, Object> r : Util.vectors(V + "commitment.json")) {
            byte[][] in = {Util.hex(str(r, "header_hex")), Util.hex(str(r, "kem_ct_hex")), Util.hex(str(r, "ad_hex")), Util.hex(str(r, "aead_ct_hex"))};
            byte[] k = Util.hex(str(r, "k_commit_hex"));
            String want = str(r, "expected_commit_hex");
            check(hex(IndepSeal.hmac(k, in)).equals(want) && hex(SealHooks.utcCommit(k, in[0], in[1], in[2], in[3])).equals(want), "commitment.json");
            d++;
        }
        return R.confirmed("(a) COMMIT recomputed with SunJCE HmacSHA3-256 for " + a + " records; (b) " + flips + " single-byte COMMIT flips -> DecryptionError; "
            + "(c) " + unrelated + " envelopes under an unrelated same-suite key -> DecryptionError; (d) " + d + " commitment.json records match (JDK HMAC and port)",
            "The key-commitment property itself (no envelope opens under two keys) is a cryptographic argument; a key-multi-collision attack is out of scope.");
    }

    static R deterministicNonce() throws Exception {
        int n = 0;
        for (Map<String, Object> r : positives()) {
            IndepSeal.Opened o = IndepSeal.open(Util.hex(str(r, "envelope_hex")), Util.hex(str(r, "private_key_seed_hex")));
            check(IndepSeal.eq(o.nonce, o.nonceWire), "nonce");
            n++;
        }
        int rebuilt = rebuildEncryptVectors();
        String det = encapsDeterminism();
        return R.confirmed("NONCE == HKDF-Expand(PRK, 'pqcrypt v1 aead n', 12) for " + n + " records; " + rebuilt
            + " envelopes sealed by the Java port from encrypt.json inputs rebuilt byte for byte from (header, KEM ciphertext, shared secret, AD, "
            + "plaintext) alone; " + det,
            "Java has no encapsulation-randomness seam (its OS source is pinned to SUN NativePRNGNonBlocking), so the vector-replay half was done "
            + "by rebuilding: everything after the KEM is a deterministic function of the KEM output.");
    }

    static int rebuildEncryptVectors() throws Exception {
        int rebuilt = 0;
        for (Map<String, Object> r : Util.vectors(V + "encrypt.json")) {
            if (!"encrypt".equals(r.get("op"))) continue;
            byte suite = (byte) Util.num(r, "suite");
            byte[] seed = Util.hex(str(r, "private_key_seed_hex"));
            KeyPair k = key(seed, suite);
            check(hex(k.pub.bytes).equals(str(r, "public_key_hex")), "public key from seed");
            byte[] pt = Util.hex(str(r, "plaintext_hex")), ad = Util.hex(str(r, "ad_hex"));
            byte[] env = OstrakonSeal.encrypt(pt, k.pub, suite, ad, Util.num(r, "timestamp_ms"), (int) Util.num(r, "counter"));
            IndepSeal.Opened o = IndepSeal.open(env, seed);
            check(o.pt != null && Arrays.equals(o.pt, pt), "independent open of a Java envelope");
            check(Arrays.equals(IndepSeal.rebuild(o), env), "rebuild " + r.get("name"));
            rebuilt++;
        }
        return rebuilt;
    }

    static String encapsDeterminism() throws Exception {
        KeyPair k = fresh(S1);
        PublicKey jpub = KeyFactoryHelper.pub(k.pub.bytes);
        byte[] m = Util.rand(32);
        KEM kem = KEM.getInstance("ML-KEM-1024", "SunJCE");
        KEM.Encapsulated a = kem.newEncapsulator(jpub, null, IndepSeal.fixed(m)).encapsulate();
        KEM.Encapsulated b = kem.newEncapsulator(jpub, null, IndepSeal.fixed(m)).encapsulate();
        KEM.Encapsulated c = kem.newEncapsulator(jpub, null, IndepSeal.fixed(Util.rand(32))).encapsulate();
        check(Arrays.equals(a.encapsulation(), b.encapsulation()) && Arrays.equals(a.key().getEncoded(), b.key().getEncoded()), "encaps determinism");
        check(!Arrays.equals(a.encapsulation(), c.encapsulation()), "different m differs");
        return "SunJCE ML-KEM-1024 Encaps with the same 32-byte randomness twice gives identical (ciphertext, secret), different randomness differs";
    }

    /** X.509 SPKI wrapper for a raw ML-KEM-1024 public key (JDK KeyFactory). */
    static final class KeyFactoryHelper {
        static PublicKey pub(byte[] raw) throws Exception {
            byte[] head = {0x30, (byte) 0x82, 0x06, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03,
                0x03, (byte) 0x82, 0x06, 0x21, 0x00};
            byte[] der = Arrays.copyOf(head, head.length + raw.length);
            System.arraycopy(raw, 0, der, head.length, raw.length);
            return java.security.KeyFactory.getInstance("ML-KEM-1024", "SunJCE").generatePublic(new java.security.spec.X509EncodedKeySpec(der));
        }
    }

    static R singleError() throws Exception {
        Map<String, Object> r = Util.vectors(V + "decrypt.json").get(2); // has AD
        byte[] env = Util.hex(str(r, "envelope_hex"));
        byte[] ad = Util.hex(str(r, "expected_ad_hex"));
        KeyPair k = key(Util.hex(str(r, "private_key_seed_hex")), suiteOf(env));
        KeyPair wrong = fresh(suiteOf(env));
        int adLen = ad.length;
        int nonceOff = 16 + 1568 + adLen;
        Map<String, Runnable> auth = new LinkedHashMap<>();
        auth.put("wrong key", () -> OstrakonSeal.decrypt(env, wrong.priv, ad));
        auth.put("flipped KEM_CT", () -> OstrakonSeal.decrypt(flip(env, 16 + 700), k.priv, ad));
        byte[] ad2 = ad.clone();
        ad2[0] ^= 1;
        auth.put("AD mismatch", () -> OstrakonSeal.decrypt(env, k.priv, ad2));
        auth.put("AD length mismatch", () -> OstrakonSeal.decrypt(env, k.priv, Arrays.copyOf(ad, adLen + 1)));
        auth.put("flipped NONCE", () -> OstrakonSeal.decrypt(flip(env, nonceOff), k.priv, ad));
        auth.put("flipped AEAD_CT", () -> OstrakonSeal.decrypt(flip(env, nonceOff + 12), k.priv, ad));
        auth.put("flipped tag", () -> OstrakonSeal.decrypt(flip(env, env.length - 40), k.priv, ad));
        auth.put("flipped COMMIT", () -> OstrakonSeal.decrypt(flip(env, env.length - 1), k.priv, ad));
        auth.put("flipped header counter", () -> OstrakonSeal.decrypt(flip(env, 9), k.priv, ad));
        Set<String> authOut = new HashSet<>();
        for (Runnable x : auth.values()) authOut.add(errFull(x));
        Map<String, String> structural = new LinkedHashMap<>();
        structural.put("truncation", errClass(() -> OstrakonSeal.decrypt(Arrays.copyOf(env, env.length - 70), k.priv, ad)));
        structural.put("unknown variant", errClass(() -> OstrakonSeal.decrypt(set(env, 6, 5), k.priv, ad)));
        structural.put("unknown suite", errClass(() -> OstrakonSeal.decrypt(set(env, 7, 3), k.priv, ad)));
        KeyPair other = fresh(suiteOf(env) == S1 ? S2 : S1);
        structural.put("suite/key mismatch", errClass(() -> OstrakonSeal.decrypt(env, other.priv, ad)));
        check(authOut.size() == 1 && authOut.iterator().next().startsWith("com.ostrakon.seal.OstrakonSeal$DecryptionError"), "auth " + authOut);
        check(new HashSet<>(structural.values()).size() == 4 && !structural.containsValue("DecryptionError"), "structural " + structural);
        return R.confirmed(auth.size() + " authentication failures (" + String.join(", ", auth.keySet()) + ") all -> " + authOut
            + "; structural: " + structural,
            "Error class and message only. The Java port is not verified constant-time (its JCE AEADs verify the tag before decrypting), per "
            + "ostrakon-seal/docs/side-channel-disclaimer.md; this test does not measure a timing oracle.");
    }

    static byte[] flip(byte[] e, int i) { byte[] c = e.clone(); c[i] ^= 0x01; return c; }

    static byte[] set(byte[] e, int i, int v) { byte[] c = e.clone(); c[i] = (byte) v; return c; }

    static R freshRandomness() throws Exception {
        KeyPair k = fresh(S1);
        byte[] pt = "same plaintext".getBytes(StandardCharsets.US_ASCII), ad = "ad".getBytes(StandardCharsets.US_ASCII);
        byte[] a = OstrakonSeal.encrypt(pt, k.pub, S1, ad, 1_800_000_000_000L, 1);
        byte[] b = OstrakonSeal.encrypt(pt, k.pub, S1, ad, 1_800_000_000_000L, 1);
        IndepSeal.Opened oa = IndepSeal.open(a, k.priv.seed), ob = IndepSeal.open(b, k.priv.seed);
        check(Arrays.equals(oa.header, ob.header), "same header");
        check(!Arrays.equals(oa.kemCt, ob.kemCt) && !Arrays.equals(oa.nonceWire, ob.nonceWire) && !Arrays.equals(oa.commitWire, ob.commitWire), "differ");
        int rebuilt = rebuildEncryptVectors();
        String det = encapsDeterminism();
        return R.confirmed("same (pt, key, AD, ts, counter) sealed twice: KEM_CT, NONCE and COMMIT all differ; " + rebuilt
            + " Java envelopes rebuilt byte-identically from their KEM output; " + det,
            "No Java test seam fixes the sender randomness, so 'fixed randomness -> identical envelope' is shown as KEM determinism plus a "
            + "byte-exact rebuild of everything after the KEM. The suite 0x06 ephemeral part is not in Java.");
    }

    static R adInClear() throws Exception {
        KeyPair k = fresh(S1);
        byte[] id = new StandardGenerator().next().toBytes();
        byte[] env = OstrakonSeal.encrypt("x".getBytes(StandardCharsets.US_ASCII), k.pub, S1, id);
        check(Arrays.equals(Arrays.copyOfRange(env, 16 + 1568, 16 + 1568 + 41), id), "AD verbatim at 16+KEM_CT_LEN");
        check(Arrays.equals(OstrakonSeal.peekAd(env), id), "peek_ad without key");
        byte[] big = Util.rand(65_536);
        byte[] e2 = OstrakonSeal.encrypt(new byte[0], k.pub, S1, big);
        check(Arrays.equals(OstrakonSeal.decrypt(e2, k.priv, big), new byte[0]), "65536 accepted");
        String over = errClass(() -> OstrakonSeal.encrypt(new byte[0], k.pub, S1, new byte[65_537]));
        check(over.equals("InvalidLength"), "65537 " + over);
        byte[] forged = e2.clone();
        forged[12] = 0; forged[13] = 1; forged[14] = 0; forged[15] = 1; // AD_LEN 65537 on the wire
        String peekOver = errClass(() -> OstrakonSeal.peekHeader(forged));
        return R.confirmed("41-byte OstrakonID AD found verbatim at offset 16 + 1568; peekAd returns it with no key; AD 65536 sealed and opened; "
            + "AD 65537 -> " + over + " at encrypt, AD_LEN 65537 on the wire -> " + peekOver + " at peek_header", "");
    }

    static R nonProperties() {
        KeyPair recipient = fresh(S1);
        OstrakonSeal.PublicKey onlyPub = OstrakonSeal.PublicKey.fromBytes(recipient.pub.bytes, S1);
        byte[] forged = OstrakonSeal.encrypt("from anyone".getBytes(StandardCharsets.US_ASCII), onlyPub, S1, "any ad".getBytes(StandardCharsets.US_ASCII));
        check(new String(OstrakonSeal.decrypt(forged, recipient.priv, "any ad".getBytes(StandardCharsets.US_ASCII)), StandardCharsets.US_ASCII)
            .equals("from anyone"), "no sender authentication");
        List<byte[]> envs = new ArrayList<>();
        for (int k = 0; k < 100; k++) {
            envs.add(OstrakonSeal.encrypt(("msg " + k).getBytes(StandardCharsets.US_ASCII), recipient.pub, S1, new byte[0],
                1_700_000_000_000L + k * 86_400_000L, 0));
        }
        int opened = 0;
        for (int k = 0; k < 100; k++) {
            if (new String(OstrakonSeal.decrypt(envs.get(k), recipient.priv, new byte[0]), StandardCharsets.US_ASCII).equals("msg " + k)) opened++;
        }
        check(opened == 100, "no forward secrecy");
        return R.confirmed("(a) an envelope sealed from the public key bytes alone decrypts as genuine; (b) one private key opened all " + opened
            + " envelopes sealed one day apart over 100 days", "The HNDL condition is an argument, not tested.");
    }

    static R polyglot() throws Exception {
        int dec = 0, neg = 0;
        for (String f : new String[] {"decrypt.json", "ad_binding.json"}) {
            for (Map<String, Object> r : Util.vectors(V + f)) {
                byte[] env = Util.hex(str(r, "envelope_hex"));
                KeyPair k = key(Util.hex(str(r, "private_key_seed_hex")), suiteOf(env));
                byte[] ad = Util.hex(str(r, "expected_ad_hex"));
                if ("decrypt".equals(r.get("op"))) {
                    check(hex(OstrakonSeal.decrypt(env, k.priv, ad)).equals(str(r, "expected_plaintext_hex")), "decrypt " + r.get("name"));
                    dec++;
                } else {
                    check(errClass(() -> OstrakonSeal.decrypt(env, k.priv, ad)).equals("DecryptionError"), "negative " + r.get("name"));
                    neg++;
                }
            }
        }
        int com = Util.vectors(V + "commitment.json").size();
        int hyb = 0;
        for (String f : new String[] {"hybrid_decrypt.json", "hybrid_ad_binding.json"}) {
            for (Map<String, Object> r : Util.vectors(V + f)) {
                byte[] env = Util.hex(str(r, "envelope_hex"));
                check(errClass(() -> OstrakonSeal.peekHeader(env)).equals("UnknownSuite"), "hybrid UNKNOWN_SUITE");
                hyb++;
            }
        }
        // Java-sealed envelopes opened by the independent JDK-primitive implementation (a stand-in for another port)
        int cross = 0;
        for (byte s : new byte[] {S1, S2}) {
            KeyPair k = fresh(s);
            for (int i = 0; i < 50; i++) {
                byte[] pt = Util.rand(i * 7);
                IndepSeal.Opened o = IndepSeal.open(OstrakonSeal.encrypt(pt, k.pub, s, Util.rand(i)), k.priv.seed);
                check(o.pt != null && Arrays.equals(o.pt, pt), "indep open");
                cross++;
            }
        }
        boolean hasJava = java.nio.file.Files.isDirectory(Util.root.resolve("ostrakon-seal/java"));
        return R.partial("Java decrypts " + dec + " positive decrypt/ad_binding records byte-identically, rejects " + neg + " negative ones as DecryptionError, "
            + "replays " + com + " commitment.json records (C-SEAL-012); " + hyb + " hybrid records -> UnknownSuite; " + cross
            + " Java-sealed envelopes (0x01, 0x02) opened by an independent JDK-primitive implementation; ostrakon-seal/java present = " + hasJava,
            "The Java half holds (0x01/0x02 interoperate with the Python-produced vectors; Java rejects 0x06). The cross-production half "
            + "(Java envelopes decrypted by Python, Go and Rust) and the 'all eight ports' census are not run by this leg; the other legs and "
            + "tools/conformance/run.sh cover them. The Java leg alone supports: 'Java opens every 0x01/0x02 KAT byte-identically and rejects "
            + "0x06 as UNKNOWN_SUITE.'");
    }

    static R seedSizes() throws Exception {
        List<String> m = new ArrayList<>();
        for (byte s : new byte[] {S1, S2}) {
            KeyPair a = fresh(s);
            check(a.priv.seed.length == 64, "export 64-byte seed");
            KeyPair b = key(a.priv.seed, s);
            check(Arrays.equals(a.pub.bytes, b.pub.bytes), "seed re-import");
            m.add("suite 0x0" + s + ": 64-byte seed exported and re-imported to the same public key");
        }
        String h96 = errClass(() -> OstrakonSeal.importKeypair(Util.rand(96), null, S1));
        String h96b = errClass(() -> OstrakonSeal.generateKeypairFromSeed(Util.rand(96), S1));
        String s6 = errClass(() -> OstrakonSeal.importKeypair(Util.rand(96), null, (byte) 6));
        Map<String, Object> hv = Util.vectors(V + "hybrid_decrypt.json").get(0);
        int hvLen = Util.hex(str(hv, "private_key_seed_hex")).length;
        check(!h96.equals("ok") && !h96b.equals("ok") && s6.equals("UnknownSuite") && hvLen == 96, "96-byte seed rejected");
        m.add("96-byte seed -> " + h96 + " (import) / " + h96b + " (from seed); suite 0x06 -> " + s6 + "; hybrid vector seeds are " + hvLen + " bytes");
        return R.confirmed(String.join("; ", m), "Java does not implement 0x06 (TSEAL-00033 not planned), so 96-byte seeds are rejected by design.");
    }

    /** Length of the content of the TLV at d[p]; returns {tag, contentOffset, contentLength}. */
    static int[] tlv(byte[] d, int p) {
        int tag = d[p] & 0xff;
        int l = d[p + 1] & 0xff, off = p + 2;
        if (l >= 0x80) {
            int n = l & 0x7f;
            l = 0;
            for (int i = 0; i < n; i++) l = (l << 8) | (d[off++] & 0xff);
        }
        return new int[] {tag, off, l};
    }

    /** Raw ML-KEM public key size from an X.509 SubjectPublicKeyInfo. */
    static int spkiKeyLen(byte[] d) {
        int[] seq = tlv(d, 0);
        int[] alg = tlv(d, seq[1]);
        int[] bits = tlv(d, alg[1] + alg[2]);
        return bits[2] - 1;
    }

    /** {seedLen, expandedLen} found inside an ML-KEM PKCS#8 PrivateKeyInfo. */
    static int[] pkcs8Sizes(byte[] d) {
        int[] seq = tlv(d, 0);
        int[] ver = tlv(d, seq[1]);
        int[] alg = tlv(d, ver[1] + ver[2]);
        int[] oct = tlv(d, alg[1] + alg[2]);
        int[] in = tlv(d, oct[1]);
        int seed = -1, exp = -1;
        if (in[0] == 0x80) seed = in[2];
        else if (in[0] == 0x04) exp = in[2];
        else if (in[0] == 0x30) {
            int[] a = tlv(d, in[1]);
            int[] b = tlv(d, a[1] + a[2]);
            seed = a[2];
            exp = b[2];
        }
        return new int[] {seed, exp};
    }

    static String childMlkemExpanded() throws Exception {
        StringBuilder s = new StringBuilder();
        for (String p : new String[] {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}) {
            byte[] enc = KeyPairGenerator.getInstance(p, "SunJCE").generateKeyPair().getPrivate().getEncoded();
            s.append(pkcs8Sizes(enc)[1]).append(' ');
        }
        return s.toString().trim();
    }

    static R mlkemSizes() throws Exception {
        int[][] want = {{800, 1632, 768}, {1184, 2400, 1088}, {1568, 3168, 1568}};
        String[] names = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"};
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        Process pr = new ProcessBuilder(java, "-Djdk.mlkem.pkcs8.encoding=expandedKey", "-cp", System.getProperty("java.class.path"),
            "com.ostrakon.claims.Claims", "--child-mlkem-expanded").redirectErrorStream(true).start();
        String out = new String(pr.getInputStream().readAllBytes(), StandardCharsets.US_ASCII).trim();
        check(pr.waitFor() == 0, "child " + out);
        String[] exp = out.split(" ");
        List<String> m = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            java.security.KeyPair kp = KeyPairGenerator.getInstance(names[i], "SunJCE").generateKeyPair();
            int pk = spkiKeyLen(kp.getPublic().getEncoded());
            int ct = KEM.getInstance("ML-KEM", "SunJCE").newEncapsulator(kp.getPublic()).encapsulate().encapsulation().length;
            int sk = Integer.parseInt(exp[i]);
            int seed = pkcs8Sizes(kp.getPrivate().getEncoded())[0];
            check(pk == want[i][0] && sk == want[i][1] && ct == want[i][2], names[i] + " " + pk + "/" + sk + "/" + ct);
            m.add(names[i] + " pk " + pk + ", sk " + sk + ", ct " + ct + " (default PKCS#8 seed " + seed + " B)");
        }
        return R.confirmed(String.join("; ", m) + " (SunJCE; expanded sk read from a JVM run with -Djdk.mlkem.pkcs8.encoding=expandedKey)",
            "NIST categories 1/3/5 are a FIPS 203 citation, not measured.");
    }

    static R mlkemCost() throws Exception {
        String[] names = {"ML-KEM-768", "ML-KEM-1024"};
        double[][] t = new double[2][3];
        KEM kem = KEM.getInstance("ML-KEM", "SunJCE");
        for (int rep = -1; rep < 5; rep++) {
            int n = rep < 0 ? 1000 : 2000;
            for (int p = 0; p < 2; p++) {
                KeyPairGenerator g = KeyPairGenerator.getInstance(names[p], "SunJCE");
                long c0 = Util.cpuNanos();
                java.security.KeyPair kp = null;
                for (int i = 0; i < n; i++) kp = g.generateKeyPair();
                long c1 = Util.cpuNanos();
                KEM.Encapsulator enc = kem.newEncapsulator(kp.getPublic());
                KEM.Encapsulated e = null;
                for (int i = 0; i < n; i++) e = enc.encapsulate();
                long c2 = Util.cpuNanos();
                KEM.Decapsulator dec = kem.newDecapsulator(kp.getPrivate());
                for (int i = 0; i < n; i++) dec.decapsulate(e.encapsulation());
                long c3 = Util.cpuNanos();
                if (rep >= 0) { t[p][0] += c1 - c0; t[p][1] += c2 - c1; t[p][2] += c3 - c2; }
            }
        }
        double[] r = new double[3];
        for (int i = 0; i < 3; i++) r[i] = t[1][i] / t[0][i];
        String measured = String.format("SunJCE, 10^4 ops each, thread CPU: ML-KEM-1024/768 ratio keygen %.2f, encaps %.2f, decaps %.2f "
            + "(us/op 768: %.1f/%.1f/%.1f, 1024: %.1f/%.1f/%.1f); table ratios 1.53/1.53/1.54", r[0], r[1], r[2],
            t[0][0] / 1e7, t[0][1] / 1e7, t[0][2] / 1e7, t[1][0] / 1e7, t[1][1] / 1e7, t[1][2] / 1e7);
        boolean ok = r[0] >= 1.2 && r[0] <= 2.0 && r[1] >= 1.2 && r[1] <= 2.0 && r[2] >= 1.2 && r[2] <= 2.0;
        if (!ok) return R.refuted(measured, "A 1024/768 ratio fell outside [1.2, 2.0] on SunJCE.");
        return R.confirmed(measured, "Only the 1024/768 ratio is checked; the Zen 4 cycle counts are not reproducible here.");
    }

    private static long aeadNonce;

    /** CPU ns to seal n x data with SunJCE alg (0 AES-256-GCM, 1 ChaCha20-Poly1305), fed in chunks of chunk bytes. */
    static long sealCpu(int alg, byte[] data, byte[] key, int chunk, int n) throws Exception {
        byte[] out = new byte[data.length + 16];
        long c0 = Util.cpuNanos();
        for (int i = 0; i < n; i++) {
            byte[] nonce = new byte[12];
            long v = ++aeadNonce;
            for (int j = 0; j < 8; j++) nonce[4 + j] = (byte) (v >>> (56 - 8 * j));
            Cipher c;
            if (alg == 0) {
                c = Cipher.getInstance("AES/GCM/NoPadding", "SunJCE");
                c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            } else {
                c = Cipher.getInstance("ChaCha20-Poly1305", "SunJCE");
                c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
            }
            int o = 0;
            for (int p = 0; p < data.length; p += chunk) {
                int l = Math.min(chunk, data.length - p);
                o += p + l < data.length ? c.update(data, p, l, out, o) : c.doFinal(data, p, l, out, o);
            }
        }
        return Util.cpuNanos() - c0;
    }

    static R aeadThroughput() throws Exception {
        byte[] data = Util.rand(1 << 20);
        byte[] small = Util.rand(16_384);
        byte[] key = Util.rand(32);
        // Cold: the first one-shot 1 MiB seals in a fresh JVM (interpreted / C1 code, no intrinsics yet).
        double coldGcm = 4.0 * (1 << 20) / (sealCpu(0, data, key, data.length, 4) / 1e9) / 1e9;
        // Warm the JIT with many short seals so C2 compiles the SunJCE AEAD paths and their intrinsics.
        for (int w = 0; w < 3; w++) for (int alg = 0; alg < 2; alg++) sealCpu(alg, small, key, small.length, 20_000);
        double[] cpu = new double[2];
        double[] port = new double[2];
        KeyPair[] kp = {fresh(S1), fresh(S2)};
        for (int rep = 0; rep < 5; rep++) {
            for (int alg = 0; alg < 2; alg++) cpu[alg] += sealCpu(alg, data, key, data.length, 40); // one doFinal per MiB, as the port calls it
            for (int s = 0; s < 2; s++) {
                long c0 = Util.cpuNanos();
                for (int i = 0; i < 4; i++) OstrakonSeal.encrypt(data, kp[s].pub, s == 0 ? S1 : S2, new byte[0]);
                port[s] += Util.cpuNanos() - c0;
            }
        }
        double gb = 200.0 * (1 << 20) / 1e9;
        double ratio = cpu[1] / cpu[0], portRatio = port[1] / port[0];
        String cpuModel = "?";
        String flags = "";
        try {
            for (String line : java.nio.file.Files.readAllLines(Path.of("/proc/cpuinfo"))) {
                if (line.startsWith("model name") && cpuModel.equals("?")) cpuModel = line.split(":", 2)[1].trim();
                if (line.startsWith("flags") && flags.isEmpty()) {
                    for (String fl : new String[] {"aes", "vaes", "vpclmulqdq", "pclmulqdq", "avx2", "avx512f", "avx512ifma"}) {
                        if ((" " + line + " ").contains(" " + fl + " ")) flags += fl + " ";
                    }
                }
            }
        } catch (Exception e) {
            cpuModel = System.getProperty("os.arch");
        }
        String measured = String.format("SunJCE after JIT warm-up, 1 MiB x 200 one-shot seals each, thread CPU: AES-256-GCM %.2f GB/s, ChaCha20-Poly1305 %.2f GB/s, "
            + "ChaCha/AES CPU-time ratio %.2f; through OstrakonSeal.encrypt (1 MiB x 20 each) suite 0x02/0x01 ratio %.2f; cold-JVM AES-256-GCM one-shot "
            + "%.2f GB/s; CPU %s, flags %s", gb / (cpu[0] / 1e9), gb / (cpu[1] / 1e9), ratio, portRatio, coldGcm, cpuModel, flags.trim());
        if (ratio < 1.2) {
            return R.refuted(measured, "On this CPU with AES instructions, SunJCE ChaCha20-Poly1305 is not >= 1.2x slower than AES-256-GCM.");
        }
        boolean inBand = ratio >= 1.8 && ratio <= 2.9;
        return R.confirmed(measured, (inBand ? "Ratio within the table's 1.8-2.9x band. "
            : "Direction confirmed (pass criterion >= 1.2x); the Java ratio is outside the table's 1.8-2.9x band: SunJCE has AES-GCM intrinsics "
            + "on this AVX2 CPU but no Poly1305 intrinsic (it needs AVX-512 IFMA), so ChaCha20-Poly1305 runs far slower than in native libraries. ")
            + String.format("Through OstrakonSeal.encrypt the suite choice changes a 1 MiB seal's CPU time only by the ratio %.2f above, since the "
            + "HMAC-SHA3-256 UtC commitment over the ciphertext (and the copies) dominate. ", portRatio)
            + "The table's GB/s figures are for other CPUs and are not reproduced. Cold-JVM caveat: before C2 compiles the SunJCE GCM path, a "
            + "one-shot 1 MiB AES-GCM seal runs at the cold rate above.");
    }
}
