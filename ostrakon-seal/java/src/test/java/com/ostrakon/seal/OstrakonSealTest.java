/*
 * OstrakonSeal Java reference test suite.
 *
 * Self-contained tests + KAT consumption from ../../conformance/vectors/.
 *
 *   cd ostrakon-seal/java && make test
 */
package com.ostrakon.seal;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import com.ostrakon.seal.OstrakonSeal;
import com.ostrakon.seal.OstrakonSeal.*;

public class OstrakonSealTest {
    private static int gPass = 0, gFail = 0;

    private static void expect(boolean ok, String name) {
        if (ok) { System.out.println("PASS " + name); gPass++; }
        else    { System.out.println("FAIL " + name); gFail++; }
    }

    public static void main(String[] args) throws Exception {
        testRoundtripAESGCM();
        testRoundtripChaCha();
        testADBindingPositive();
        testADBindingWrongAD();
        testVariantRejection();
        testSuiteRejection();
        testSuite0x06HybridRejected();
        testSuiteKeyConsistency();
        testTamperDetection();
        testPeekHeader();
        testPeekAd();
        testSenderContext();
        testKATDecrypt();
        testKATADBinding();
        testKATPeekAd();
        testKATInvalid();
        testKATKyberSlash();
        testKATMinTimestamp();
        testKATSeedRecords();
        testGenerateKeypairFromSeedDeterministic();
        testPkcs8Forms();
        testKATKeyInterchange();
        testKATPeekHeaderFile();
        testKATCommitment();

        System.out.println();
        System.out.println("Total: " + gPass + " pass, " + gFail + " fail");
        System.exit(gFail == 0 ? 0 : 1);
    }

    static byte[] hex(String s) {
        if (s == null || s.isEmpty()) return new byte[0];
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    // --- Self-contained -----------------------------------------------------

    static void testRoundtripAESGCM() {
        KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        byte[] pt = "hello world from Java".getBytes();
        byte[] env = OstrakonSeal.encrypt(pt, kp.pub, OstrakonSeal.SUITE_MLKEM1024_AESGCM,
                                     new byte[0], null, 0);
        byte[] got = OstrakonSeal.decrypt(env, kp.priv, new byte[0]);
        expect(Arrays.equals(got, pt), "roundtrip_aesgcm");
    }

    static void testRoundtripChaCha() {
        KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_CHACHA);
        byte[] pt = "chacha payload".getBytes();
        byte[] env = OstrakonSeal.encrypt(pt, kp.pub, OstrakonSeal.SUITE_MLKEM1024_CHACHA,
                                     new byte[0], null, 0);
        byte[] got = OstrakonSeal.decrypt(env, kp.priv, new byte[0]);
        expect(Arrays.equals(got, pt), "roundtrip_chacha");
    }

    static void testADBindingPositive() {
        KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        byte[] ad = new byte[41];
        for (int i = 0; i < 41; i++) ad[i] = (byte) i;
        byte[] pt = "with AD".getBytes();
        byte[] env = OstrakonSeal.encrypt(pt, kp.pub, OstrakonSeal.SUITE_MLKEM1024_AESGCM, ad, null, 0);
        byte[] got = OstrakonSeal.decrypt(env, kp.priv, ad);
        expect(Arrays.equals(got, pt), "ad_binding_positive");
    }

    static void testADBindingWrongAD() {
        KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        byte[] ad = new byte[] {1,2,3,4,5,6,7,8};
        byte[] env = OstrakonSeal.encrypt("x".getBytes(), kp.pub, OstrakonSeal.SUITE_MLKEM1024_AESGCM, ad, null, 0);
        byte[] wrong = ad.clone(); wrong[0] ^= 1;
        boolean threw = false;
        try { OstrakonSeal.decrypt(env, kp.priv, wrong); }
        catch (DecryptionError e) { threw = true; }
        catch (Exception e) {}
        expect(threw, "ad_binding_wrong_ad_throws");
    }

    static void testVariantRejection() {
        KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        byte[] env = OstrakonSeal.encrypt("x".getBytes(), kp.pub, OstrakonSeal.SUITE_MLKEM1024_AESGCM, new byte[0], null, 0);
        for (int v : new int[] {0x00, 0x01, 0x02, 0x03, 0x05, 0x10, 0x7F, 0xFE, 0xFF}) {
            byte[] bad = env.clone();
            bad[6] = (byte) v;
            boolean threw = false;
            try { OstrakonSeal.decrypt(bad, kp.priv, new byte[0]); }
            catch (UnknownVariant e) { threw = true; }
            catch (Exception e) {}
            if (!threw) { System.out.println("FAIL variant_rejection 0x" + Integer.toHexString(v)); gFail++; return; }
        }
        expect(true, "variant_rejection (9 cases)");
    }

    static void testSuiteRejection() {
        KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        byte[] env = OstrakonSeal.encrypt("x".getBytes(), kp.pub, OstrakonSeal.SUITE_MLKEM1024_AESGCM, new byte[0], null, 0);
        for (int s : new int[] {0x00, 0x03, 0x04, 0x10, 0x7F, 0xFE, 0xFF}) {
            byte[] bad = env.clone();
            bad[7] = (byte) s;
            boolean threw = false;
            try { OstrakonSeal.decrypt(bad, kp.priv, new byte[0]); }
            catch (UnknownSuite e) { threw = true; }
            catch (Exception e) {}
            if (!threw) { System.out.println("FAIL suite_rejection 0x" + Integer.toHexString(s)); gFail++; return; }
        }
        expect(true, "suite_rejection (7 cases)");
    }

    static void testSuite0x06HybridRejected() {
        // TSEAL-00044 (TP-030): the Java port has no hybrid support yet
        // (TSEAL-00033 not planned; Java is conformance-only). The normative contract is that non-hybrid
        // languages MUST reject suite 0x06 as UnknownSuite — never the
        // structural BadKey, never the auth-class DecryptionError. In this
        // port peekHeader() owns suite validation and decrypt() runs it
        // before the priv.suite BadKey check, so both layers must throw
        // UnknownSuite here.
        //
        // Header bytes are copied verbatim from the first record
        // (hybrid_empty) of ../conformance/vectors/hybrid_decrypt.json:
        // ts=1700000000000, variant=0x04, suite=0x06, ctr=10,
        // kemCtLen=1600, adLen=0. The body is zero-padded to the declared
        // structural size (1600 KEM_CT + 12 nonce + 16 tag + 32 commit =
        // 1676 B total), so the only thing wrong with this envelope is the
        // suite.
        byte[] env = new byte[16 + 1600 + 12 + 16 + 32];
        byte[] hybridHeader = hex("018bcfe568000406000a064000000000");
        System.arraycopy(hybridHeader, 0, env, 0, hybridHeader.length);

        // Structural layer: peekHeader rejects the unimplemented suite.
        boolean peekThrew = false;
        try { OstrakonSeal.peekHeader(env); }
        catch (UnknownSuite e) { peekThrew = true; }
        catch (Exception e) {}
        expect(peekThrew, "suite_0x06_peek_header_unknown_suite");

        // Decrypt layer: MUST be UnknownSuite — explicitly not BadKey (the
        // key is tagged 0x01, so an implementation that skipped suite
        // validation would surface BadKey) and not DecryptionError.
        KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        boolean decThrew = false;
        try { OstrakonSeal.decrypt(env, kp.priv, new byte[0]); }
        catch (UnknownSuite e) { decThrew = true; }
        catch (Exception e) {}  // BadKey / DecryptionError / anything else = FAIL
        expect(decThrew, "suite_0x06_decrypt_unknown_suite");

        // A well-formed 0x01 envelope re-tagged 0x06 must also be UnknownSuite.
        byte[] env2 = OstrakonSeal.encrypt("x".getBytes(), kp.pub,
                OstrakonSeal.SUITE_MLKEM1024_AESGCM, new byte[0], null, 0);
        env2[7] = 0x06;
        boolean retagThrew = false;
        try { OstrakonSeal.decrypt(env2, kp.priv, new byte[0]); }
        catch (UnknownSuite e) { retagThrew = true; }
        catch (Exception e) {}
        expect(retagThrew, "suite_0x06_retag_decrypt_unknown_suite");
    }

    static void testSuiteKeyConsistency() {
        // encrypt() MUST reject when pub.suite != requested suite;
        // decrypt() MUST reject when priv.suite != header.suite.
        // Mismatch is BadKey-class (structural), not auth-class.
        KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);

        // Same ML-KEM key bytes, mis-tagged as the ChaCha suite.
        PublicKey mistagged = PublicKey.fromBytes(kp.pub.bytes, OstrakonSeal.SUITE_MLKEM1024_CHACHA);
        boolean encThrew = false;
        try { OstrakonSeal.encrypt("x".getBytes(), mistagged, OstrakonSeal.SUITE_MLKEM1024_AESGCM, new byte[0], null, 0); }
        catch (BadKey e) { encThrew = true; }
        catch (Exception e) {}
        expect(encThrew, "encrypt_pub_suite_mismatch_badkey");

        // Envelope sealed under suite 0x02; private key tagged 0x01.
        byte[] env = OstrakonSeal.encrypt("y".getBytes(), mistagged, OstrakonSeal.SUITE_MLKEM1024_CHACHA, new byte[0], null, 0);
        boolean decThrew = false;
        try { OstrakonSeal.decrypt(env, kp.priv, new byte[0]); }
        catch (BadKey e) { decThrew = true; }
        catch (Exception e) {}
        expect(decThrew, "decrypt_priv_suite_mismatch_badkey");
    }

    static void testTamperDetection() {
        KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        byte[] ad = "id".getBytes();
        byte[] env = OstrakonSeal.encrypt("tamper".getBytes(), kp.pub, OstrakonSeal.SUITE_MLKEM1024_AESGCM, ad, null, 0);
        int[][] spots = {
            {OstrakonSeal.HEADER_BYTES + 500, 'k'},
            {OstrakonSeal.HEADER_BYTES + 1568, 'a'},
            {OstrakonSeal.HEADER_BYTES + 1568 + 2, 'n'},
            {OstrakonSeal.HEADER_BYTES + 1568 + 2 + 12, 'c'},
            {env.length - 32 - 1, 't'},
            {env.length - 1, 'm'},
        };
        for (int[] s : spots) {
            byte[] bad = env.clone();
            bad[s[0]] ^= 1;
            boolean threw = false;
            try { OstrakonSeal.decrypt(bad, kp.priv, ad); }
            catch (Exception e) { threw = true; }
            if (!threw) { System.out.println("FAIL tamper " + (char) s[1]); gFail++; return; }
        }
        expect(true, "tamper (6 sites)");
    }

    static void testPeekHeader() {
        KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        OstrakonSeal.setNowMsForTesting(1_700_000_000_000L);
        byte[] env = OstrakonSeal.encrypt("x".getBytes(), kp.pub, OstrakonSeal.SUITE_MLKEM1024_AESGCM,
                                     new byte[0], null, 7);
        OstrakonSeal.setNowMsForTesting(null);
        DecodedHeader h = OstrakonSeal.peekHeader(env);
        expect(h.timestampMs == 1_700_000_000_000L && h.variant == 0x04 && h.suite == 0x01
               && h.counter == 7 && h.kemCtLen == 1568 && h.adLen == 0, "peek_header");
    }

    static void testPeekAd() {
        // TSEAL-00047 (TP-081): structural AD peek — unauthenticated until
        // decrypt; every returned byte is attacker-controlled.
        KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        byte[] ad = new byte[41];
        for (int i = 0; i < 41; i++) ad[i] = (byte) i;
        byte[] env = OstrakonSeal.encrypt("with AD".getBytes(), kp.pub,
                OstrakonSeal.SUITE_MLKEM1024_AESGCM, ad, null, 0);
        expect(Arrays.equals(OstrakonSeal.peekAd(env), ad), "peek_ad_roundtrip");

        // Truncated mid-AD: declared AD region extends past the envelope.
        byte[] trunc = Arrays.copyOf(env,
                OstrakonSeal.HEADER_BYTES + OstrakonSeal.MLKEM1024_CT_BYTES + 41 - 1);
        boolean threw = false;
        try { OstrakonSeal.peekAd(trunc); }
        catch (InvalidLength e) { threw = true; }
        catch (Exception e) {}
        expect(threw, "peek_ad_truncated_invalid_length");

        // Unknown variant / suite: rejected exactly like peekHeader.
        byte[] badV = env.clone(); badV[6] = 0x03;
        boolean threwV = false;
        try { OstrakonSeal.peekAd(badV); } catch (UnknownVariant e) { threwV = true; } catch (Exception e) {}
        byte[] badS = env.clone(); badS[7] = 0x06;  // hybrid: no Java support yet
        boolean threwS = false;
        try { OstrakonSeal.peekAd(badS); } catch (UnknownSuite e) { threwS = true; } catch (Exception e) {}
        expect(threwV && threwS, "peek_ad_unknown_variant_suite");
    }

    static void testSenderContext() {
        // TSEAL-00047 (TP-080): internally-locked monotonic (ts, ctr) source
        // mirroring Go's SenderContext shape. CTR is informational
        // (K_session is fresh per envelope) but monotonicity is the
        // documented sender discipline.
        KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        SenderContext ctx = new SenderContext(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        OstrakonSeal.setNowMsForTesting(1_700_000_000_000L);
        boolean monotonic = true;
        int prev = -1;
        for (int i = 0; i < 5; i++) {
            byte[] env = ctx.encrypt("x".getBytes(), kp.pub, "y".getBytes());
            DecodedHeader h = OstrakonSeal.peekHeader(env);
            if (h.counter <= prev || h.timestampMs != 1_700_000_000_000L) monotonic = false;
            prev = h.counter;
        }
        OstrakonSeal.setNowMsForTesting(null);
        expect(monotonic, "sender_context_monotonic");

        boolean threw = false;
        try { new SenderContext((byte) 0x06); }  // hybrid: no Java support yet
        catch (UnknownSuite e) { threw = true; }
        catch (Exception e) {}
        expect(threw, "sender_context_rejects_unknown_suite");
    }

    // --- KAT consumption ----------------------------------------------------

    static String slurp(String path) throws IOException {
        return new String(Files.readAllBytes(Paths.get(path)));
    }

    static List<Map<String, Object>> parseRecords(String json) {
        // Minimal JSON-array-of-objects parser sufficient for our vectors.
        // Each value is a string (hex) or number or bool; objects are flat.
        List<Map<String, Object>> out = new ArrayList<>();
        int i = json.indexOf('[');
        while (i >= 0 && i < json.length()) {
            int objStart = json.indexOf('{', i);
            if (objStart < 0) break;
            int objEnd = matchBrace(json, objStart);
            if (objEnd < 0) break;
            Map<String, Object> rec = parseObject(json.substring(objStart, objEnd + 1));
            out.add(rec);
            i = objEnd + 1;
        }
        return out;
    }

    private static int matchBrace(String s, int start) {
        int depth = 0;
        boolean inStr = false;
        boolean esc = false;
        for (int i = start; i < s.length(); i++) {
            char c = s.charAt(i);
            if (esc) { esc = false; continue; }
            if (c == '\\' && inStr) { esc = true; continue; }
            if (c == '"') { inStr = !inStr; continue; }
            if (inStr) continue;
            if (c == '{') depth++;
            else if (c == '}') { depth--; if (depth == 0) return i; }
        }
        return -1;
    }

    private static Map<String, Object> parseObject(String s) {
        // Strip braces and parse "key": value pairs naively.
        Map<String, Object> out = new LinkedHashMap<>();
        s = s.trim();
        if (s.startsWith("{")) s = s.substring(1, s.length() - 1);
        int i = 0;
        while (i < s.length()) {
            // Find next "key"
            int kStart = s.indexOf('"', i);
            if (kStart < 0) break;
            int kEnd = s.indexOf('"', kStart + 1);
            if (kEnd < 0) break;
            String key = s.substring(kStart + 1, kEnd);
            int colon = s.indexOf(':', kEnd);
            int vStart = colon + 1;
            while (vStart < s.length() && Character.isWhitespace(s.charAt(vStart))) vStart++;
            // Value: either "..." string, true/false, or number.
            if (s.charAt(vStart) == '"') {
                int vEnd = s.indexOf('"', vStart + 1);
                while (vEnd > 0 && s.charAt(vEnd - 1) == '\\') vEnd = s.indexOf('"', vEnd + 1);
                out.put(key, s.substring(vStart + 1, vEnd));
                i = vEnd + 1;
            } else {
                int vEnd = vStart;
                while (vEnd < s.length() && ",}".indexOf(s.charAt(vEnd)) < 0) vEnd++;
                String val = s.substring(vStart, vEnd).trim();
                if (val.equals("true")) out.put(key, Boolean.TRUE);
                else if (val.equals("false")) out.put(key, Boolean.FALSE);
                else if (val.equals("null")) out.put(key, null);
                else {
                    try { out.put(key, Long.parseLong(val)); }
                    catch (NumberFormatException e) { out.put(key, val); }
                }
                i = vEnd;
            }
        }
        return out;
    }

    static String str(Map<String, Object> r, String k) {
        Object v = r.get(k);
        return v == null ? null : v.toString();
    }
    static long lng(Map<String, Object> r, String k) {
        Object v = r.get(k);
        return v instanceof Long ? (Long) v : 0L;
    }

    static void testKATDecrypt() throws Exception {
        String json = slurp("../conformance/vectors/decrypt.json");
        List<Map<String, Object>> recs = parseRecords(json);
        int n = 0;
        for (Map<String, Object> r : recs) {
            byte[] sk = hex(str(r, "private_key_hex"));
            long suite = lng(r, "suite");
            byte[] env = hex(str(r, "envelope_hex"));
            byte[] ad = hex(str(r, "expected_ad_hex"));
            byte[] pt = hex(str(r, "expected_plaintext_hex"));
            KeyPair kp = OstrakonSeal.importKeypair(null, sk, (byte) suite);
            byte[] got = OstrakonSeal.decrypt(env, kp.priv, ad);
            if (!Arrays.equals(got, pt)) {
                System.out.println("FAIL kat:" + str(r, "name")); gFail++;
            } else {
                System.out.println("PASS kat:" + str(r, "name")); gPass++;
            }
            n++;
        }
        if (n == 0) { System.out.println("FAIL kat_decrypt: no records"); gFail++; }
    }

    static void testKATADBinding() throws Exception {
        String json = slurp("../conformance/vectors/ad_binding.json");
        List<Map<String, Object>> recs = parseRecords(json);
        for (Map<String, Object> r : recs) {
            byte[] sk = hex(str(r, "private_key_hex"));
            byte[] env = hex(str(r, "envelope_hex"));
            byte[] ad = hex(str(r, "expected_ad_hex"));
            KeyPair kp = OstrakonSeal.importKeypair(null, sk, OstrakonSeal.SUITE_MLKEM1024_AESGCM);
            String op = str(r, "op");
            boolean ok;
            if ("decrypt".equals(op)) {
                try {
                    byte[] got = OstrakonSeal.decrypt(env, kp.priv, ad);
                    byte[] expected = hex(str(r, "expected_plaintext_hex"));
                    ok = Arrays.equals(got, expected);
                } catch (Exception e) { ok = false; }
            } else {
                ok = false;
                try { OstrakonSeal.decrypt(env, kp.priv, ad); }
                catch (Exception e) { ok = true; }
            }
            if (ok) { System.out.println("PASS kat-ab:" + str(r, "name")); gPass++; }
            else    { System.out.println("FAIL kat-ab:" + str(r, "name")); gFail++; }
        }
    }

    static void testKATPeekAd() throws Exception {
        // TSEAL-00047 (TP-081): peek_ad over the ad_binding KAT envelopes.
        // Positive records bind a 41-byte OstrakonID-style AD; peekAd must
        // return exactly those bytes without decrypting, and reject input
        // truncated mid-AD. (Negative records deliberately carry a wrong
        // expected_ad, so only structural success is asserted for them.)
        String json = slurp("../conformance/vectors/ad_binding.json");
        List<Map<String, Object>> recs = parseRecords(json);
        int n = 0;
        for (Map<String, Object> r : recs) {
            byte[] env = hex(str(r, "envelope_hex"));
            byte[] expectedAd = hex(str(r, "expected_ad_hex"));
            boolean positive = "decrypt".equals(str(r, "op"));
            boolean ok;
            try {
                byte[] got = OstrakonSeal.peekAd(env);
                ok = !positive || Arrays.equals(got, expectedAd);
                if (ok && got.length > 0) {
                    // Truncation: cut one byte into the declared AD region.
                    DecodedHeader h = OstrakonSeal.peekHeader(env);
                    byte[] trunc = Arrays.copyOf(env,
                            OstrakonSeal.HEADER_BYTES + h.kemCtLen + got.length - 1);
                    ok = false;
                    try { OstrakonSeal.peekAd(trunc); }
                    catch (InvalidLength e) { ok = true; }
                    catch (Exception e) {}
                }
            } catch (Exception e) { ok = false; }
            if (ok) { System.out.println("PASS kat-pad:" + str(r, "name")); gPass++; }
            else    { System.out.println("FAIL kat-pad:" + str(r, "name")); gFail++; }
            n++;
        }
        if (n == 0) { System.out.println("FAIL kat_peek_ad: no records"); gFail++; }
    }

    static void testKATInvalid() throws Exception {
        String json = slurp("../conformance/vectors/invalid.json");
        List<Map<String, Object>> recs = parseRecords(json);
        for (Map<String, Object> r : recs) {
            byte[] env = hex(str(r, "envelope_hex"));
            String op = str(r, "op");
            boolean ok;
            if ("peek_header_should_fail".equals(op)) {
                ok = false;
                try { OstrakonSeal.peekHeader(env); }
                catch (OstrakonSealError e) { ok = true; }
            } else if ("decrypt_should_fail".equals(op)) {
                String skHex = str(r, "private_key_hex");
                if (skHex != null && !skHex.isEmpty()) {
                    // Key tagged with the record's suite (default 0x01), as in
                    // the conformance runners; DECRYPT_FAILED records must
                    // raise exactly DecryptionError (TSEAL-00067).
                    byte suite = r.containsKey("suite") ? (byte) lng(r, "suite") : OstrakonSeal.SUITE_MLKEM1024_AESGCM;
                    KeyPair kp = OstrakonSeal.importKeypair(null, hex(skHex), suite);
                    byte[] ad = hex(str(r, "expected_ad_hex"));
                    boolean authClass = "DECRYPT_FAILED".equals(str(r, "error_kind"));
                    ok = false;
                    try { OstrakonSeal.decrypt(env, kp.priv, ad); }
                    catch (DecryptionError e) { ok = true; }
                    catch (OstrakonSealError e) { ok = !authClass; }
                } else {
                    // Truncation case
                    ok = true;
                    try { if (env.length >= OstrakonSeal.HEADER_BYTES) OstrakonSeal.peekHeader(env); } catch (OstrakonSealError e) {}
                }
            } else { ok = false; }
            if (ok) { System.out.println("PASS kat-inv:" + str(r, "name")); gPass++; }
            else    { System.out.println("FAIL kat-inv:" + str(r, "name")); gFail++; }
        }
    }

    static void testKATKyberSlash() throws Exception {
        // KyberSlash-class regression KAT (kyberslash_regression.json): a
        // single suite-0x01 record (mlkem_ct_corrupt_byte768) whose ML-KEM
        // ciphertext byte 768 is corrupted. Decapsulation then yields the
        // wrong shared secret, so the AEAD tag fails to verify and decrypt()
        // MUST raise the auth-class DecryptionError — never the structural
        // BadKey or UnknownSuite. This proves the decapsulation-failure path
        // collapses into the single authentication-class error.
        //
        // The secret key is rebuilt from the record's expanded private_key_hex
        // via importKeypair(null, expandedSk, suite) here; the seed-derived
        // path for the same record is covered by testKATSeedRecords
        // (TSEAL-00052).
        String json = slurp("../conformance/vectors/kyberslash_regression.json");
        List<Map<String, Object>> recs = parseRecords(json);
        int n = 0;
        for (Map<String, Object> r : recs) {
            byte[] sk = hex(str(r, "private_key_hex"));
            long suite = lng(r, "suite");
            byte[] env = hex(str(r, "envelope_hex"));
            byte[] ad = hex(str(r, "expected_ad_hex"));
            KeyPair kp = OstrakonSeal.importKeypair(null, sk, (byte) suite);
            boolean ok = false;
            try {
                OstrakonSeal.decrypt(env, kp.priv, ad);
            } catch (DecryptionError e) {
                ok = true;  // auth-class failure — the required outcome
            } catch (Exception e) {
                ok = false; // BadKey / UnknownSuite / anything else = FAIL
            }
            if (ok) { System.out.println("PASS kat-ks:" + str(r, "name")); gPass++; }
            else    { System.out.println("FAIL kat-ks:" + str(r, "name")); gFail++; }
            n++;
        }
        if (n == 0) { System.out.println("FAIL kat_kyberslash: no records"); gFail++; }
    }

    // --- TSEAL-00052: seed-honouring keygen + PKCS#8 forms ---------------------

    static final String[] SEED_RECORD_FILES = {
        "decrypt.json", "ad_binding.json", "invalid.json", "kyberslash_regression.json",
        "hybrid_decrypt.json", "hybrid_ad_binding.json",
    };

    /**
     * Every frozen record carrying private_key_seed_hex (35 at TSEAL-00052)
     * must reproduce in Java from the seed alone: the ML-KEM-1024 public key,
     * the expanded key where the JDK exposes it (always its ek / H(ek) / z
     * parts via importKeypair's cross-check), and — for the pure-PQ suites this
     * port implements — the record's decrypt outcome using the seed-derived
     * key. Hybrid 0x06 records check the ML-KEM-1024 half (first 64 seed
     * bytes, first 3168 private-key bytes); Java has no hybrid support yet.
     */
    static void testKATSeedRecords() throws Exception {
        int n = 0;
        for (String file : SEED_RECORD_FILES) {
            for (Map<String, Object> r : parseRecords(slurp("../conformance/vectors/" + file))) {
                String seedHex = str(r, "private_key_seed_hex");
                if (seedHex == null || seedHex.isEmpty()) continue;
                n++;
                String name = "kat-seed:" + file + ":" + str(r, "name");
                byte[] seed = Arrays.copyOf(hex(seedHex), OstrakonSeal.MLKEM1024_SEED_BYTES);
                byte[] skAll = hex(str(r, "private_key_hex"));
                byte[] sk = Arrays.copyOf(skAll, OstrakonSeal.MLKEM1024_SK_BYTES);
                byte[] pkExpected = Arrays.copyOfRange(sk, 1536, 1536 + OstrakonSeal.MLKEM1024_PK_BYTES);
                long suiteL = r.containsKey("suite") ? lng(r, "suite") : 1L;
                boolean hybrid = suiteL == 6;
                byte suite = hybrid ? OstrakonSeal.SUITE_MLKEM1024_AESGCM : (byte) suiteL;
                boolean ok;
                try {
                    KeyPair kp = OstrakonSeal.generateKeypairFromSeed(seed, suite);
                    ok = Arrays.equals(kp.pub.bytes, pkExpected)
                        && Arrays.equals(kp.priv.seed, seed)
                        && (kp.priv.bytes.length == 0 || Arrays.equals(kp.priv.bytes, sk));
                    String pkHex = str(r, "public_key_hex");
                    if (ok && pkHex != null && !pkHex.isEmpty()) {
                        ok = Arrays.equals(kp.pub.bytes,
                            Arrays.copyOf(hex(pkHex), OstrakonSeal.MLKEM1024_PK_BYTES));
                    }
                    // Seed + expanded together must be accepted as one key.
                    if (ok) OstrakonSeal.importKeypair(seed, sk, suite);
                    if (ok && !hybrid) {
                        byte[] env = hex(str(r, "envelope_hex"));
                        byte[] ad = hex(str(r, "expected_ad_hex"));
                        String op = str(r, "op");
                        if ("decrypt".equals(op)) {
                            ok = Arrays.equals(OstrakonSeal.decrypt(env, kp.priv, ad),
                                               hex(str(r, "expected_plaintext_hex")));
                        } else {
                            ok = false;
                            try { OstrakonSeal.decrypt(env, kp.priv, ad); }
                            catch (OstrakonSealError e) { ok = true; }
                        }
                    }
                } catch (Exception e) {
                    System.out.println("  " + e);
                    ok = false;
                }
                expect(ok, name);
            }
        }
        expect(n >= 35, "kat_seed_records_count (" + n + ")");
    }

    static void testGenerateKeypairFromSeedDeterministic() {
        byte[] seed = new byte[64];
        for (int i = 0; i < 64; i++) seed[i] = (byte) (i * 7 + 3);
        KeyPair a = OstrakonSeal.generateKeypairFromSeed(seed, OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        KeyPair b = OstrakonSeal.generateKeypairFromSeed(seed, OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        expect(Arrays.equals(a.pub.bytes, b.pub.bytes), "seed_keygen_deterministic");
        seed[0] ^= 1;
        KeyPair c = OstrakonSeal.generateKeypairFromSeed(seed, OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        expect(!Arrays.equals(a.pub.bytes, c.pub.bytes), "seed_keygen_depends_on_seed");
        // Cross-key: an envelope to a decrypts with a fresh derivation of the same seed.
        seed[0] ^= 1;
        byte[] env = OstrakonSeal.encrypt("x".getBytes(), a.pub, OstrakonSeal.SUITE_MLKEM1024_AESGCM,
                                         new byte[0], null, 0);
        KeyPair d = OstrakonSeal.generateKeypairFromSeed(seed, OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        expect(Arrays.equals(OstrakonSeal.decrypt(env, d.priv, new byte[0]), "x".getBytes()),
               "seed_keygen_rederived_key_decrypts");
        KeyPair g = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        KeyPair g2 = OstrakonSeal.generateKeypairFromSeed(g.priv.seed, OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        expect(g.priv.seed.length == 64 && Arrays.equals(g.pub.bytes, g2.pub.bytes),
               "generate_keypair_carries_its_seed");
        boolean threw = false;
        try { OstrakonSeal.generateKeypairFromSeed(new byte[63], OstrakonSeal.SUITE_MLKEM1024_AESGCM); }
        catch (OstrakonSealError e) { threw = true; }
        expect(threw, "seed_keygen_rejects_short_seed");
        // A mismatched expanded key next to a seed is BadKey.
        threw = false;
        try { OstrakonSeal.importKeypair(seed, Arrays.copyOf(c.priv.bytes.length > 0 ? c.priv.bytes
                                                            : new byte[3168], 3168),
                                        OstrakonSeal.SUITE_MLKEM1024_AESGCM); }
        catch (BadKey e) { threw = true; }
        expect(threw, "import_rejects_seed_expanded_mismatch");
        threw = false;
        try { OstrakonSeal.importKeypair(null, null, OstrakonSeal.SUITE_MLKEM1024_AESGCM); }
        catch (OstrakonSealError e) { threw = true; }
        expect(threw, "import_requires_key_material");
    }

    static byte[] concatBytes(byte[]... parts) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        for (byte[] p : parts) o.writeBytes(p);
        return o.toByteArray();
    }

    /** PKCS#8 wrapper around a privateKey OCTET STRING body. */
    static byte[] pkcs8(byte[] body) {
        byte[] alg = hex("300b0609608648016503040403");
        byte[] oct = concatBytes(derHdr(0x04, body.length), body);
        byte[] inner = concatBytes(hex("020100"), alg, oct);
        return concatBytes(derHdr(0x30, inner.length), inner);
    }

    static byte[] derHdr(int tag, int len) {
        if (len < 0x80) return new byte[] { (byte) tag, (byte) len };
        if (len < 0x100) return new byte[] { (byte) tag, (byte) 0x81, (byte) len };
        return new byte[] { (byte) tag, (byte) 0x82, (byte) (len >> 8), (byte) len };
    }

    static void testPkcs8Forms() {
        byte[] seed = new byte[64];
        byte[] exp = new byte[3168];
        for (int i = 0; i < seed.length; i++) seed[i] = (byte) i;
        for (int i = 0; i < exp.length; i++) exp[i] = (byte) (i * 31);
        byte[] seedForm = pkcs8(concatBytes(derHdr(0x80, 64), seed));
        byte[] expForm = pkcs8(concatBytes(derHdr(0x04, 3168), exp));
        byte[] bothBody = concatBytes(derHdr(0x04, 64), seed, derHdr(0x04, 3168), exp);
        byte[] bothForm = pkcs8(concatBytes(derHdr(0x30, bothBody.length), bothBody));

        OstrakonSeal.MlKemPkcs8 p = OstrakonSeal.parseMlKemPkcs8(seedForm);
        expect(seedForm.length == 86 && Arrays.equals(p.seed, seed) && p.expanded == null,
               "pkcs8_seed_form");
        p = OstrakonSeal.parseMlKemPkcs8(expForm);
        expect(expForm.length == 3196 && p.seed == null && Arrays.equals(p.expanded, exp),
               "pkcs8_expanded_form");
        p = OstrakonSeal.parseMlKemPkcs8(bothForm);
        expect(Arrays.equals(p.seed, seed) && Arrays.equals(p.expanded, exp), "pkcs8_both_form");

        String[] badNames = { "trailing", "truncated", "short_seed", "wrong_oid", "bad_inner_tag",
                              "version1", "non_minimal_len" };
        byte[][] bad = {
            concatBytes(seedForm, new byte[] { 0 }),
            Arrays.copyOf(expForm, expForm.length - 1),
            pkcs8(concatBytes(derHdr(0x80, 63), Arrays.copyOf(seed, 63))),
            replaceAt(seedForm, 17, (byte) 0x02),   // OID arc 4.4.3 -> 4.4.2 (ML-KEM-768)
            pkcs8(concatBytes(derHdr(0x81, 64), seed)),
            replaceAt(seedForm, 4, (byte) 0x01),
            pkcs8(concatBytes(new byte[] { (byte) 0x80, (byte) 0x81, 0x40 }, seed)),
        };
        for (int i = 0; i < bad.length; i++) {
            boolean threw = false;
            try { OstrakonSeal.parseMlKemPkcs8(bad[i]); }
            catch (OstrakonSealError e) { threw = true; }
            expect(threw, "pkcs8_rejects_" + badNames[i]);
        }
    }

    static byte[] replaceAt(byte[] in, int idx, byte v) {
        byte[] out = in.clone();
        out[idx] = v;
        return out;
    }

    // --- TSEAL-00056: key_interchange.json -------------------------------------

    /**
     * key_interchange.json with the record semantics of the C/Go/Rust/Python
     * conformance runners. Java has no hybrid suite (TSEAL-00033): the hybrid
     * seed record is checked on its ML-KEM-1024 half only, and the hybrid
     * expanded-key record is not applicable. Java's own seed-only port (BadKey
     * class for a non-seed, retiring the expanded-only importKeypair path) is
     * a separate T6.2 PR; here the expanded record is asserted to be refused
     * by the seed entry, whatever the error class.
     */
    static void testKATKeyInterchange() throws Exception {
        int n = 0;
        for (Map<String, Object> r : parseRecords(slurp("../conformance/vectors/key_interchange.json"))) {
            String name = "kat-ki:" + str(r, "name");
            String op = str(r, "op");
            long suiteL = r.containsKey("suite") ? lng(r, "suite") : 1L;
            boolean hybrid = suiteL == 6;
            byte suite = hybrid ? OstrakonSeal.SUITE_MLKEM1024_AESGCM : (byte) suiteL;
            boolean ok = false;
            try {
                switch (op) {
                    case "keypair_from_seed": {
                        byte[] seed = Arrays.copyOf(hex(str(r, "private_key_seed_hex")), 64);
                        byte[] want = Arrays.copyOf(hex(str(r, "expected_public_key_hex")),
                                                    OstrakonSeal.MLKEM1024_PK_BYTES);
                        ok = Arrays.equals(OstrakonSeal.generateKeypairFromSeed(seed, suite).pub.bytes, want);
                        break;
                    }
                    case "decrypt": {
                        KeyPair kp = OstrakonSeal.generateKeypairFromSeed(hex(str(r, "private_key_seed_hex")), suite);
                        ok = Arrays.equals(OstrakonSeal.decrypt(hex(str(r, "envelope_hex")), kp.priv,
                                                                hex(str(r, "expected_ad_hex"))),
                                           hex(str(r, "expected_plaintext_hex")));
                        break;
                    }
                    case "private_key_import_should_fail": {
                        if (hybrid) {
                            System.out.println("SKIP " + name + " (Java has no suite 0x06)");
                            continue;
                        }
                        try { OstrakonSeal.generateKeypairFromSeed(hex(str(r, "private_key_hex")), suite); }
                        catch (OstrakonSealError e) { ok = true; }
                        break;
                    }
                    case "keypair_import_should_fail": {
                        if (hybrid) {
                            // The TSEAL-00067 hybrid record differs only in the
                            // classical half, which Java does not implement.
                            System.out.println("SKIP " + name + " (Java has no suite 0x06)");
                            continue;
                        }
                        KeyPair kp = OstrakonSeal.generateKeypairFromSeed(hex(str(r, "private_key_seed_hex")), suite);
                        ok = !Arrays.equals(kp.pub.bytes, hex(str(r, "public_key_hex")));
                        break;
                    }
                    case "pkcs8_seed_only": {
                        byte[] seed = hex(str(r, "private_key_seed_hex"));
                        byte[] der = hex(str(r, "pkcs8_hex"));
                        OstrakonSeal.MlKemPkcs8 p = OstrakonSeal.parseMlKemPkcs8(der);
                        ok = der.length == 86 && hex(str(r, "pkcs8_prefix_hex")).length == 22
                            && Arrays.equals(p.seed, seed) && p.expanded == null
                            && Arrays.equals(OstrakonSeal.generateKeypairFromSeed(p.seed, suite).pub.bytes,
                                             hex(str(r, "expected_public_key_hex")));
                        break;
                    }
                    default:
                        System.out.println("  unknown op " + op);
                }
            } catch (Exception e) {
                System.out.println("  " + e);
                ok = false;
            }
            expect(ok, name);
            n++;
        }
        expect(n >= 7, "kat_key_interchange_count (" + n + ")");
    }

    static void testKATMinTimestamp() throws Exception {
        String json = slurp("../conformance/vectors/min_timestamp.json");
        List<Map<String, Object>> recs = parseRecords(json);
        for (Map<String, Object> r : recs) {
            byte[] env = hex(str(r, "envelope_hex"));
            long min = lng(r, "min_ms");
            boolean expected = Boolean.TRUE.equals(r.get("expected"));
            boolean got = OstrakonSeal.validateMinTimestamp(env, min);
            if (got == expected) { System.out.println("PASS kat-ts:" + str(r, "name")); gPass++; }
            else { System.out.println("FAIL kat-ts:" + str(r, "name") + " got=" + got + " want=" + expected); gFail++; }
        }
    }

    /**
     * peek_header.json, including the counter-boundary records, was read by
     * no Java test before TSEAL-00067 (finding seal-ts-java-8). Its records
     * nest an "expected" object, which parseRecords flattens lossily, so the
     * fields are read with a pattern per record instead.
     */
    static void testKATPeekHeaderFile() throws Exception {
        String json = slurp("../conformance/vectors/peek_header.json");
        java.util.regex.Pattern num = java.util.regex.Pattern.compile("\"(\\w+)\": (\\d+)");
        java.util.regex.Pattern hdr = java.util.regex.Pattern.compile("\"header_hex\": \"([0-9a-f]*)\"");
        java.util.regex.Pattern nm = java.util.regex.Pattern.compile("\"name\": \"([^\"]*)\"");
        int n = 0;
        int i = json.indexOf('[');
        while (true) {
            int objStart = json.indexOf('{', i);
            if (objStart < 0) break;
            int objEnd = matchBrace(json, objStart);
            if (objEnd < 0) break;
            String rec = json.substring(objStart, objEnd + 1);
            i = objEnd + 1;
            java.util.regex.Matcher m = nm.matcher(rec);
            String name = "kat-ph:" + (m.find() ? m.group(1) : "?");
            Map<String, Long> want = new LinkedHashMap<>();
            java.util.regex.Matcher nmm = num.matcher(rec);
            while (nmm.find()) want.put(nmm.group(1), Long.parseLong(nmm.group(2)));
            java.util.regex.Matcher hm = hdr.matcher(rec);
            boolean ok = false;
            try {
                if (hm.find() && want.size() == 6) {
                    OstrakonSeal.DecodedHeader h = OstrakonSeal.peekHeader(hex(hm.group(1)));
                    ok = h.timestampMs == want.get("timestamp_ms") && h.variant == want.get("variant")
                        && h.suite == want.get("suite") && h.counter == want.get("counter")
                        && h.kemCtLen == want.get("kem_ct_len") && h.adLen == want.get("ad_len");
                }
            } catch (OstrakonSealError e) {
                System.out.println("  " + e);
            }
            expect(ok, name);
            n++;
        }
        expect(n >= 5, "kat_peek_header_count (" + n + ")");
    }

    /**
     * commitment.json through the library's own utcCommit (package-private;
     * TSEAL-00067, findings harness-seal-scripts-11 / seal-ts-java-8).
     */
    static void testKATCommitment() throws Exception {
        int n = 0;
        for (Map<String, Object> r : parseRecords(slurp("../conformance/vectors/commitment.json"))) {
            byte[] got = OstrakonSeal.utcCommit(hex(str(r, "k_commit_hex")), hex(str(r, "header_hex")),
                                                hex(str(r, "kem_ct_hex")), hex(str(r, "ad_hex")),
                                                hex(str(r, "aead_ct_hex")));
            expect("utc_commit".equals(str(r, "op"))
                   && Arrays.equals(got, hex(str(r, "expected_commit_hex"))),
                   "kat-commit:" + str(r, "name"));
            n++;
        }
        expect(n >= 6, "kat_commitment_count (" + n + ")");
    }
}
