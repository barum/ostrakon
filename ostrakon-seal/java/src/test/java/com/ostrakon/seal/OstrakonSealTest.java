// SPDX-License-Identifier: Apache-2.0

/*
 * OstrakonSeal Java reference test suite.
 *
 * Self-contained tests + KAT consumption from ../../conformance/vectors/.
 *
 *   cd ostrakon-seal/java && make test
 */
package com.ostrakon.seal;

import java.io.*;
import java.nio.charset.StandardCharsets;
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
        // TSEAL-00079 (T9.5 + T6.2 Java follow-up)
        testSeedOnlyDefaultImport();
        testExpandedLegacyEntry();
        testKATUpstreamImport();
        testKATEncryptFile();
        testNamedProviders();
        testWireLabelsAscii();
        testDefaultEncryptMonotonic();
        testExplicitRangeChecks();
        testSenderContextRule();
        testPublicKeyCanonical();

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
            // Default entry (seed) and the legacy expanded entry must both
            // open every record (TSEAL-00079).
            KeyPair kp = keyFor(r, (byte) suite);
            KeyPair legacy = OstrakonSeal.importExpandedLegacy(sk, (byte) suite);
            byte[] got = OstrakonSeal.decrypt(env, kp.priv, ad);
            if (!Arrays.equals(got, pt) || !Arrays.equals(OstrakonSeal.decrypt(env, legacy.priv, ad), pt)
                    || !Arrays.equals(legacy.pub.bytes, kp.pub.bytes) || legacy.priv.seed.length != 0) {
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
            KeyPair kp = keyFor(r, OstrakonSeal.SUITE_MLKEM1024_AESGCM);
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
                // TSEAL-00103: UNKNOWN_VARIANT records (a real v2 envelope
                // among them) must raise exactly UnknownVariant.
                boolean variantClass = "UNKNOWN_VARIANT".equals(str(r, "error_kind"));
                ok = false;
                try { OstrakonSeal.peekHeader(env); }
                catch (UnknownVariant e) { ok = true; }
                catch (OstrakonSealError e) { ok = !variantClass; }
            } else if ("decrypt_should_fail".equals(op)) {
                String skHex = str(r, "private_key_hex");
                if (skHex != null && !skHex.isEmpty()) {
                    // Key tagged with the record's suite (default 0x01), as in
                    // the conformance runners; DECRYPT_FAILED records must
                    // raise exactly DecryptionError (TSEAL-00067).
                    byte suite = r.containsKey("suite") ? (byte) lng(r, "suite") : OstrakonSeal.SUITE_MLKEM1024_AESGCM;
                    KeyPair kp = keyFor(r, suite);
                    byte[] ad = hex(str(r, "expected_ad_hex"));
                    boolean authClass = "DECRYPT_FAILED".equals(str(r, "error_kind"));
                    boolean variantClass = "UNKNOWN_VARIANT".equals(str(r, "error_kind"));
                    ok = false;
                    try { OstrakonSeal.decrypt(env, kp.priv, ad); }
                    catch (DecryptionError e) { ok = !variantClass; }
                    catch (UnknownVariant e) { ok = !authClass; }
                    catch (OstrakonSealError e) { ok = !authClass && !variantClass; }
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
        // via the legacy entry importExpandedLegacy(expandedSk, suite) here; the seed-derived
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
            KeyPair kp = OstrakonSeal.importExpandedLegacy(sk, (byte) suite);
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
     * must-reject records must be refused as UnknownSuite. Since TSEAL-00079
     * the default import is seed-only: the expanded-only record must be
     * exactly BadKey from both generateKeypairFromSeed and importKeypair.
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
                        byte[] sk = hex(str(r, "private_key_hex"));
                        if (hybrid) {
                            ok = throwsExactly(UnknownSuite.class,
                                () -> OstrakonSeal.generateKeypairFromSeed(sk, (byte) 6))
                                && throwsExactly(UnknownSuite.class,
                                () -> OstrakonSeal.importKeypair(null, sk, (byte) 6));
                            break;
                        }
                        ok = "BAD_KEY".equals(str(r, "error_kind"))
                            && throwsExactly(BadKey.class, () -> OstrakonSeal.generateKeypairFromSeed(sk, suite))
                            && throwsExactly(BadKey.class, () -> OstrakonSeal.importKeypair(null, sk, suite));
                        break;
                    }
                    case "keypair_import_should_fail": {
                        if (hybrid) {
                            // The TSEAL-00067 hybrid record differs only in the
                            // classical half, which Java does not implement:
                            // the seed entry refuses the suite outright.
                            byte[] seed = hex(str(r, "private_key_seed_hex"));
                            ok = throwsExactly(UnknownSuite.class,
                                () -> OstrakonSeal.generateKeypairFromSeed(seed, (byte) 6));
                            break;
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

    // --- TSEAL-00079: T9.5 Java port + T6.2 Java follow-up -----------------------

    interface Thrower { void run() throws Exception; }

    /** True iff {@code body} throws an instance of exactly {@code cls}. */
    static boolean throwsExactly(Class<? extends Throwable> cls, Thrower body) {
        try {
            body.run();
            return false;
        } catch (Throwable t) {
            if (t.getClass() != cls) System.out.println("  got " + t);
            return t.getClass() == cls;
        }
    }

    /** Key for a vector record through the default (seed) entry. */
    static KeyPair keyFor(Map<String, Object> r, byte suite) {
        String seedHex = str(r, "private_key_seed_hex");
        if (seedHex == null || seedHex.isEmpty()) {
            throw new IllegalStateException("record " + str(r, "name") + " has no seed");
        }
        return OstrakonSeal.importKeypair(hex(seedHex), null, suite);
    }

    static void testSeedOnlyDefaultImport() {
        final byte s = OstrakonSeal.SUITE_MLKEM1024_AESGCM;
        KeyPair kp = OstrakonSeal.generateKeypair(s);
        byte[] expanded = kp.priv.bytes.length == OstrakonSeal.MLKEM1024_SK_BYTES ? kp.priv.bytes : null;
        if (expanded == null) {
            // Seed-only JDK: take a frozen expanded key instead.
            try {
                Map<String, Object> r = parseRecords(slurp("../conformance/vectors/decrypt.json")).get(0);
                expanded = hex(str(r, "private_key_hex"));
            } catch (IOException e) { throw new UncheckedIOException(e); }
        }
        final byte[] exp = expanded;
        expect(throwsExactly(BadKey.class, () -> OstrakonSeal.importKeypair(null, exp, s)),
               "default_import_expanded_only_badkey");
        expect(throwsExactly(BadKey.class, () -> OstrakonSeal.generateKeypairFromSeed(exp, s)),
               "seed_entry_expanded_badkey");
        expect(throwsExactly(BadKey.class, () -> OstrakonSeal.generateKeypairFromSeed(new byte[63], s)),
               "seed_entry_short_seed_badkey");
        expect(throwsExactly(BadKey.class, () -> OstrakonSeal.importKeypair(null, null, s)),
               "default_import_no_material_badkey");
        expect(throwsExactly(BadKey.class, () -> OstrakonSeal.importKeypair(kp.priv.seed, new byte[100], s)),
               "default_import_wrong_length_expanded_badkey");
        KeyPair back = OstrakonSeal.importKeypair(kp.priv.seed, null, s);
        byte[] env = OstrakonSeal.encrypt("seed".getBytes(StandardCharsets.US_ASCII), kp.pub, s, new byte[0]);
        expect(Arrays.equals(OstrakonSeal.decrypt(env, back.priv, new byte[0]),
                             "seed".getBytes(StandardCharsets.US_ASCII)),
               "default_import_seed_roundtrip");
    }

    static void testExpandedLegacyEntry() throws Exception {
        Map<String, Object> r = parseRecords(slurp("../conformance/vectors/decrypt.json")).get(0);
        byte suite = (byte) lng(r, "suite");
        byte[] sk = hex(str(r, "private_key_hex"));
        KeyPair legacy = OstrakonSeal.importExpandedLegacy(sk, suite);
        expect(legacy.priv.seed.length == 0
               && Arrays.equals(legacy.pub.bytes, Arrays.copyOfRange(sk, 1536, 1536 + 1568))
               && Arrays.equals(OstrakonSeal.decrypt(hex(str(r, "envelope_hex")), legacy.priv,
                                                     hex(str(r, "expected_ad_hex"))),
                                hex(str(r, "expected_plaintext_hex"))),
               "legacy_expanded_decrypts");
        byte[] badHash = sk.clone();
        badHash[1536 + 1568] ^= 1;  // stored H(ek)
        expect(throwsExactly(BadKey.class, () -> OstrakonSeal.importExpandedLegacy(badHash, suite)),
               "legacy_rejects_hash_mismatch");
        byte[] badEk = sk.clone();
        badEk[1536 + 5] ^= 1;  // ek no longer hashes to H(ek)
        expect(throwsExactly(BadKey.class, () -> OstrakonSeal.importExpandedLegacy(badEk, suite)),
               "legacy_rejects_ek_tamper");
        byte[] nonCanon = sk.clone();
        nonCanon[0] = (byte) 0xff;
        nonCanon[1] |= 0x0f;  // first dk_pke coefficient = 4095 >= q
        expect(throwsExactly(BadKey.class, () -> OstrakonSeal.importExpandedLegacy(nonCanon, suite)),
               "legacy_rejects_noncanonical_dk_pke");
        expect(throwsExactly(BadKey.class,
                   () -> OstrakonSeal.importExpandedLegacy(hex(str(r, "private_key_seed_hex")), suite)),
               "legacy_rejects_seed");
        expect(throwsExactly(BadKey.class, () -> OstrakonSeal.importExpandedLegacy(null, suite)),
               "legacy_rejects_null");
        expect(throwsExactly(UnknownSuite.class, () -> OstrakonSeal.importExpandedLegacy(sk, (byte) 6)),
               "legacy_rejects_suite_0x06");
    }

    /**
     * upstream_import.json (Wycheproof cases, TESS-00053): seed records derive
     * the pinned public keys; malformed decapsulation keys are BadKey from both
     * the seed entry and the legacy entry; malformed recipient keys are BadKey
     * no later than encrypt(); every suite-0x06 record is UnknownSuite here.
     */
    static void testKATUpstreamImport() throws Exception {
        int n = 0;
        for (Map<String, Object> r : parseRecords(slurp("../conformance/vectors/upstream_import.json"))) {
            String name = "kat-up:" + str(r, "name");
            String op = str(r, "op");
            byte suite = (byte) lng(r, "suite");
            boolean ok;
            try {
                switch (op) {
                    case "keypair_from_seed":
                        ok = Arrays.equals(OstrakonSeal.generateKeypairFromSeed(
                                               hex(str(r, "private_key_seed_hex")), suite).pub.bytes,
                                           hex(str(r, "expected_public_key_hex")));
                        break;
                    case "private_key_import_should_fail": {
                        byte[] sk = hex(str(r, "private_key_hex"));
                        ok = throwsExactly(BadKey.class, () -> OstrakonSeal.generateKeypairFromSeed(sk, suite))
                            && throwsExactly(BadKey.class, () -> OstrakonSeal.importExpandedLegacy(sk, suite));
                        break;
                    }
                    case "encrypt_should_fail":
                        ok = throwsExactly(suite == 6 ? UnknownSuite.class : BadKey.class,
                                           () -> encryptRecord(r));
                        break;
                    case "decrypt_should_fail":
                        ok = suite == 6 && throwsExactly(UnknownSuite.class,
                                () -> OstrakonSeal.peekHeader(hex(str(r, "envelope_hex"))));
                        break;
                    default:
                        System.out.println("  unknown op " + op);
                        ok = false;
                }
            } catch (Exception e) {
                System.out.println("  " + e);
                ok = false;
            }
            expect(ok, name);
            n++;
        }
        expect(n >= 52, "kat_upstream_import_count (" + n + ")");
    }

    static byte[] encryptRecord(Map<String, Object> r) {
        byte pkSuite = (byte) (r.containsKey("public_key_suite") ? lng(r, "public_key_suite") : lng(r, "suite"));
        PublicKey pub = PublicKey.fromBytes(hex(str(r, "public_key_hex")), pkSuite);
        return OstrakonSeal.encrypt(hex(str(r, "plaintext_hex")), pub, (byte) lng(r, "suite"),
                                    hex(str(r, "ad_hex")), lng(r, "timestamp_ms"), (int) lng(r, "counter"));
    }

    /**
     * encrypt.json (TSEAL-00063) through the explicit-counter entry: header
     * fields, exact length, on-wire AD, a fresh KEM ciphertext per call and a
     * seed-key decrypt; encrypt_should_fail records with exactly the pinned
     * error class.
     */
    static void testKATEncryptFile() throws Exception {
        int n = 0;
        for (Map<String, Object> r : parseRecords(slurp("../conformance/vectors/encrypt.json"))) {
            String name = "kat-enc:" + str(r, "name");
            boolean ok;
            try {
                if ("encrypt".equals(str(r, "op"))) {
                    byte suite = (byte) lng(r, "suite");
                    byte[] pt = hex(str(r, "plaintext_hex"));
                    byte[] ad = hex(str(r, "ad_hex"));
                    byte[] e1 = encryptRecord(r);
                    byte[] e2 = encryptRecord(r);
                    DecodedHeader h = OstrakonSeal.peekHeader(e1);
                    ok = h.timestampMs == lng(r, "timestamp_ms") && h.counter == lng(r, "counter")
                        && h.suite == (suite & 0xff) && h.variant == 4 && h.kemCtLen == 1568
                        && h.adLen == ad.length
                        && e1.length == OstrakonSeal.envelopeSize(pt.length, ad.length)
                        && Arrays.equals(OstrakonSeal.peekAd(e1), ad)
                        && !Arrays.equals(Arrays.copyOfRange(e1, 16, 16 + 1568), Arrays.copyOfRange(e2, 16, 16 + 1568))
                        && Arrays.equals(OstrakonSeal.decrypt(e1, keyFor(r, suite).priv, ad), pt)
                        && Arrays.equals(OstrakonSeal.decrypt(e2, keyFor(r, suite).priv, ad), pt);
                } else {
                    String kind = str(r, "error_kind");
                    Class<? extends Throwable> cls = "BAD_KEY".equals(kind) ? BadKey.class
                        : "UNKNOWN_SUITE".equals(kind) ? UnknownSuite.class
                        : "INVALID_LEN".equals(kind) ? InvalidLength.class : null;
                    ok = cls != null && throwsExactly(cls, () -> encryptRecord(r));
                }
            } catch (Exception e) {
                System.out.println("  " + e);
                ok = false;
            }
            expect(ok, name);
            n++;
        }
        expect(n >= 18, "kat_encrypt_count (" + n + ")");
    }

    /**
     * A provider registered ahead of the JDK providers must never be asked
     * for anything (seal-ts-java-2). The fake offers every algorithm the port
     * uses plus default SecureRandom; any instantiation is recorded and
     * refused. Also: an impostor provider registered under the name "SunJCE"
     * is refused rather than used.
     */
    static void testNamedProviders() {
        final boolean[] touched = { false };
        final Set<String> residual = new TreeSet<>();
        java.security.Provider fake = new java.security.Provider("OstrakonFakeFirst", "1.0", "test") {
            private static final long serialVersionUID = 1L;
            {
                String[][] svcs = {
                    { "KEM", "ML-KEM-1024" }, { "KEM", "ML-KEM" },
                    { "KeyPairGenerator", "ML-KEM-1024" }, { "KeyPairGenerator", "ML-KEM" },
                    { "KeyFactory", "ML-KEM-1024" }, { "KeyFactory", "ML-KEM" },
                    { "Cipher", "AES/GCM/NoPadding" }, { "Cipher", "ChaCha20-Poly1305" },
                    { "Mac", "HmacSHA3-256" }, { "MessageDigest", "SHA3-256" }, { "MessageDigest", "SHA3-512" },
                    { "MessageDigest", "SHAKE128" }, { "MessageDigest", "SHAKE256" }, { "MessageDigest", "SHAKE128-LEN" },
                    { "MessageDigest", "SHAKE256-LEN" }, { "MessageDigest", "SHA-256" },
                    { "SecureRandom", "NativePRNGNonBlocking" }, { "SecureRandom", "DRBG" },
                    { "SecureRandom", "FakeDefault" },
                };
                for (String[] s : svcs) {
                    putService(new java.security.Provider.Service(this, s[0], s[1], "no.such.Class", null, null) {
                        @Override public Object newInstance(Object p) throws java.security.NoSuchAlgorithmException {
                            // Known residual: SunJCE's ML-KEM code looks up
                            // SHA3-256 / SHA3-512 by name itself. Anything
                            // else reaching this provider is a failure.
                            boolean mlkemInternal = false;
                            for (StackTraceElement f : new Throwable().getStackTrace()) {
                                if (f.getClassName().equals("com.sun.crypto.provider.ML_KEM")) mlkemInternal = true;
                            }
                            String what = getType() + " " + getAlgorithm();
                            if (mlkemInternal && getType().equals("MessageDigest")) {
                                residual.add(what);
                            } else {
                                touched[0] = true;
                                new Throwable("fake provider asked for " + what).printStackTrace(System.out);
                            }
                            throw new java.security.NoSuchAlgorithmException("fake provider refuses");
                        }
                    });
                }
            }
        };
        java.security.Security.insertProviderAt(fake, 1);
        boolean ok;
        try {
            for (byte s : new byte[] { OstrakonSeal.SUITE_MLKEM1024_AESGCM, OstrakonSeal.SUITE_MLKEM1024_CHACHA }) {
                KeyPair kp = OstrakonSeal.generateKeypair(s);
                byte[] pt = "provider".getBytes(StandardCharsets.US_ASCII);
                byte[] env = OstrakonSeal.encrypt(pt, kp.pub, s, new byte[0]);
                if (!Arrays.equals(OstrakonSeal.decrypt(env, kp.priv, new byte[0]), pt)) touched[0] = true;
                Map<String, Object> r = parseRecords(slurp("../conformance/vectors/decrypt.json")).get(0);
                OstrakonSeal.importExpandedLegacy(hex(str(r, "private_key_hex")), (byte) lng(r, "suite"));
            }
            ok = !touched[0];
            System.out.println("  JDK-internal ML-KEM digest lookups (documented residual): " + residual);
        } catch (Exception e) {
            System.out.println("  " + e);
            ok = false;
        } finally {
            java.security.Security.removeProvider(fake.getName());
        }
        expect(ok, "named_providers_ignore_first_registered");

        // Impostor named "SunJCE": remove the real one, register the
        // impostor, require refusal, restore the real one at its position.
        java.security.Provider real = java.security.Security.getProvider("SunJCE");
        int pos = Arrays.asList(java.security.Security.getProviders()).indexOf(real) + 1;
        java.security.Provider impostor = new java.security.Provider("SunJCE", "99", "impostor") {
            private static final long serialVersionUID = 1L;
        };
        java.security.Security.removeProvider("SunJCE");
        boolean refused;
        try {
            java.security.Security.insertProviderAt(impostor, pos);
            refused = throwsExactly(OstrakonSealError.class, OstrakonSeal::sunJce);
        } finally {
            java.security.Security.removeProvider("SunJCE");
            java.security.Security.insertProviderAt(real, pos);
        }
        expect(refused && OstrakonSeal.sunJce() == real, "named_providers_refuse_impostor");
    }

    /** Frozen wire labels are US-ASCII bytes, never the platform charset (seal-ts-java-12). */
    static void testWireLabelsAscii() throws Exception {
        String[][] labels = {
            { "SALT_LABEL", "pqcrypt v1 header" }, { "INFO_AEAD_KEY", "pqcrypt v1 aead k" },
            { "INFO_AEAD_NONCE", "pqcrypt v1 aead n" }, { "INFO_COMMIT_KEY", "pqcrypt v1 commit" },
            { "INFO_TIMING_PAD", "pqcrypt v1 timing pad" },
        };
        boolean ok = true;
        for (String[] l : labels) {
            java.lang.reflect.Field f = OstrakonSeal.class.getDeclaredField(l[0]);
            f.setAccessible(true);
            ok &= Arrays.equals((byte[]) f.get(null), l[1].getBytes(StandardCharsets.US_ASCII));
        }
        // No charset-less String.getBytes() anywhere in the library source.
        String src = slurp("src/main/java/com/ostrakon/seal/OstrakonSeal.java");
        ok &= !src.contains(".getBytes()");
        expect(ok, "wire_labels_us_ascii");
    }

    static boolean after(DecodedHeader a, DecodedHeader b) {
        return b.timestampMs > a.timestampMs || (b.timestampMs == a.timestampMs && b.counter > a.counter);
    }

    /** encrypt(pt, pub, suite, ad) takes (ts, ctr) from a module-level sender (seal-ts-java-11). */
    static void testDefaultEncryptMonotonic() {
        KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_CHACHA);
        OstrakonSeal.setNowMsForTesting(1_700_000_000_000L);
        boolean ok = true;
        try {
            DecodedHeader prev = null;
            for (int i = 0; i < 4; i++) {
                byte[] env = OstrakonSeal.encrypt(new byte[] { (byte) i }, kp.pub,
                                                  OstrakonSeal.SUITE_MLKEM1024_CHACHA, new byte[0]);
                DecodedHeader h = OstrakonSeal.peekHeader(env);
                if (prev != null && !after(prev, h)) ok = false;
                if (i > 0 && h.counter == 0) ok = false;  // same ms: counter must move
                prev = h;
            }
        } finally {
            OstrakonSeal.setNowMsForTesting(null);
        }
        expect(ok, "default_encrypt_monotonic_sender");
    }

    static void testExplicitRangeChecks() {
        KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        final byte s = OstrakonSeal.SUITE_MLKEM1024_AESGCM;
        byte[] pt = { 1 };
        expect(throwsExactly(InvalidLength.class, () -> OstrakonSeal.encrypt(pt, kp.pub, s, new byte[0], 1L, -1)),
               "explicit_counter_negative_invalid_len");
        expect(throwsExactly(InvalidLength.class, () -> OstrakonSeal.encrypt(pt, kp.pub, s, new byte[0], 1L, 0x10000)),
               "explicit_counter_overflow_invalid_len");
        expect(throwsExactly(InvalidLength.class, () -> OstrakonSeal.encrypt(pt, kp.pub, s, new byte[0], -1L, 0)),
               "explicit_timestamp_negative_invalid_len");
        expect(throwsExactly(InvalidLength.class,
                   () -> OstrakonSeal.encrypt(pt, kp.pub, s, new byte[0], OstrakonSeal.MAX_TIMESTAMP_MS + 1, 0)),
               "explicit_timestamp_overflow_invalid_len");
        DecodedHeader h = OstrakonSeal.peekHeader(OstrakonSeal.encrypt(pt, kp.pub, s, new byte[0],
                OstrakonSeal.MAX_TIMESTAMP_MS, OstrakonSeal.MAX_COUNTER));
        expect(h.timestampMs == OstrakonSeal.MAX_TIMESTAMP_MS && h.counter == 0xFFFF, "explicit_max_ts_counter");
    }

    /** Whitepaper sec03 sender rule (TESS-00054), as in Python and TypeScript. */
    static void testSenderContextRule() {
        final long t = 1_700_000_000_000L;
        SenderContext ctx = new SenderContext(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        try {
            OstrakonSeal.setNowMsForTesting(t);
            long[] a = ctx.nextTsCtr();
            long[] b = ctx.nextTsCtr();
            OstrakonSeal.setNowMsForTesting(t - 5);   // backward step: stay on t
            long[] c = ctx.nextTsCtr();
            long lead = ctx.leadMs();
            expect(a[0] == t && a[1] == 0 && b[0] == t && b[1] == 1 && c[0] == t && c[1] == 2 && lead == 5,
                   "sender_rule_same_ms_and_backward_step");

            OstrakonSeal.setNowMsForTesting(-1L);
            boolean neg = throwsExactly(ClockRangeError.class, ctx::nextTsCtr);
            OstrakonSeal.setNowMsForTesting(OstrakonSeal.MAX_TIMESTAMP_MS + 1);
            boolean big = throwsExactly(ClockRangeError.class, ctx::nextTsCtr);
            OstrakonSeal.setNowMsForTesting(t);
            long[] d = ctx.nextTsCtr();   // state unchanged by the refusals
            expect(neg && big && d[0] == t && d[1] == 3, "sender_rule_clock_range_error_state_unchanged");

            // Exhaustion within one ms borrows last + 1 with counter 0.
            long[] last = d;
            for (int i = 4; i <= 0xFFFF; i++) last = ctx.nextTsCtr();
            long[] borrowed = ctx.nextTsCtr();
            expect(last[0] == t && last[1] == 0xFFFF && borrowed[0] == t + 1 && borrowed[1] == 0
                   && ctx.leadMs() == 1, "sender_rule_exhaustion_borrows");

            // Exhaustion at the maximum timestamp is a ClockRangeError.
            SenderContext top = new SenderContext(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
            OstrakonSeal.setNowMsForTesting(OstrakonSeal.MAX_TIMESTAMP_MS);
            for (int i = 0; i <= 0xFFFF; i++) top.nextTsCtr();
            expect(throwsExactly(ClockRangeError.class, top::nextTsCtr), "sender_rule_exhaustion_at_max_ts");

            // encrypt() through a context surfaces ClockRangeError before any KEM work.
            KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
            OstrakonSeal.setNowMsForTesting(-7L);
            expect(throwsExactly(ClockRangeError.class, () -> ctx.encrypt(new byte[1], kp.pub, new byte[0])),
                   "sender_encrypt_clock_range_error");
        } finally {
            OstrakonSeal.setNowMsForTesting(null);
        }
    }

    /** Recipient key validity (TESS-00053): BadKey at import and again at encrypt. */
    static void testPublicKeyCanonical() {
        final byte s = OstrakonSeal.SUITE_MLKEM1024_AESGCM;
        KeyPair kp = OstrakonSeal.generateKeypair(s);
        byte[] bad = kp.pub.bytes.clone();
        bad[0] = (byte) 0x01;
        bad[1] = (byte) ((bad[1] & 0xf0) | 0x0d);  // first coefficient = 0xd01 = 3329 = q
        expect(throwsExactly(BadKey.class, () -> PublicKey.fromBytes(bad, s)), "pubkey_coefficient_eq_q_badkey");
        expect(throwsExactly(BadKey.class, () -> PublicKey.fromBytes(new byte[1567], s)), "pubkey_short_badkey");
        PublicKey ok = PublicKey.fromBytes(kp.pub.bytes, s);
        System.arraycopy(bad, 0, ok.bytes, 0, 2);   // mutate after import
        expect(throwsExactly(BadKey.class, () -> OstrakonSeal.encrypt(new byte[1], ok, s, new byte[0])),
               "encrypt_rechecks_pubkey_badkey");
    }
}
