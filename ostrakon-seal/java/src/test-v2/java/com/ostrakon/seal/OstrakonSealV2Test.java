// SPDX-License-Identifier: Apache-2.0

/*
 * OstrakonSeal v2 DRAFT — Java test suite (TSEAL-00096).
 *
 *   cd ostrakon-seal/java && make test-v2        (JDK 25+)
 *
 * 1. Every record of ../conformance/vectors-v2-draft/*.json, with the record
 *    semantics of the Python runner's v2 ops
 *    (tools/conformance/python/seal_v2_ops.py, seal_v2_epoch_ops.py), through
 *    the public API only, profile 0x02 included since TSEAL-00116; every SKIP
 *    must be listed in ALLOWED_SKIPS or the suite fails. The random-access ops of
 *    range.json (v2_open_range, v2_open_range_should_fail) run through
 *    openRandomAccess since TSEAL-00106, with the semantics of
 *    tools/conformance/python/seal_v2_range_ops.py.
 * 2. The byte-exact sealing KATs of vectors-v2-draft/unit/seal_kat.json,
 *    replayed through the package-private Seams (never public).
 * 3. Wycheproof: hpke_mlkem1024 decrypt and encap, c2sp chunked-encryption
 *    (Cobblestone-256), from tools/upstream-vectors/data/.
 * 4. Unit tests: flags, tamper, decapsulator identities and custody errors,
 *    named providers, hedged ML-DSA-87, openFile, epoch keys, profile 0x02
 *    (TSEAL-00116: the draft-ietf-hpke-pq KEM 0x0051 vector, the SunEC
 *    scalar-to-key path and its fail-closed checks, the scalar range check,
 *    round trips, rewrap, random access, epoch keys, custodian identities and
 *    custody errors, invalid points before any custodian call, BadKey for
 *    profile/key mismatches and wrong seed lengths), and the TSEAL-00102 fixes (internal AI adversarial review of the v2
 *    draft): tagged-mode bound, anonymous bound, supplied recipient kid,
 *    unverified trailers, epoch window/previous bundle/decapsulator, declared
 *    lengths, end-of-input before the final chunk, the openFile temporary file;
 *    random-access opening (TSEAL-00106: round trip over byte[] and channel
 *    sources, open failures, MAC before payload, bounds, spent reader,
 *    shrinking source, padding, signed structure only, read cap, threads).
 * 5. Interop with the Python reference through go/v2/testdata/py_interop.py
 *    (skipped without Python 3.11+ and cryptography >= 51 unless
 *    OSTRAKON_SEAL_V2_INTEROP=require; interpreter $OSTRAKON_PYTHON or python3).
 */
package com.ostrakon.seal;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.AlgorithmParameterSpec;
import java.util.*;
import java.util.zip.Inflater;
import javax.crypto.*;
import javax.crypto.spec.SecretKeySpec;
import com.ostrakon.seal.OstrakonSealV2.*;
import com.ostrakon.seal.OstrakonSealV2.Identity;   // not java.security.Identity

public class OstrakonSealV2Test {
    private static int gPass = 0, gFail = 0, gSkip = 0;

    static final Path VEC = Paths.get("../conformance/vectors-v2-draft");
    static final Path UPSTREAM = Paths.get("../../tools/upstream-vectors/data");

    /** Records this port does not run, by "file:name". Any other SKIP is a failure. */
    // Since TSEAL-00116 every profile 0x02 record runs; only the 4 GiB stream is opt-in.
    static final Map<String, String> ALLOWED_SKIPS = Map.of(
        "unit/seal_kat.json:synthetic_4gib_plus_17", "4 GiB stream; set OSTRAKON_SEAL_V2_LARGE=1 to run it");

    private static void expect(boolean ok, String name) {
        if (ok) { System.out.println("PASS " + name); gPass++; }
        else    { System.out.println("FAIL " + name); gFail++; }
    }

    private static void skip(String key, String why) {
        String allowed = ALLOWED_SKIPS.get(key);
        if (allowed == null) {
            System.out.println("FAIL " + key + " (unexpected skip: " + why + ")");
            gFail++;
        } else {
            System.out.println("SKIP " + key + " (" + allowed + ")");
            gSkip++;
        }
    }

    public static void main(String[] args) throws Exception {
        testVectorFiles();
        testSealKat();
        testWycheproofHpkeDecrypt();
        testWycheproofHpkeEncap();
        testWycheproofChunked();
        testRoundtripFlags();
        testTamperAndAd();
        testStreamArguments();
        testDecapsulatorIdentity();
        testCustodyErrors();
        testNamedProviders();
        testHedgedSigning();
        testOpenFile();
        testEpochFlow();
        testProfile2HpkePqVector();
        testProfile2ScalarPath();
        testProfile2RoundTrips();
        testProfile2Negatives();
        testProfile2Custodian();
        testProfile2Epoch();
        testSeamsNotPublic();
        testTaggedBound();
        testAnonymousBound();
        testRecipientKidOneIdentity();
        testUnverifiedTrailerSkipsBinding();
        testEpochReviewFixes();
        testDeclaredLength();
        testFinalChunkHeldUntilEof();
        testOpenFileTempFile();
        testMacBeforePayloadCountingSource();
        testByteAfterEndOfInput();
        testSealerFreshness();
        testRandomAccessRoundTrip();
        testRandomAccessOpenFailures();
        testRandomAccessSpentAndShrink();
        testRandomAccessPadding();
        testRandomAccessSigned();
        testRandomAccessArguments();
        testRandomAccessConcurrent();
        testRandomAccessChannelSources();
        testInteropPython();
        System.out.println();
        System.out.println(gPass + " passed, " + gFail + " failed, " + gSkip + " skipped (allow-listed)");
        if (gFail != 0) System.exit(1);
    }

    // ---- helpers ------------------------------------------------------------

    static byte[] hex(Object s) {
        String t = (String) s;
        return t == null || t.isEmpty() ? new byte[0] : HexFormat.of().parseHex(t);
    }

    static String hx(byte[] b) { return b == null ? null : HexFormat.of().formatHex(b); }

    static String sha512hex(byte[] b) { return hx(SealV2Primitives.sha512(b)); }

    @SuppressWarnings("unchecked")
    static Map<String, Object> m(Object o) { return (Map<String, Object>) o; }

    @SuppressWarnings("unchecked")
    static List<Object> l(Object o) { return (List<Object>) o; }

    static int i(Object o) { return (int) (long) (Long) o; }

    static final class Skip extends RuntimeException {
        private static final long serialVersionUID = 1L;
        Skip(String m) { super(m); }
    }

    static String kind(Throwable e) {
        if (e instanceof InvalidFormat) return "INVALID_FORMAT";
        if (e instanceof BadKey) return "BAD_KEY";
        if (e instanceof NoMatchingRecipient) return "NO_MATCHING_RECIPIENT";
        if (e instanceof CustodyError) return "CUSTODY_ERROR";
        if (e instanceof DecryptionError) return "DECRYPT_FAILED";
        if (e instanceof SignerError) return "SIGNER_ERROR";
        return "UNEXPECTED_" + e.getClass().getSimpleName() + ": " + e.getMessage();
    }

    static List<Identity> ids(Object specs) {
        List<Identity> out = new ArrayList<>();
        for (Object o : l(specs)) out.add(Identity.fromSeed(i(m(o).get("profile")), hex(m(o).get("seed_hex"))));
        return out;
    }

    static RecipientPublicKey recipient(Map<String, Object> spec) {
        return RecipientPublicKey.fromBytes(i(spec.get("profile")), hex(spec.get("public_key_hex")));
    }

    static List<SignerPublicKey> signers(Object hexes) {
        List<SignerPublicKey> out = new ArrayList<>();
        for (Object h : l(hexes)) out.add(SignerPublicKey.fromBytes(hex(h)));
        return out;
    }

    static OpenOptions openOpts(Map<String, Object> rec) {
        OpenOptions o = new OpenOptions();
        if (rec.containsKey("trusted_signers_hex")) o.trustedSigners(signers(rec.get("trusted_signers_hex")));
        if (Boolean.TRUE.equals(rec.get("require_signer"))) o.requireSigner(true);
        if (rec.containsKey("recipient_kid_hex")) o.recipientKid(hex(rec.get("recipient_kid_hex")));
        if (rec.containsKey("max_anonymous_stanzas")) o.maxAnonymousStanzas(i(rec.get("max_anonymous_stanzas")));
        return o;
    }

    static boolean plaintextMatches(byte[] pt, Map<String, Object> exp) {
        if (exp.containsKey("plaintext_hex")) return hx(pt).equals(exp.get("plaintext_hex"));
        return sha512hex(pt).equals(exp.get("plaintext_sha512"));
    }

    static Map<String, Object> resultFields(OpenResult r, byte[] pt) {
        Map<String, Object> g = new HashMap<>();
        g.put("plaintext_hex", hx(pt));
        g.put("plaintext_sha512", sha512hex(pt));
        g.put("profile", (long) r.profile);
        g.put("flags", (long) r.flags);
        g.put("ts_ms", r.tsMs);
        g.put("nrecip", (long) r.nrecip);
        g.put("recipient_kid_hex", hx(r.recipientKid()));
        g.put("message_length", r.messageLength);
        g.put("signer", r.signer.toString());
        g.put("signer_kid_hex", hx(r.signerKid()));
        return g;
    }

    static String diff(Map<String, Object> got, Map<String, Object> want) {
        StringBuilder b = new StringBuilder();
        for (Map.Entry<String, Object> e : want.entrySet()) {
            Object g = got.get(e.getKey());
            if (!Objects.equals(g, e.getValue())) {
                String gs = String.valueOf(g), ws = String.valueOf(e.getValue());
                b.append(e.getKey()).append(": got=").append(gs, 0, Math.min(64, gs.length()))
                    .append(" want=").append(ws, 0, Math.min(64, ws.length())).append("; ");
            }
        }
        return b.length() == 0 ? null : b.toString();
    }

    /** Counts what reaches the output, so a failed open's released bytes can be bounded. */
    static final class CountingOut extends ByteArrayOutputStream {}

    // ---- 1. vector files ---------------------------------------------------------

    interface Handler {
        String run(Map<String, Object> rec) throws Exception;
    }

    static final Map<String, Handler> OPS = new HashMap<>();
    static {
        OPS.put("v2_open", OstrakonSealV2Test::runOpen);
        OPS.put("v2_open_should_fail", OstrakonSealV2Test::runOpenShouldFail);
        OPS.put("v2_inspect", OstrakonSealV2Test::runInspect);
        OPS.put("v2_inspect_should_fail", OstrakonSealV2Test::runInspectShouldFail);
        OPS.put("v2_rewrap_then_open", OstrakonSealV2Test::runRewrapThenOpen);
        OPS.put("v2_rewrap_should_fail", OstrakonSealV2Test::runRewrapShouldFail);
        OPS.put("v2_seal_open", OstrakonSealV2Test::runSealOpen);
        OPS.put("v2_seal_should_fail", OstrakonSealV2Test::runSealShouldFail);
        OPS.put("v2_key_id", OstrakonSealV2Test::runKeyId);
        OPS.put("v2_identity_from_seed", OstrakonSealV2Test::runIdentityFromSeed);
        OPS.put("v2_identity_should_fail", OstrakonSealV2Test::runIdentityShouldFail);
        OPS.put("v2_signer_from_seed", OstrakonSealV2Test::runSignerFromSeed);
        OPS.put("v2_recipient_key", OstrakonSealV2Test::runRecipientKey);
        OPS.put("v2_recipient_key_should_fail", OstrakonSealV2Test::runRecipientKeyShouldFail);
        OPS.put("v2_padme", OstrakonSealV2Test::runPadme);
        OPS.put("v2_epoch_recipient", OstrakonSealV2Test::runEpochRecipient);
        OPS.put("v2_epoch_recipient_should_fail", OstrakonSealV2Test::runEpochRecipientShouldFail);
        OPS.put("v2_epoch_identity_should_fail", OstrakonSealV2Test::runEpochIdentityShouldFail);
        OPS.put("v2_epoch_open", OstrakonSealV2Test::runEpochOpen);
        OPS.put("v2_epoch_open_should_fail", OstrakonSealV2Test::runEpochOpenShouldFail);
        OPS.put("v2_epoch_rewrap_then_open", OstrakonSealV2Test::runEpochRewrapThenOpen);
        OPS.put("v2_open_range", OstrakonSealV2Test::runOpenRange);
        OPS.put("v2_open_range_should_fail", OstrakonSealV2Test::runOpenRangeShouldFail);
    }

    static List<Map<String, Object>> records(Path p) throws IOException {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object o : l(Json.parse(Files.readString(p, StandardCharsets.UTF_8)))) out.add(m(o));
        // Envelopes spelled as slices of other records' envelopes (TSEAL-00070).
        Map<String, byte[]> byName = new HashMap<>();
        for (Map<String, Object> r : out) if (r.containsKey("envelope_hex")) byName.put((String) r.get("name"), hex(r.get("envelope_hex")));
        for (Map<String, Object> r : out) {
            if (!r.containsKey("envelope_segments")) continue;
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            for (Object so : l(r.get("envelope_segments"))) {
                Map<String, Object> s = m(so);
                if (s.containsKey("hex")) b.writeBytes(hex(s.get("hex")));
                else b.writeBytes(Arrays.copyOfRange(byName.get((String) s.get("from")), i(s.get("start")), i(s.get("end"))));
            }
            r.put("envelope_hex", hx(b.toByteArray()));
        }
        return out;
    }

    static void testVectorFiles() throws Exception {
        List<Path> files = new ArrayList<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(VEC, "*.json")) {
            for (Path p : ds) files.add(p);
        }
        Collections.sort(files);
        expect(files.size() >= 10, "vectors_v2_draft_files_present (" + files.size() + ")");
        for (Path f : files) {
            String file = f.getFileName().toString();
            int pass = 0, fail = 0, skipped = 0;
            for (Map<String, Object> rec : records(f)) {
                String name = (String) rec.get("name");
                if ("doc".equals(name)) continue;
                String key = file + ":" + name;
                Handler h = OPS.get((String) rec.get("op"));
                if (h == null) {
                    expect(false, key + " (unknown op " + rec.get("op") + ")");
                    fail++;
                    continue;
                }
                String err;
                try {
                    err = h.run(rec);
                } catch (Skip s) {
                    skip(key, s.getMessage());
                    skipped++;
                    continue;
                } catch (Exception e) {
                    err = "raised " + e;
                }
                if (err != null) System.out.println("  " + key + ": " + err);
                expect(err == null, key);
                if (err == null) pass++; else fail++;
            }
            System.out.println("  " + file + ": " + pass + " pass, " + fail + " fail, " + skipped + " skip");
        }
    }

    static String runOpen(Map<String, Object> rec) throws Exception {
        byte[] env = hex(rec.get("envelope_hex"));
        byte[] ad = hex(rec.get("expected_ad_hex"));
        List<Identity> ids;
        OpenResult r;
        CountingOut out = new CountingOut();
        try {
            ids = ids(rec.get("identities"));
            r = OstrakonSealV2.openStream(new ByteArrayInputStream(env), out, ids, ad, openOpts(rec));
        } catch (SealV2Error e) {
            kind(e);
            return "raised " + e;
        }
        String d = diff(resultFields(r, out.toByteArray()), m(rec.get("expected")));
        if (d != null) return d;
        Opened o = OstrakonSealV2.open(env, ids, ad, openOpts(rec));
        if (!Arrays.equals(o.message, out.toByteArray()) || !Objects.equals(resultFields(o.result, o.message),
                resultFields(r, out.toByteArray()))) {
            return "open disagrees with openStream";
        }
        return null;
    }

    static String runOpenShouldFail(Map<String, Object> rec) throws Exception {
        byte[] env = hex(rec.get("envelope_hex"));
        byte[] ad = hex(rec.get("expected_ad_hex"));
        String want = (String) rec.get("error_kind");
        List<Identity> ids = ids(rec.get("identities"));
        CountingOut out = new CountingOut();
        String got;
        try {
            OstrakonSealV2.openStream(new ByteArrayInputStream(env), out, ids, ad, openOpts(rec));
            return "expected " + want + ", opened " + out.size() + " bytes";
        } catch (RuntimeException e) {
            got = kind(e);
        }
        if (!got.equals(want)) return "got=" + got + " want=" + want;
        long max = (Long) rec.get("max_released_bytes");
        if (out.size() > max) return "released " + out.size() + " bytes before failing, max " + max;
        try {
            OstrakonSealV2.open(env, ids, ad, openOpts(rec));
            return "open returned plaintext";
        } catch (RuntimeException e) {
            if (!kind(e).equals(want)) return "open got=" + kind(e) + " want=" + want;
        }
        return null;
    }

    static String runInspect(Map<String, Object> rec) {
        byte[] env = hex(rec.get("envelope_hex"));
        List<RecipientPublicKey> rs = new ArrayList<>();
        for (Object o : l(rec.get("recipients"))) rs.add(recipient(m(o)));
        Inspection i = OstrakonSealV2.inspect(env, rs);
        Map<String, Object> g = new HashMap<>();
        g.put("ts_ms", i.tsMs);
        g.put("profile", (long) i.profile);
        g.put("flags", (long) i.flags);
        g.put("signed", i.signed);
        g.put("anonymous", i.anonymous);
        g.put("padded", i.padded);
        g.put("nrecip", (long) i.nrecip);
        List<Object> tags = new ArrayList<>();
        for (byte[] t : i.tags()) tags.add(hx(t));
        g.put("tags_hex", tags);
        g.put("ad_hex", hx(i.ad()));
        g.put("header_length", (long) i.headerLength);
        g.put("payload_length", i.payloadLength);
        List<Object> ms = new ArrayList<>();
        for (List<Integer> mm : i.matchingStanzas()) {
            List<Object> x = new ArrayList<>();
            for (int k : mm) x.add((long) k);
            ms.add(x);
        }
        g.put("matching_stanzas", ms);
        return diff(g, m(rec.get("expected")));
    }

    static String runInspectShouldFail(Map<String, Object> rec) {
        String want = (String) rec.get("error_kind");
        try {
            OstrakonSealV2.inspect(hex(rec.get("envelope_hex")), List.of());
            return "expected " + want + ", parsed";
        } catch (RuntimeException e) {
            String got = kind(e);
            return got.equals(want) ? null : "got=" + got + " want=" + want;
        }
    }

    static String runRewrapThenOpen(Map<String, Object> rec) {
        byte[] env = hex(rec.get("envelope_hex"));
        byte[] ad = hex(rec.get("expected_ad_hex"));
        Map<String, Object> exp = m(rec.get("expected"));
        List<Identity> opener = ids(rec.get("identities"));
        List<Identity> newIds = ids(rec.get("new_recipients"));
        List<RecipientPublicKey> pks = new ArrayList<>();
        for (Identity id : newIds) pks.add(id.publicKey());
        byte[] nw = OstrakonSealV2.rewrap(env, opener, pks);
        Inspection hOld = OstrakonSealV2.inspect(env, List.of()), hNew = OstrakonSealV2.inspect(nw, List.of());
        if (!Arrays.equals(Arrays.copyOfRange(env, hOld.headerLength, env.length), Arrays.copyOfRange(nw, hNew.headerLength, nw.length))) {
            return "payload bytes changed by rewrap";
        }
        if (!Arrays.equals(env, 0, 14, nw, 0, 14)) return "FIXED prefix changed by rewrap";
        if (hNew.nrecip != (Long) exp.get("nrecip") || hNew.anonymous != hOld.anonymous) return "nrecip/anonymous";
        for (int k = 0; k < newIds.size(); k++) {
            Opened o;
            try {
                o = OstrakonSealV2.open(nw, List.of(newIds.get(k)), ad, openOpts(rec));
            } catch (SealV2Error e) {
                return "new recipient " + k + " failed: " + kind(e);
            }
            if (!plaintextMatches(o.message, exp)) return "new recipient " + k + ": plaintext differs";
            if (exp.containsKey("signer") && !o.result.signer.toString().equals(exp.get("signer"))) return "signer " + o.result.signer;
        }
        if (rec.containsKey("dropped_identities")) {
            List<Identity> dropped = ids(rec.get("dropped_identities"));
            for (int k = 0; k < dropped.size(); k++) {
                try {
                    OstrakonSealV2.open(nw, List.of(dropped.get(k)), ad, null);
                    return "dropped identity " + k + " still opens";
                } catch (SealV2Error e) {
                    if (!kind(e).equals(rec.get("dropped_error_kind"))) return "dropped " + k + ": got=" + kind(e);
                }
            }
        }
        return null;
    }

    static String runRewrapShouldFail(Map<String, Object> rec) {
        String want = (String) rec.get("error_kind");
        try {
            List<Identity> opener = ids(rec.get("identities"));
            List<RecipientPublicKey> nw = new ArrayList<>();
            for (Object o : l(rec.get("new_recipients"))) nw.add(recipient(m(o)));
            OstrakonSealV2.rewrap(hex(rec.get("envelope_hex")), opener, nw);
            return "expected " + want + ", re-wrapped";
        } catch (RuntimeException e) {
            String got = kind(e);
            return got.equals(want) ? null : "got=" + got + " want=" + want;
        }
    }

    static SealOptions sealOpts(Map<String, Object> rec) {
        SealOptions o = new SealOptions().tsMs((Long) rec.get("ts_ms"));
        if (Boolean.TRUE.equals(rec.get("pad"))) o.pad(true);
        if (Boolean.TRUE.equals(rec.get("anonymous"))) o.anonymous(true);
        if (rec.containsKey("signer_seed_hex")) o.signer(SignerKey.fromSeed(hex(rec.get("signer_seed_hex"))));
        if (rec.containsKey("signer_recipient_kids_hex")) {
            List<byte[]> kids = new ArrayList<>();
            for (Object k : l(rec.get("signer_recipient_kids_hex"))) kids.add(hex(k));
            o.signerRecipientKids(kids);
        }
        return o;
    }

    static String runSealOpen(Map<String, Object> rec) {
        byte[] msg = hex(rec.get("message_hex"));
        byte[] ad = hex(rec.get("ad_hex"));
        Map<String, Object> exp = m(rec.get("expected"));
        int profile = i(rec.get("profile"));
        List<RecipientPublicKey> rs = new ArrayList<>();
        for (Object o : l(rec.get("recipients"))) rs.add(recipient(m(o)));
        SealOptions so = sealOpts(rec);
        byte[][] envs = new byte[2][];
        try {
            for (int k = 0; k < 2; k++) envs[k] = OstrakonSealV2.seal(msg, rs, ad, profile, so);
        } catch (SealV2Error e) {
            kind(e);
            return "raised " + e;
        }
        if (Arrays.equals(envs[0], envs[1])) return "two seals produced identical envelopes";
        for (byte[] env : envs) {
            Inspection i = OstrakonSealV2.inspect(env, rs);
            if (i.profile != profile || i.flags != (Long) exp.get("flags") || i.nrecip != (Long) exp.get("nrecip")
                    || i.tsMs != (Long) rec.get("ts_ms") || !Arrays.equals(i.ad(), ad)) {
                return "header fields";
            }
            if (!i.anonymous) {
                List<Integer> all = new ArrayList<>();
                for (List<Integer> mm : i.matchingStanzas()) all.addAll(mm);
                Collections.sort(all);
                List<Integer> want = new ArrayList<>();
                for (int k = 0; k < i.nrecip; k++) want.add(k);
                if (!all.equals(want)) return "stanza tags do not match the recipients: " + i.matchingStanzas();
            }
            if (exp.containsKey("envelope_length") && env.length != (Long) exp.get("envelope_length")) {
                return "length " + env.length + " want " + exp.get("envelope_length");
            }
            OpenOptions oo = new OpenOptions();
            if (so.signer != null) oo.trustedSigners(List.of(so.signer.publicKey()));
            for (Identity id : ids(rec.get("identities"))) {
                Opened o;
                try {
                    o = OstrakonSealV2.open(env, List.of(id), ad, oo);
                } catch (SealV2Error e) {
                    return "open failed: " + kind(e);
                }
                if (!Arrays.equals(o.message, msg) || !o.result.signer.toString().equals(exp.get("signer"))) {
                    return "open: plaintext or signer (" + o.result.signer + ") differs";
                }
            }
        }
        return null;
    }

    static String runSealShouldFail(Map<String, Object> rec) {
        String want = (String) rec.get("error_kind");
        byte[] ad = rec.containsKey("ad_zero_length") ? new byte[i(rec.get("ad_zero_length"))] : hex(rec.get("ad_hex"));
        try {
            List<RecipientPublicKey> rs = new ArrayList<>();
            for (Object o : l(rec.get("recipients"))) rs.add(recipient(m(o)));
            OstrakonSealV2.seal("m".getBytes(StandardCharsets.US_ASCII), rs, ad, i(rec.get("profile")), sealOpts(rec));
            return "expected " + want + ", sealed";
        } catch (RuntimeException e) {
            String got = kind(e);
            return got.equals(want) ? null : "got=" + got + " want=" + want;
        }
    }

    static String runKeyId(Map<String, Object> rec) {
        byte[] data = hex(rec.get("public_key_hex"));
        byte[] got = "signer".equals(rec.get("key_kind"))
            ? SignerPublicKey.fromBytes(data).keyId()
            : RecipientPublicKey.fromBytes(i(rec.get("profile")), data).keyId();
        return hx(got).equals(rec.get("expected_hex")) ? null : "got=" + hx(got);
    }

    static String runIdentityFromSeed(Map<String, Object> rec) {
        byte[] pk = Identity.fromSeed(i(rec.get("profile")), hex(rec.get("seed_hex"))).publicKey().toBytes();
        return hx(pk).equals(rec.get("expected_public_key_hex")) ? null : "public key differs";
    }

    static String runIdentityShouldFail(Map<String, Object> rec) {
        try {
            Identity.fromSeed(i(rec.get("profile")), hex(rec.get("seed_hex")));
            return "expected " + rec.get("error_kind") + ", imported";
        } catch (RuntimeException e) {
            String got = kind(e);
            return got.equals(rec.get("error_kind")) ? null : "got=" + got;
        }
    }

    static String runSignerFromSeed(Map<String, Object> rec) {
        SignerKey s = SignerKey.fromSeed(hex(rec.get("seed_hex")));
        if (!hx(s.publicKey().toBytes()).equals(rec.get("expected_public_key_hex"))) return "public key differs";
        if (!hx(s.publicKey().keyId()).equals(rec.get("expected_key_id_hex"))) return "key id differs";
        return null;
    }

    static String runRecipientKey(Map<String, Object> rec) {
        String got = hx(recipient(rec).keyId());
        return got.equals(rec.get("expected_key_id_hex")) ? null : "key id got=" + got;
    }

    static String runRecipientKeyShouldFail(Map<String, Object> rec) {
        try {
            recipient(rec);
            return "expected " + rec.get("error_kind") + ", imported";
        } catch (RuntimeException e) {
            String got = kind(e);
            return got.equals(rec.get("error_kind")) ? null : "got=" + got;
        }
    }

    static String runPadme(Map<String, Object> rec) {
        long got = OstrakonSealV2.padme((Long) rec.get("length"));
        return got == (Long) rec.get("expected") ? null : "got=" + got;
    }

    // Epoch ops (vectors-v2-draft/epoch.json; seal_v2_epoch_ops.py semantics).

    static RecipientPublicKey epochRecipientOf(Map<String, Object> rec) {
        Map<String, Object> ep = m(rec.get("epoch"));
        long maxLifetime = ep.containsKey("max_lifetime") ? (Long) ep.get("max_lifetime") : OstrakonSealV2.DEFAULT_EPOCH_MAX_LIFETIME;
        long minSeq = ep.containsKey("min_seq") ? (Long) ep.get("min_seq") : 0;
        byte[] previous = ep.containsKey("previous_bundle_hex") ? hex(ep.get("previous_bundle_hex")) : null;
        return OstrakonSealV2.epochRecipient(hex(ep.get("bundle_hex")), signers(ep.get("pinned_hex")), i(rec.get("profile")),
            (Long) ep.get("now"), maxLifetime, minSeq, previous);
    }

    static Identity epochIdentity(Map<String, Object> ep) {
        return Identity.fromEpochSeed(hex(ep.get("seed_hex")), hex(ep.get("bundle_hex")), signers(ep.get("pinned_hex")));
    }

    static OpenOptions epochOpenOpts(Map<String, Object> rec) {
        OpenOptions o = new OpenOptions();
        if (rec.containsKey("trusted_signers_hex")) o.trustedSigners(signers(rec.get("trusted_signers_hex")));
        if (rec.containsKey("recipient_kid_hex")) o.recipientKid(hex(rec.get("recipient_kid_hex")));
        return o;
    }

    static String runEpochRecipient(Map<String, Object> rec) {
        RecipientPublicKey r = epochRecipientOf(rec);
        EpochBundle b = EpochBundle.fromBytes(hex(m(rec.get("epoch")).get("bundle_hex")));
        Map<String, Object> g = new HashMap<>();
        g.put("identity_kid_hex", hx(r.epochIdentityKid()));
        g.put("not_before", b.notBefore);
        g.put("not_after", b.notAfter);
        g.put("seq", b.seq);
        g.put("epoch_public_key_hex", hx(r.toBytes()));
        g.put("epoch_key_id_hex", hx(r.keyId()));
        return diff(g, m(rec.get("expected")));
    }

    static String runEpochRecipientShouldFail(Map<String, Object> rec) {
        try {
            epochRecipientOf(rec);
            return "expected " + rec.get("error_kind") + ", accepted";
        } catch (RuntimeException e) {
            String got = kind(e);
            return got.equals(rec.get("error_kind")) ? null : "got=" + got;
        }
    }

    static String runEpochIdentityShouldFail(Map<String, Object> rec) {
        try {
            epochIdentity(m(rec.get("epoch")));
            return "expected " + rec.get("error_kind") + ", imported";
        } catch (RuntimeException e) {
            String got = kind(e);
            return got.equals(rec.get("error_kind")) ? null : "got=" + got;
        }
    }

    static String runEpochOpen(Map<String, Object> rec) {
        Identity id = epochIdentity(m(rec.get("epoch")));
        Opened o = OstrakonSealV2.open(hex(rec.get("envelope_hex")), List.of(id), hex(rec.get("expected_ad_hex")), epochOpenOpts(rec));
        Map<String, Object> exp = m(rec.get("expected"));
        if (!plaintextMatches(o.message, exp)) return "plaintext differs";
        Map<String, Object> g = new HashMap<>();
        g.put("recipient_kid_hex", hx(o.result.recipientKid()));
        g.put("signer", o.result.signer.toString());
        g.put("message_length", o.result.messageLength);
        g.put("plaintext_hex", hx(o.message));
        g.put("plaintext_sha512", sha512hex(o.message));
        return diff(g, exp);
    }

    static String runEpochOpenShouldFail(Map<String, Object> rec) {
        String want = (String) rec.get("error_kind");
        try {
            Identity id = epochIdentity(m(rec.get("epoch")));
            OstrakonSealV2.open(hex(rec.get("envelope_hex")), List.of(id), hex(rec.get("expected_ad_hex")), epochOpenOpts(rec));
            return "expected " + want + ", opened";
        } catch (RuntimeException e) {
            String got = kind(e);
            return got.equals(want) ? null : "got=" + got + " want=" + want;
        }
    }

    static String runEpochRewrapThenOpen(Map<String, Object> rec) {
        Map<String, Object> ep = m(rec.get("epoch"));
        Map<String, Object> exp = m(rec.get("expected"));
        byte[] ad = hex(rec.get("expected_ad_hex"));
        Identity id = epochIdentity(ep);
        Identity archive = ids(List.of(ep.get("archive"))).get(0);
        byte[] env = hex(rec.get("envelope_hex"));
        byte[] arch = OstrakonSealV2.rewrap(env, List.of(id), List.of(archive.publicKey()));
        byte[] record = id.recipientKid();
        OpenOptions oo = epochOpenOpts(rec).recipientKid(record).requireSigner(true);
        Opened o = OstrakonSealV2.open(arch, List.of(archive), ad, oo);
        if (!hx(record).equals(exp.get("archive_recipient_kid_hex"))) return "archive record kid differs";
        if (!plaintextMatches(o.message, exp) || !o.result.signer.toString().equals(exp.get("signer"))) return "archive open differs";
        int h1 = OstrakonSealV2.inspect(env, List.of()).headerLength, h2 = OstrakonSealV2.inspect(arch, List.of()).headerLength;
        if (!Arrays.equals(Arrays.copyOfRange(env, h1, env.length), Arrays.copyOfRange(arch, h2, arch.length))) {
            return "payload bytes changed by rewrap";
        }
        try {
            OstrakonSealV2.open(arch, List.of(archive), ad, epochOpenOpts(rec));
            return "archive open without the recorded kid succeeded";
        } catch (SealV2Error e) {
            if (!kind(e).equals(exp.get("without_record_error_kind"))) return "without record: got=" + kind(e);
        }
        return null;
    }

    // ---- range.json: random-access opening (TSEAL-00106) ---------------------------
    //
    // Semantics of tools/conformance/python/seal_v2_range_ops.py: every read of
    // "reads" returns exactly its bytes; with "fail_read" (should_fail only) the
    // open and the reads succeed, then that read fails with error_kind and the
    // reader is spent; without it the open itself fails with error_kind.

    /** An in-memory SeekableByteChannel whose size the test can shrink. */
    static class MemChannel implements java.nio.channels.SeekableByteChannel {
        byte[] data;
        long pos;
        boolean open = true;
        MemChannel(byte[] data) { this.data = data; }
        @Override public int read(java.nio.ByteBuffer dst) {
            if (pos >= data.length) return -1;
            int n = (int) Math.min(dst.remaining(), data.length - pos);
            dst.put(data, (int) pos, n);
            pos += n;
            return n;
        }
        @Override public int write(java.nio.ByteBuffer src) { throw new java.nio.channels.NonWritableChannelException(); }
        @Override public long position() { return pos; }
        @Override public MemChannel position(long p) { pos = p; return this; }
        @Override public long size() { return data.length; }
        @Override public MemChannel truncate(long size) {
            if (size < data.length) data = Arrays.copyOf(data, (int) size);
            return this;
        }
        @Override public boolean isOpen() { return open; }
        @Override public void close() { open = false; }
    }

    static long lg(Object o) { return (Long) o; }

    static String rangeReads(RandomAccessReader r, Object reads) {
        for (Object o : l(reads)) {
            Map<String, Object> rd = m(o);
            byte[] got = r.readAt(lg(rd.get("offset")), i(rd.get("length")));
            if (!plaintextMatches(got, rd)) {
                return "read " + rd.get("offset") + "+" + rd.get("length") + ": plaintext differs (" + got.length + " bytes)";
            }
        }
        return null;
    }

    static String runOpenRange(Map<String, Object> rec) throws Exception {
        byte[] env = hex(rec.get("envelope_hex"));
        byte[] ad = hex(rec.get("expected_ad_hex"));
        List<Identity> ids = ids(rec.get("identities"));
        for (int src = 0; src < 2; src++) {
            RandomAccessReader r;
            try {
                r = src == 0 ? OstrakonSealV2.openRandomAccess(env, ids, ad, null)
                             : OstrakonSealV2.openRandomAccess(new MemChannel(env), ids, ad, null);
            } catch (SealV2Error e) {
                kind(e);
                return "raised " + e;
            }
            Map<String, Object> g = new HashMap<>();
            g.put("message_length", r.messageLength());
            g.put("signed", r.signed);
            g.put("profile", (long) r.profile);
            g.put("flags", (long) r.flags);
            g.put("nrecip", (long) r.nrecip);
            g.put("recipient_kid_hex", hx(r.recipientKid()));
            String d = diff(g, m(rec.get("expected")));
            if (d == null) d = rangeReads(r, m(rec.get("range")).get("reads"));
            if (d != null) return (src == 0 ? "byte[]: " : "channel: ") + d;
        }
        return null;
    }

    static String runOpenRangeShouldFail(Map<String, Object> rec) throws Exception {
        byte[] env = hex(rec.get("envelope_hex"));
        byte[] ad = hex(rec.get("expected_ad_hex"));
        String want = (String) rec.get("error_kind");
        List<Identity> ids = ids(rec.get("identities"));
        Map<String, Object> rng = rec.containsKey("range") ? m(rec.get("range")) : Map.of();
        if (!rng.containsKey("fail_read")) {
            try {
                OstrakonSealV2.openRandomAccess(env, ids, ad, null);
                return "expected " + want + ", opened";
            } catch (RuntimeException e) {
                String got = kind(e);
                return got.equals(want) ? null : "got=" + got + " want=" + want;
            }
        }
        RandomAccessReader r;
        try {
            r = OstrakonSealV2.openRandomAccess(env, ids, ad, null);
            String d = rangeReads(r, rng.get("reads"));
            if (d != null) return d;
        } catch (SealV2Error e) {
            return "open or read raised " + kind(e);
        }
        Map<String, Object> fr = m(rng.get("fail_read"));
        try {
            r.readAt(lg(fr.get("offset")), i(fr.get("length")));
            return "expected " + want + ", read succeeded";
        } catch (RuntimeException e) {
            if (!kind(e).equals(want)) return "got=" + kind(e) + " want=" + want;
        }
        try {
            r.readAt(0, 1);
            return "reader not spent after a failed read";
        } catch (DecryptionError e) {
            // spent
        }
        return null;
    }

    // ---- 2. byte-exact sealing KATs through the package-private seams -----------

    static OstrakonSealV2.Seams katSeams(Map<String, Object> rec) {
        byte[] fk = hex(rec.get("file_key_hex"));
        byte[] salt = hex(rec.get("salt_hex"));
        List<Object> order = l(rec.get("order"));
        Iterator<Object> stanzas = l(rec.get("stanzas_hex")).iterator();
        byte[] sig = rec.containsKey("signature_hex") ? hex(rec.get("signature_hex")) : null;
        return new OstrakonSealV2.Seams() {
            @Override public byte[] fileKey() { return fk.clone(); }
            @Override public byte[] salt() { return salt.clone(); }
            @Override public void shuffle(List<RecipientPublicKey> lst) {
                List<RecipientPublicKey> c = new ArrayList<>(lst);
                for (int k = 0; k < c.size(); k++) lst.set(k, c.get(i(order.get(k))));
            }
            @Override public byte[] makeStanza(byte[] f, RecipientPublicKey r, byte[] fixed, boolean anon) {
                return hex(stanzas.next());
            }
            @Override public byte[] sign(SignerKey k, byte[] msg) {
                if (sig == null) throw new AssertionError("unexpected signature");
                return sig;
            }
        };
    }

    static void testSealKat() throws Exception {
        for (Map<String, Object> rec : records(VEC.resolve("unit/seal_kat.json"))) {
            String name = (String) rec.get("name");
            if ("doc".equals(name)) continue;
            String key = "unit/seal_kat.json:" + name;
            List<Identity> recips = ids(rec.get("recipients"));
            List<RecipientPublicKey> pks = new ArrayList<>();
            for (Identity id : recips) pks.add(id.publicKey());
            SealOptions so = sealOpts(rec);
            int profile = i(rec.get("profile"));
            byte[] ad = hex(rec.get("ad_hex"));
            if (rec.containsKey("message_generator")) {
                if (!"1".equals(System.getenv("OSTRAKON_SEAL_V2_LARGE"))) {
                    skip(key, "large");
                    continue;
                }
                expect(syntheticRoundTrip(rec, recips.get(0), pks, ad, profile, so), key);
                continue;
            }
            byte[] msg = hex(rec.get("message_hex"));
            byte[] env = OstrakonSealV2.sealWith(msg, pks, ad, profile, so, katSeams(rec));
            boolean ok = hx(env).equals(rec.get("expected_envelope_hex"));
            OpenOptions oo = new OpenOptions();
            if (so.signer != null) oo.trustedSigners(List.of(so.signer.publicKey()));
            for (Identity id : recips) {
                Opened o = OstrakonSealV2.open(env, List.of(id), ad, oo);
                ok &= Arrays.equals(o.message, msg);
            }
            expect(ok, key);
        }
    }

    /** synthetic_4gib_plus_17: seal a 2^32 + 17-byte stream through the seams and open it, hashing both sides. */
    static boolean syntheticRoundTrip(Map<String, Object> rec, Identity id, List<RecipientPublicKey> pks, byte[] ad,
                                      int profile, SealOptions so) throws Exception {
        long n = (Long) rec.get("message_length");
        InputStream gen = new InputStream() {
            long pos;
            @Override public int read() { return pos < n ? (int) (pos++ % 251) : -1; }
            @Override public int read(byte[] b, int off, int len) {
                if (pos >= n) return -1;
                int k = (int) Math.min(len, n - pos);
                for (int j = 0; j < k; j++) b[off + j] = (byte) ((pos + j) % 251);
                pos += k;
                return k;
            }
        };
        MessageDigest envHash = MessageDigest.getInstance("SHA-512"), msgHash = MessageDigest.getInstance("SHA-512");
        long[] envLen = { 0 }, msgLen = { 0 };
        PipedInputStream pin = new PipedInputStream(1 << 20);
        PipedOutputStream pout = new PipedOutputStream(pin);
        OutputStream tee = new FilterOutputStream(pout) {
            @Override public void write(byte[] b, int off, int len) throws IOException {
                envHash.update(b, off, len);
                envLen[0] += len;
                out.write(b, off, len);
            }
        };
        Throwable[] err = { null };
        Thread t = new Thread(() -> {
            try (OutputStream o = tee) {
                SealOptions c = so.length(n);
                OstrakonSealV2.sealStreamWith(gen, o, pks, ad, profile, c, katSeams(rec));
            } catch (Throwable e) {
                err[0] = e;
            }
        });
        t.start();
        OutputStream sink = new OutputStream() {
            @Override public void write(int b) { throw new UnsupportedOperationException(); }
            @Override public void write(byte[] b, int off, int len) {
                msgHash.update(b, off, len);
                msgLen[0] += len;
            }
        };
        OpenResult r = OstrakonSealV2.openStream(new BufferedInputStream(pin, 1 << 20), sink, List.of(id), ad, null);
        t.join();
        if (err[0] != null) throw new RuntimeException(err[0]);
        return r.messageLength == n && msgLen[0] == n
            && hx(msgHash.digest()).equals(rec.get("expected_message_sha512"))
            && envLen[0] == (Long) rec.get("expected_envelope_length")
            && hx(envHash.digest()).equals(rec.get("expected_envelope_sha512"));
    }

    // ---- 3. Wycheproof ----------------------------------------------------------

    static List<String[]> dataFile(String name) throws IOException {
        List<String[]> out = new ArrayList<>();
        for (String line : Files.readAllLines(UPSTREAM.resolve(name), StandardCharsets.UTF_8)) {
            if (line.isBlank() || line.startsWith("#")) continue;
            out.add(line.trim().split("\\s+"));
        }
        return out;
    }

    static byte[] unhx(String s) { return "-".equals(s) ? new byte[0] : HexFormat.of().parseHex(s); }

    static void testWycheproofHpkeDecrypt() throws Exception {
        List<String[]> recs = dataFile("wycheproof-hpke-mlkem1024-decrypt.txt");
        boolean ok = recs.size() == 45;
        int valid = 0, invalid = 0;
        for (String[] r : recs) {
            Identity id = Identity.fromSeed(OstrakonSealV2.PROFILE_MLKEM1024, unhx(r[3]));
            byte[] ss = id.decapsulate(unhx(r[6]));
            byte[] got = ss == null ? null : SealV2Primitives.hpkeOpenWithSecret(0x0042, ss, unhx(r[4]), unhx(r[5]), unhx(r[7]));
            byte[] pt = unhx(r[8]);
            switch (r[1]) {
                case "valid" -> { valid++; if (!Arrays.equals(got, pt)) { ok = false; System.out.println("  tc" + r[0] + " valid did not open"); } }
                case "invalid" -> { invalid++; if (got != null) { ok = false; System.out.println("  tc" + r[0] + " invalid opened"); } }
                default -> { if (got != null && !Arrays.equals(got, pt)) ok = false; }
            }
        }
        expect(ok && valid > 0 && invalid > 0, "wycheproof_hpke_mlkem1024_decrypt (" + recs.size() + " records)");
    }

    static void testWycheproofHpkeEncap() throws Exception {
        // Encapsulation with fixed ikmE goes through the JCA directly here
        // (a one-shot SecureRandom), never through the library: the library
        // has no derandomised path (TSEAL-00063).
        List<String[]> recs = dataFile("wycheproof-hpke-mlkem1024-encap.txt");
        boolean ok = recs.size() == 22;
        for (String[] r : recs) {
            byte[] pkb = unhx(r[3]);
            if (r[1].equals("invalid")) {
                try {
                    RecipientPublicKey.fromBytes(1, pkb);
                    ok = false;
                    System.out.println("  tc" + r[0] + " invalid key accepted");
                } catch (BadKey e) {
                    // expected
                }
                continue;
            }
            RecipientPublicKey.fromBytes(1, pkb);
            KEM kem = KEM.getInstance("ML-KEM-1024", OstrakonSeal.sunJce());
            KEM.Encapsulated e = kem.newEncapsulator(OstrakonSeal.x509ToPublicKey(pkb), null,
                new OstrakonSeal.OneShotRandom(unhx(r[4]))).encapsulate();
            byte[][] kn = SealV2Primitives.hpkeKeySchedule(0x0042, e.key().getEncoded(), unhx(r[5]));
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding", OstrakonSeal.sunJce());
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(kn[0], "AES"), new javax.crypto.spec.GCMParameterSpec(128, kn[1]));
            c.updateAAD(unhx(r[6]));
            byte[] ct = c.doFinal(unhx(r[7]));
            if (!Arrays.equals(SealV2Primitives.concat(e.encapsulation(), ct), SealV2Primitives.concat(unhx(r[8]), unhx(r[9])))) {
                ok = false;
                System.out.println("  tc" + r[0] + " enc || ct differs");
            }
        }
        expect(ok, "wycheproof_hpke_mlkem1024_encap (" + recs.size() + " records)");
    }

    static byte[] inflate(byte[] z) throws Exception {
        Inflater inf = new Inflater();
        inf.setInput(z);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[1 << 16];
        while (!inf.finished()) {
            int n = inf.inflate(buf);
            if (n == 0 && (inf.needsInput() || inf.needsDictionary())) break;
            out.write(buf, 0, n);
        }
        inf.end();
        return out.toByteArray();
    }

    static void testWycheproofChunked() throws Exception {
        List<String[]> recs = dataFile("wycheproof-c2sp-chunked-aes-256-gcm.txt");
        boolean ok = recs.size() == 35;
        for (String[] r : recs) {
            boolean valid = r[1].equals("valid");
            boolean partial = Arrays.asList(r[2].split(",")).contains("PartialPlaintext");
            Long n = r[5].equals("-") ? null : Long.parseLong(r[5]);
            byte[] ct = inflate(unhx(r[7]));
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            String res;
            try {
                OstrakonSealV2.chunkedOpen(new ByteArrayInputStream(ct), out::writeBytes, unhx(r[3]), unhx(r[4]));
                res = "ok";
            } catch (DecryptionError e) {
                res = "DecryptionError";
            }
            byte[] pt = out.toByteArray();
            boolean good;
            if (valid) {
                good = res.equals("ok") && n != null && pt.length == n && hx(SealV2Primitives.sha512(pt)).equals(r[6]);
            } else if (partial) {
                good = res.equals("DecryptionError") && n != null && pt.length <= n
                    && (pt.length != n || hx(SealV2Primitives.sha512(pt)).equals(r[6]));
            } else {
                good = res.equals("DecryptionError") && pt.length == 0;
            }
            if (!good) System.out.println("  tc" + r[0] + " " + r[1] + " " + res + " released " + pt.length);
            ok &= good;
        }
        expect(ok, "wycheproof_c2sp_chunked_cobblestone_256 (" + recs.size() + " records)");
    }

    // ---- 4. unit tests ------------------------------------------------------------

    static byte[] rnd(int n) {
        // Test data only, a fixed SHA-512 counter stream (no userspace PRNG, validator:csprng-apis).
        byte[] b = new byte[n];
        for (int o = 0, c = 0; o < n; c++) {
            byte[] blk = SealV2Primitives.sha512(SealV2Primitives.be(n, 8), SealV2Primitives.be(c, 8));
            int k = Math.min(blk.length, n - o);
            System.arraycopy(blk, 0, b, o, k);
            o += k;
        }
        return b;
    }

    static final byte[] AD = "record-0001".getBytes(StandardCharsets.US_ASCII);

    static boolean throwsKind(Class<? extends Throwable> c, Runnable r) {
        try {
            r.run();
            return false;
        } catch (Throwable t) {
            if (!c.isInstance(t)) System.out.println("  got " + t);
            return c.isInstance(t);
        }
    }

    static void testRoundtripFlags() {
        Identity a = Identity.generate(1), b = Identity.generate(1);
        SignerKey s = SignerKey.generate();
        boolean ok = true;
        for (int flags = 0; flags < 8; flags++) {
            for (int len : new int[] { 0, 1, 16383, 16384, 16385, 50_000 }) {
                byte[] msg = rnd(len);
                SealOptions so = new SealOptions().pad((flags & 4) != 0).anonymous((flags & 2) != 0);
                if ((flags & 1) != 0) so.signer(s);
                byte[] env = OstrakonSealV2.seal(msg, List.of(a.publicKey(), b.publicKey()), AD, 1, so);
                if (flags == 0 && env.length != OstrakonSealV2.envelopeSize(1, 2, AD.length, len)) ok = false;
                for (Identity id : List.of(a, b)) {
                    Opened o = OstrakonSealV2.open(env, List.of(id), AD, new OpenOptions().trustedSigners(List.of(s.publicKey())));
                    ok &= Arrays.equals(o.message, msg) && o.result.flags == flags
                        && o.result.signer == ((flags & 1) != 0 ? SignerStatus.VERIFIED : SignerStatus.UNSIGNED)
                        && Arrays.equals(o.result.recipientKid(), id.recipientKid());
                    if ((flags & 1) != 0) ok &= Arrays.equals(o.result.signerKid(), s.publicKey().keyId());
                }
            }
        }
        expect(ok, "roundtrip_every_flag_combination_and_chunk_boundary");
        // Stanza order is random (SPEC-v2.md 6.4).
        Set<List<List<Integer>>> orders = new HashSet<>();
        for (int k = 0; k < 16; k++) {
            byte[] env = OstrakonSealV2.seal(new byte[1], List.of(a.publicKey(), b.publicKey()), AD, 1, null);
            orders.add(OstrakonSealV2.inspect(env, List.of(a.publicKey(), b.publicKey())).matchingStanzas());
        }
        expect(orders.size() > 1, "stanza_order_random");
    }

    static void testTamperAndAd() {
        Identity a = Identity.generate(1);
        byte[] msg = rnd(40_000);
        byte[] env = OstrakonSealV2.seal(msg, List.of(a.publicKey()), AD, 1, null);
        boolean ok = true;
        int hdr = OstrakonSealV2.inspect(env, List.of()).headerLength;
        // TS, HPKE ciphertext, header MAC, AD, salt, commitment, chunks: DecryptionError.
        // (Bits of TAG or HPKE_ENC change the tag match: NoMatchingRecipient, below.)
        int macStart = 16 + 1620;
        int[] positions = { 0, 5, macStart - 10, macStart, macStart + 63, hdr - 1, hdr, hdr + 30, hdr + 60, env.length - 1 };
        for (int p : positions) {
            byte[] t = env.clone();
            t[p] ^= 1;
            ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.open(t, List.of(a), AD, null));
        }
        ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.open(env, List.of(a), "other".getBytes(), null));
        ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.open(Arrays.copyOf(env, env.length - 1), List.of(a), AD, null));
        ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.open(SealV2Primitives.concat(env, new byte[1]), List.of(a), AD, null));
        ok &= throwsKind(NoMatchingRecipient.class, () -> OstrakonSealV2.open(env, List.of(Identity.generate(1)), AD, null));
        byte[] t = env.clone();
        t[16] ^= 1;   // first tag byte
        ok &= throwsKind(NoMatchingRecipient.class, () -> OstrakonSealV2.open(t, List.of(a), AD, null));
        byte[] v = env.clone();
        v[6] = 0x04;
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.open(v, List.of(a), AD, null));
        // One message for every authentication failure.
        try {
            OstrakonSealV2.open(env, List.of(a), "x".getBytes(), null);
        } catch (DecryptionError e) {
            ok &= e.getMessage().equals("envelope failed authentication");
        }
        expect(ok, "tamper_and_ad_single_error_class");
    }

    static void testStreamArguments() throws Exception {
        Identity a = Identity.generate(1);
        List<RecipientPublicKey> r = List.of(a.publicKey());
        boolean ok = throwsKind(InvalidFormat.class, () -> {
            try {
                OstrakonSealV2.sealStream(new ByteArrayInputStream(new byte[3]), new ByteArrayOutputStream(), r, AD, 1,
                    new SealOptions().pad(true));
            } catch (IOException e) { throw new UncheckedIOException(e); }
        });
        ok &= throwsKind(InvalidFormat.class, () -> {
            try {
                OstrakonSealV2.sealStream(new ByteArrayInputStream(new byte[3]), new ByteArrayOutputStream(), r, AD, 1,
                    new SealOptions().length(4));
            } catch (IOException e) { throw new UncheckedIOException(e); }
        });
        ok &= throwsKind(InvalidFormat.class, () -> {
            try {
                OstrakonSealV2.sealStream(new ByteArrayInputStream(new byte[5]), new ByteArrayOutputStream(), r, AD, 1,
                    new SealOptions().length(4));
            } catch (IOException e) { throw new UncheckedIOException(e); }
        });
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.seal(new byte[1], r, AD, 1, new SealOptions().tsMs(1L << 48)));
        ok &= throwsKind(BadKey.class, () -> OstrakonSealV2.seal(new byte[1], List.of(a.publicKey(), a.publicKey()), AD, 1, null));
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.seal(new byte[1], r, AD, 1,
            new SealOptions().signerRecipientKids(List.of(new byte[48]))));
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.open(new byte[10], List.of(a), AD, null));
        ok &= throwsKind(BadKey.class, () -> Identity.fromSeed(1, new byte[3168]));
        // A streamed pad with a declared length works and matches the one-shot length.
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        OstrakonSealV2.sealStream(new ByteArrayInputStream(new byte[777]), out, r, AD, 1, new SealOptions().pad(true).length(777));
        ok &= OstrakonSealV2.open(out.toByteArray(), List.of(a), AD, null).message.length == 777;
        expect(ok, "stream_arguments_and_limits");
    }

    static void testDecapsulatorIdentity() throws Exception {
        OstrakonSeal.KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        RecipientPublicKey pk = RecipientPublicKey.fromBytes(1, kp.pub.bytes);
        KEM.Decapsulator d = KEM.getInstance("ML-KEM-1024", OstrakonSeal.sunJce()).newDecapsulator(OstrakonSeal.jdkKeyOf(kp.priv));
        Identity custody = Identity.fromDecapsulator(pk, d);
        Identity local = Identity.fromSeed(1, kp.priv.seed);
        SignerKey s = SignerKey.generate();
        byte[] msg = rnd(20_000);
        boolean ok = custody.isDecapsulator() && Arrays.equals(custody.recipientKid(), local.recipientKid());
        for (boolean anon : new boolean[] { false, true }) {
            byte[] env = OstrakonSealV2.seal(msg, List.of(Identity.generate(1).publicKey(), pk), AD, 1,
                new SealOptions().anonymous(anon).signer(s));
            Opened o = OstrakonSealV2.open(env, List.of(custody), AD, new OpenOptions().trustedSigners(List.of(s.publicKey())));
            ok &= Arrays.equals(o.message, msg) && o.result.signer == SignerStatus.VERIFIED;
            // Rewrap through a custodian.
            Identity c = Identity.generate(1);
            byte[] re = OstrakonSealV2.rewrap(env, List.of(custody), List.of(c.publicKey()));
            ok &= Arrays.equals(OstrakonSealV2.open(re, List.of(c), AD,
                new OpenOptions().recipientKid(custody.recipientKid())).message, msg);
        }
        ok &= throwsKind(BadKey.class, custody::seed);
        expect(ok, "decapsulator_identity_over_KEM_Decapsulator");
    }

    // A test-only KEM provider whose decapsulator misbehaves or counts calls.
    static final int[] CALLS = { 0 };

    public static final class TestKemSpi implements KEMSpi {
        final String mode;
        public TestKemSpi(String mode) { this.mode = mode; }
        @Override public EncapsulatorSpi engineNewEncapsulator(PublicKey pk, AlgorithmParameterSpec spec, SecureRandom r) {
            throw new UnsupportedOperationException();
        }
        @Override public DecapsulatorSpi engineNewDecapsulator(PrivateKey sk, AlgorithmParameterSpec spec) {
            return new DecapsulatorSpi() {
                @Override public SecretKey engineDecapsulate(byte[] enc, int from, int to, String alg) throws DecapsulateException {
                    CALLS[0]++;
                    switch (mode) {
                        case "throw": throw new DecapsulateException("custodian unavailable");
                        case "runtime": throw new IllegalStateException("network down");
                        case "short": return new SecretKeySpec(new byte[31], "Generic");
                        case "null-encoded": return new SecretKey() {
                            private static final long serialVersionUID = 1L;
                            @Override public String getAlgorithm() { return "Generic"; }
                            @Override public String getFormat() { return null; }
                            @Override public byte[] getEncoded() { return null; }
                        };
                        default: {
                            try {
                                return REAL.decapsulate(enc);
                            } catch (DecapsulateException e) {
                                throw e;
                            }
                        }
                    }
                }
                @Override public int engineSecretSize() { return 32; }
                @Override public int engineEncapsulationSize() { return "wrong-size".equals(mode) ? 1600 : 1568; }
            };
        }
    }

    static KEM.Decapsulator REAL;

    static KEM.Decapsulator testDecapsulator(String mode) throws Exception {
        Provider p = new Provider("OstrakonV2TestKEM-" + mode, "1.0", "test") {
            private static final long serialVersionUID = 1L;
            {
                putService(new Provider.Service(this, "KEM", "TEST", TestKemSpi.class.getName(), null, null) {
                    @Override public Object newInstance(Object param) { return new TestKemSpi(mode); }
                });
            }
        };
        PrivateKey dummy = new PrivateKey() {
            private static final long serialVersionUID = 1L;
            @Override public String getAlgorithm() { return "TEST"; }
            @Override public String getFormat() { return null; }
            @Override public byte[] getEncoded() { return null; }
        };
        return KEM.getInstance("TEST", p).newDecapsulator(dummy);
    }

    static void testCustodyErrors() throws Exception {
        OstrakonSeal.KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        REAL = KEM.getInstance("ML-KEM-1024", OstrakonSeal.sunJce()).newDecapsulator(OstrakonSeal.jdkKeyOf(kp.priv));
        RecipientPublicKey pk = RecipientPublicKey.fromBytes(1, kp.pub.bytes);
        Identity other = Identity.generate(1), other2 = Identity.generate(1);
        byte[] env = OstrakonSealV2.seal(rnd(100), List.of(other.publicKey(), pk, other2.publicKey()), AD, 1, null);
        byte[] anon = OstrakonSealV2.seal(rnd(100), List.of(other.publicKey(), pk, other2.publicKey()), AD, 1,
            new SealOptions().anonymous(true));
        boolean ok = true;
        for (String mode : new String[] { "throw", "runtime", "short", "null-encoded" }) {
            Identity id = Identity.fromDecapsulator(pk, testDecapsulator(mode));
            ok &= throwsKind(CustodyError.class, () -> OstrakonSealV2.open(env, List.of(id), AD, null));
        }
        ok &= throwsKind(BadKey.class, () -> {
            KEM.Decapsulator d;
            try {
                d = testDecapsulator("wrong-size");
            } catch (Exception e) { throw new IllegalStateException(e); }
            Identity.fromDecapsulator(pk, d);
        });
        // Call counts: one per tag-matching stanza; one per stanza for ANONYMOUS
        // (the matching stanza is the second); none before structural or tag errors.
        Identity counted = Identity.fromDecapsulator(pk, testDecapsulator("real"));
        CALLS[0] = 0;
        OstrakonSealV2.open(env, List.of(counted), AD, null);
        ok &= CALLS[0] == 1;
        CALLS[0] = 0;
        OstrakonSealV2.open(anon, List.of(counted), AD, null);
        ok &= CALLS[0] >= 1 && CALLS[0] <= 3;
        CALLS[0] = 0;
        byte[] bad = env.clone();
        bad[6] = 0x05;
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.open(bad, List.of(counted), AD, null));
        byte[] other3 = OstrakonSealV2.seal(rnd(10), List.of(other.publicKey()), AD, 1, null);
        ok &= throwsKind(NoMatchingRecipient.class, () -> OstrakonSealV2.open(other3, List.of(counted), AD, null));
        ok &= CALLS[0] == 0;
        // A custodian that answers with the wrong secret is an ordinary failed candidate (implicit rejection).
        expect(ok, "custody_errors_and_call_counts");
    }

    static void testNamedProviders() {
        final boolean[] touched = { false };
        final Set<String> residual = new TreeSet<>();
        Provider fake = new Provider("OstrakonV2FakeFirst", "1.0", "test") {
            private static final long serialVersionUID = 1L;
            {
                String[][] svcs = {
                    { "KEM", "ML-KEM-1024" }, { "KEM", "ML-KEM" },
                    { "KeyPairGenerator", "ML-KEM-1024" }, { "KeyFactory", "ML-KEM-1024" },
                    { "KeyPairGenerator", "ML-DSA-87" }, { "KeyFactory", "ML-DSA-87" }, { "Signature", "ML-DSA-87" },
                    { "KeyPairGenerator", "ML-DSA" }, { "KeyFactory", "ML-DSA" }, { "Signature", "ML-DSA" },
                    { "Cipher", "AES/GCM/NoPadding" }, { "Cipher", "AES" },
                    { "Mac", "HmacSHA384" }, { "Mac", "HmacSHA512" }, { "KDF", "HKDF-SHA384" }, { "KDF", "HKDF-SHA512" },
                    { "MessageDigest", "SHA-384" }, { "MessageDigest", "SHA-512" },
                    { "MessageDigest", "SHA3-256" }, { "MessageDigest", "SHA3-512" },
                    { "MessageDigest", "SHAKE128" }, { "MessageDigest", "SHAKE256" },
                    { "MessageDigest", "SHAKE128-LEN" }, { "MessageDigest", "SHAKE256-LEN" },
                    { "SecureRandom", "NativePRNGNonBlocking" }, { "SecureRandom", "DRBG" }, { "SecureRandom", "FakeDefault" },
                    // TSEAL-00116: the P-384 half of profile 0x02 comes from SunEC only.
                    { "KeyPairGenerator", "EC" }, { "KeyFactory", "EC" }, { "KeyAgreement", "ECDH" },
                    { "AlgorithmParameters", "EC" },
                };
                for (String[] s : svcs) {
                    putService(new Provider.Service(this, s[0], s[1], "no.such.Class", null, null) {
                        @Override public Object newInstance(Object p) throws NoSuchAlgorithmException {
                            // Known residual (v1, TSEAL-00079): SunJCE's ML-KEM code looks up
                            // SHA3-256 / SHA3-512 by name itself.
                            // TSEAL-00116: SunEC resolves curve names through
                            // AlgorithmParameters.getInstance("EC") by name (ECUtil);
                            // every key it returns is checked to be on P-384.
                            boolean mlkemInternal = false, sunEcInternal = false;
                            for (StackTraceElement f : new Throwable().getStackTrace()) {
                                if (f.getClassName().equals("com.sun.crypto.provider.ML_KEM")) mlkemInternal = true;
                                if (f.getClassName().equals("sun.security.util.ECUtil")) sunEcInternal = true;
                            }
                            String what = getType() + " " + getAlgorithm();
                            if (mlkemInternal && getType().equals("MessageDigest")) residual.add(what);
                            else if (sunEcInternal && what.equals("AlgorithmParameters EC")) residual.add(what + " (SunEC ECUtil)");
                            else {
                                touched[0] = true;
                                new Throwable("fake provider asked for " + what).printStackTrace(System.out);
                            }
                            throw new NoSuchAlgorithmException("fake provider refuses");
                        }
                    });
                }
            }
        };
        Security.insertProviderAt(fake, 1);
        boolean ok;
        try {
            Identity a = Identity.generate(1);
            SignerKey s = SignerKey.generate();
            byte[] env = OstrakonSealV2.seal(rnd(20_000), List.of(a.publicKey()), AD, 1, new SealOptions().signer(s).pad(true));
            Opened o = OstrakonSealV2.open(env, List.of(a), AD, new OpenOptions().trustedSigners(List.of(s.publicKey())));
            IssuedEpoch ie = OstrakonSealV2.issueEpochKey(s, 1, 1);
            OstrakonSealV2.epochRecipient(ie.bundle.toBytes(), List.of(s.publicKey()), 1);
            // Profile 0x02: SunEC key derivation, ephemeral, key agreement.
            Identity b = Identity.fromSeed(2, new byte[32]);
            byte[] m2 = rnd(1_000);
            byte[] env2 = OstrakonSealV2.seal(m2, List.of(b.publicKey()), AD, 2, new SealOptions().signer(s));
            Opened o2 = OstrakonSealV2.open(env2, List.of(b), AD, new OpenOptions().trustedSigners(List.of(s.publicKey())));
            ok = !touched[0] && o.result.signer == SignerStatus.VERIFIED && Arrays.equals(o2.message, m2);
            System.out.println("  JDK-internal lookups by name (documented residuals): " + residual);
        } catch (Exception e) {
            System.out.println("  " + e);
            ok = false;
        } finally {
            Security.removeProvider(fake.getName());
        }
        expect(ok, "named_providers_ignore_first_registered");
    }

    static void testHedgedSigning() {
        SignerKey s = SignerKey.fromSeed(new byte[32]);
        byte[] msg = "m".getBytes(StandardCharsets.US_ASCII);
        byte[] s1 = s.sign(msg), s2 = s.sign(msg);
        boolean ok = !Arrays.equals(s1, s2) && s.publicKey().verify(msg, s1) && s.publicKey().verify(msg, s2);
        ok &= s.publicKey().equals(SignerKey.fromSeed(new byte[32]).publicKey());
        ok &= throwsKind(BadKey.class, () -> SignerKey.fromSeed(new byte[31]));
        ok &= throwsKind(BadKey.class, () -> SignerPublicKey.fromBytes(new byte[2591]));
        expect(ok, "mldsa87_hedged_and_seed_deterministic");
    }

    static void testOpenFile() throws Exception {
        Path dir = Files.createTempDirectory("ostrakon-v2-java");
        try {
            Identity a = Identity.generate(1);
            byte[] msg = rnd(70_000);
            byte[] env = OstrakonSealV2.seal(msg, List.of(a.publicKey()), AD, 1, null);
            Path src = dir.resolve("env.bin"), dst = dir.resolve("out.bin");
            Files.write(src, env);
            OstrakonSealV2.openFile(src, dst, List.of(a), AD, null);
            boolean ok = Arrays.equals(Files.readAllBytes(dst), msg);
            Files.delete(dst);
            byte[] bad = env.clone();
            bad[bad.length - 1] ^= 1;
            Files.write(src, bad);
            ok &= throwsKind(DecryptionError.class, () -> {
                try {
                    OstrakonSealV2.openFile(src, dst, List.of(a), AD, null);
                } catch (IOException e) { throw new UncheckedIOException(e); }
            });
            try (var ls = Files.list(dir)) {
                ok &= ls.count() == 1 && !Files.exists(dst);   // only env.bin: no output, no .partial left
            }
            expect(ok, "open_file_temporary_name_and_cleanup");
        } finally {
            try (var ls = Files.list(dir)) {
                for (Path p : ls.toList()) Files.delete(p);
            }
            Files.delete(dir);
        }
    }

    static void testEpochFlow() {
        SignerKey idKey = SignerKey.generate(), sender = SignerKey.generate();
        IssuedEpoch ie = OstrakonSealV2.issueEpochKey(idKey, 1, 7);
        boolean ok = Arrays.equals(ie.identity.recipientKid(), idKey.publicKey().keyId());
        ok &= ie.bundle.notAfter - ie.bundle.notBefore == OstrakonSealV2.DEFAULT_EPOCH_MAX_LIFETIME;
        byte[] bundle = ie.bundle.toBytes();
        RecipientPublicKey r = OstrakonSealV2.epochRecipient(bundle, List.of(idKey.publicKey()), 1);
        ok &= Arrays.equals(r.epochIdentityKid(), idKey.publicKey().keyId());
        byte[] msg = rnd(30_000);
        byte[] env = OstrakonSealV2.seal(msg, List.of(r), AD, 1, new SealOptions().signer(sender));
        Identity ep = Identity.fromEpochSeed(ie.identity.seed(), bundle, List.of(idKey.publicKey()));
        OpenOptions trusted = new OpenOptions().trustedSigners(List.of(sender.publicKey()));
        Opened o = OstrakonSealV2.open(env, List.of(ep), AD, trusted);
        ok &= Arrays.equals(o.message, msg) && o.result.signer == SignerStatus.VERIFIED
            && Arrays.equals(o.result.recipientKid(), idKey.publicKey().keyId());
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.open(env, List.of(ep), AD,
            new OpenOptions().recipientKid(ep.recipientKid())));
        Identity archive = Identity.generate(1);
        byte[] arch = OstrakonSealV2.rewrap(env, List.of(ep), List.of(archive.publicKey()));
        ok &= Arrays.equals(OstrakonSealV2.open(arch, List.of(archive), AD,
            new OpenOptions().trustedSigners(List.of(sender.publicKey())).recipientKid(ep.recipientKid()).requireSigner(true)).message, msg);
        ok &= throwsKind(SignerError.class, () -> OstrakonSealV2.open(arch, List.of(archive), AD, trusted));
        // Sender-side checks: expired, unpinned, rollback, wrong profile.
        long now = ie.bundle.notBefore;
        ok &= throwsKind(BadKey.class, () -> OstrakonSealV2.epochRecipient(bundle, List.of(idKey.publicKey()), 1,
            ie.bundle.notAfter, OstrakonSealV2.DEFAULT_EPOCH_MAX_LIFETIME, 0));
        ok &= throwsKind(BadKey.class, () -> OstrakonSealV2.epochRecipient(bundle, List.of(sender.publicKey()), 1));
        ok &= throwsKind(BadKey.class, () -> OstrakonSealV2.epochRecipient(bundle, List.of(idKey.publicKey()), 1,
            now, OstrakonSealV2.DEFAULT_EPOCH_MAX_LIFETIME, 8));
        ok &= throwsKind(BadKey.class, () -> OstrakonSealV2.epochRecipient(bundle, List.of(idKey.publicKey()), 2));
        // Two epoch seeds are independent draws.
        ok &= !Arrays.equals(OstrakonSealV2.issueEpochKey(idKey, 1, 8).identity.seed(), ie.identity.seed());
        expect(ok, "epoch_issue_seal_open_rewrap_archive");
    }

    // ---- profile 0x02, MLKEM1024-P384 (TSEAL-00116) ------------------------------

    /**
     * A test custodian for a profile 0x02 seed: the ML-KEM-1024 half as a
     * SunJCE KEM.Decapsulator and the P-384 half as a SunEC private key behind
     * a P384KeyExchange, both counting their calls.
     */
    static final class P2Custody {
        final KEM.Decapsulator mlkem;
        final PrivateKey ec;
        final int[] exchanges = { 0 };

        P2Custody(byte[] seed) throws Exception {
            byte[][] parts = SealV2Primitives.mlkem1024P384Expand(seed);
            OstrakonSeal.KeyPair kp = OstrakonSeal.generateKeypairFromSeed(parts[0], OstrakonSeal.SUITE_MLKEM1024_AESGCM);
            REAL = KEM.getInstance("ML-KEM-1024", OstrakonSeal.sunJce()).newDecapsulator(OstrakonSeal.jdkKeyOf(kp.priv));
            mlkem = testDecapsulator("real");
            ec = SealV2Primitives.p384KeyPairFromScalar(parts[1]).getPrivate();
        }

        P384KeyExchange exchange() {
            return pt -> {
                exchanges[0]++;
                return SealV2Primitives.p384Agree(ec, SealV2Primitives.p384PublicKey(pt, 0));
            };
        }
    }

    static void testProfile2HpkePqVector() throws Exception {
        Map<String, Object> v = m(Json.parse(Files.readString(
            Paths.get("../python/testdata/hpke_pq_mlkem1024_p384.json"), StandardCharsets.UTF_8)));
        byte[] sk = hex(v.get("skRm")), enc = hex(v.get("enc"));
        Identity id = Identity.fromSeed(2, sk);
        boolean ok = hx(id.publicKey().toBytes()).equals(v.get("pkRm")) && Arrays.equals(id.seed(), sk);
        ok &= hx(id.decapsulate(enc)).equals(v.get("shared_secret"));
        // The same secret through a custodian (ML-KEM-1024 decapsulator + P-384 exchange).
        P2Custody c = new P2Custody(sk);
        Identity cid = Identity.fromDecapsulator(id.publicKey(), c.mlkem, c.exchange());
        ok &= hx(cid.decapsulate(enc)).equals(v.get("shared_secret")) && c.exchanges[0] == 1;
        ok &= Arrays.equals(cid.recipientKid(), id.recipientKid());
        expect(ok, "tseal00116_draft_ietf_hpke_pq_mlkem1024_p384_vector (seed -> pk, decap -> shared secret)");
    }

    static void testProfile2ScalarPath() {
        SealV2Primitives.P384SelfCheck.require();
        boolean ok = SealV2Primitives.sunEc().getClass().getName().equals("sun.security.ec.SunEC");
        byte[] n = HexFormat.of().parseHex(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");
        byte[] nm1 = n.clone(), np1 = n.clone(), one = new byte[48], ff = new byte[48];
        nm1[47]--;
        np1[47]++;
        one[47] = 1;
        Arrays.fill(ff, (byte) 0xff);
        ok &= !SealV2Primitives.p384ScalarInRange(new byte[48], 0) && SealV2Primitives.p384ScalarInRange(one, 0)
            && SealV2Primitives.p384ScalarInRange(nm1, 0) && !SealV2Primitives.p384ScalarInRange(n, 0)
            && !SealV2Primitives.p384ScalarInRange(np1, 0) && !SealV2Primitives.p384ScalarInRange(ff, 0);
        byte[] top = new byte[48];
        top[0] = (byte) 0x80;   // below n, high bit set
        ok &= SealV2Primitives.p384ScalarInRange(top, 0);
        // The scalar-to-key path refuses what it cannot honour.
        ok &= throwsKind(IllegalArgumentException.class, () -> SealV2Primitives.p384KeyPairFromScalar(n));
        ok &= throwsKind(IllegalArgumentException.class, () -> SealV2Primitives.p384KeyPairFromScalar(new byte[48]));
        ok &= throwsKind(IllegalArgumentException.class, () -> SealV2Primitives.p384KeyPairFromScalar(new byte[47]));
        // 2G computed by SunEC from the scalar equals G + G agreed through ECDH with scalar 1 (public check).
        byte[] two = new byte[48];
        two[47] = 2;
        try {
            java.security.KeyPair k1 = SealV2Primitives.p384KeyPairFromScalar(one), k2 = SealV2Primitives.p384KeyPairFromScalar(two);
            byte[] x2 = SealV2Primitives.p384Agree(k2.getPrivate(), k1.getPublic());   // 2 * G
            ok &= Arrays.equals(x2, Arrays.copyOfRange(SealV2Primitives.p384Encode(k2.getPublic()), 1, 49));
            // Determinism: the same seed gives the same key, two seeds differ.
            byte[] s = new byte[32];
            ok &= Identity.fromSeed(2, s).publicKey().equals(Identity.fromSeed(2, s).publicKey());
            s[0] = 1;
            ok &= !Identity.fromSeed(2, s).publicKey().equals(Identity.fromSeed(2, new byte[32]).publicKey());
        } catch (Exception e) {
            System.out.println("  " + e);
            ok = false;
        }
        expect(ok, "tseal00116_sunec_scalar_path_self_check_and_range");
    }

    static void testProfile2RoundTrips() throws Exception {
        Identity a = Identity.generate(2), b = Identity.generate(2);
        boolean ok = a.seed().length == 32 && a.publicKey().toBytes().length == 1_665
            && Identity.fromSeed(2, a.seed()).publicKey().equals(a.publicKey());
        SignerKey s = SignerKey.generate();
        OpenOptions trusted = new OpenOptions().trustedSigners(List.of(s.publicKey()));
        boolean[][] flagsets = { { false, false, false }, { true, false, false }, { false, true, false },
            { false, false, true }, { true, true, true } };   // pad, anonymous, signed
        for (boolean[] fs : flagsets) {
            for (byte[] msg : new byte[][] { new byte[0], rnd(5), rnd(16384), rnd(2 * 16384 + 9) }) {
                SealOptions so = new SealOptions().pad(fs[0]).anonymous(fs[1]);
                if (fs[2]) so.signer(s);
                byte[] env = OstrakonSealV2.seal(msg, List.of(a.publicKey(), b.publicKey()), AD, 2, so);
                boolean good = env.length >= OstrakonSealV2.envelopeSize(2, 2, AD.length, msg.length);
                for (Identity id : List.of(a, b)) {
                    Opened o = OstrakonSealV2.open(env, List.of(id), AD, trusted);
                    good &= Arrays.equals(o.message, msg) && o.result.profile == 2
                        && o.result.signer == (fs[2] ? SignerStatus.VERIFIED : SignerStatus.UNSIGNED)
                        && Arrays.equals(o.result.recipientKid(), id.recipientKid());
                }
                Inspection ins = OstrakonSealV2.inspect(env, List.of(a.publicKey()));
                good &= ins.profile == 2 && ins.padded == fs[0] && ins.anonymous == fs[1] && ins.signed == fs[2];
                // Random access.
                RandomAccessReader ra = OstrakonSealV2.openRandomAccess(env, List.of(b), AD, null);
                good &= ra.messageLength() == msg.length && Arrays.equals(ra.readAt(0, msg.length), msg);
                byte[] bad = env.clone();
                bad[bad.length - 1] ^= 1;
                good &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.open(bad, List.of(a), AD, null));
                good &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.open(env, List.of(a), "other".getBytes(), null));
                if (!good) System.out.println("  profile 0x02 round trip failed: " + Arrays.toString(fs) + " len=" + msg.length);
                ok &= good;
            }
        }
        // Rewrap keeps the payload and moves to a new profile 0x02 recipient; a profile 0x01 one is BadKey.
        byte[] msg = rnd(40_000);
        byte[] env = OstrakonSealV2.seal(msg, List.of(a.publicKey()), AD, 2, null);
        Identity c = Identity.generate(2);
        byte[] re = OstrakonSealV2.rewrap(env, List.of(a), List.of(c.publicKey()));
        ok &= Arrays.equals(OstrakonSealV2.open(re, List.of(c), AD, null).message, msg);
        ok &= throwsKind(BadKey.class, () -> OstrakonSealV2.rewrap(env, List.of(a), List.of(Identity.generate(1).publicKey())));
        // openFile over profile 0x02.
        Path dir = Files.createTempDirectory("ostrakon-v2-java-p2");
        try {
            Path src = dir.resolve("env.bin"), dst = dir.resolve("out.bin");
            Files.write(src, env);
            OstrakonSealV2.openFile(src, dst, List.of(a), AD, null);
            ok &= Arrays.equals(Files.readAllBytes(dst), msg);
            Files.delete(dst);
            Files.delete(src);
        } finally {
            Files.delete(dir);
        }
        // Mixed identity lists: the profile 0x02 identity is found among profile 0x01 ones.
        ok &= Arrays.equals(OstrakonSealV2.open(env, List.of(Identity.generate(1), a), AD, null).message, msg);
        expect(ok, "tseal00116_profile_0x02_seal_open_rewrap_inspect_random_access");
    }

    /** Offset of the P-384 half of stanza k's HPKE_ENC in a profile 0x02 envelope. */
    static int p2PointOffset(int k) {
        return OstrakonSealV2.FIXED_LEN + k * (OstrakonSealV2.TAG_LEN + 1_665 + OstrakonSealV2.HPKE_CT_LEN)
            + OstrakonSealV2.TAG_LEN + OstrakonSealV2.MLKEM1024_CT_LEN;
    }

    static void testProfile2Negatives() {
        Identity a2 = Identity.generate(2), a1 = Identity.generate(1);
        boolean ok = throwsKind(BadKey.class, () -> Identity.fromSeed(2, new byte[31]));
        ok &= throwsKind(BadKey.class, () -> Identity.fromSeed(2, new byte[64]));
        ok &= throwsKind(BadKey.class, () -> Identity.fromSeed(2, null));
        ok &= throwsKind(BadKey.class, () -> Identity.fromSeed(1, new byte[32]));
        ok &= throwsKind(InvalidFormat.class, () -> Identity.fromSeed(3, new byte[32]));
        ok &= throwsKind(InvalidFormat.class, () -> Identity.generate(3));
        // Profile/key consistency at seal and open.
        ok &= throwsKind(BadKey.class, () -> OstrakonSealV2.seal(rnd(3), List.of(a2.publicKey()), AD, 1, null));
        ok &= throwsKind(BadKey.class, () -> OstrakonSealV2.seal(rnd(3), List.of(a1.publicKey()), AD, 2, null));
        byte[] env2 = OstrakonSealV2.seal(rnd(3), List.of(a2.publicKey()), AD, 2, null);
        byte[] env1 = OstrakonSealV2.seal(rnd(3), List.of(a1.publicKey()), AD, 1, null);
        ok &= throwsKind(BadKey.class, () -> OstrakonSealV2.open(env2, List.of(a1), AD, null));
        ok &= throwsKind(BadKey.class, () -> OstrakonSealV2.open(env1, List.of(a2), AD, null));
        // Malformed recipient keys.
        byte[] pk = a2.publicKey().toBytes();
        ok &= throwsKind(BadKey.class, () -> RecipientPublicKey.fromBytes(2, Arrays.copyOf(pk, 1_664)));
        byte[] compressed = pk.clone();
        compressed[1_568] = 0x02;
        ok &= throwsKind(BadKey.class, () -> RecipientPublicKey.fromBytes(2, compressed));
        byte[] offCurve = pk.clone();
        offCurve[1_664] ^= 1;
        ok &= throwsKind(BadKey.class, () -> RecipientPublicKey.fromBytes(2, offCurve));
        // Wrong-length HPKE_ENC: a profile 0x02 envelope cut inside its stanza's P-384 half.
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.open(Arrays.copyOf(env2, p2PointOffset(0) + 50),
            List.of(a2), AD, null));
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.inspect(Arrays.copyOf(env2, p2PointOffset(0) + 96),
            List.of()));
        // An invalid P-384 point in an anonymous stanza is a failed candidate (I2): DecryptionError.
        byte[] anon = OstrakonSealV2.seal(rnd(3), List.of(a2.publicKey()), AD, 2, new SealOptions().anonymous(true));
        for (int[] edit : new int[][] { { 0, 0x02 }, { 96, -1 }, { 1, -1 } }) {
            byte[] t = anon.clone();
            int off = p2PointOffset(0) + edit[0];
            t[off] = edit[1] >= 0 ? (byte) edit[1] : (byte) (t[off] ^ 1);
            ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.open(t, List.of(a2), AD, null));
        }
        expect(ok, "tseal00116_profile_0x02_bad_key_wrong_lengths_invalid_points");
    }

    static void testProfile2Custodian() throws Exception {
        Identity local = Identity.generate(2);
        P2Custody c = new P2Custody(local.seed());
        Identity custody = Identity.fromDecapsulator(local.publicKey(), c.mlkem, c.exchange());
        boolean ok = custody.isDecapsulator() && custody.profile() == 2
            && Arrays.equals(custody.recipientKid(), local.recipientKid());
        ok &= throwsKind(BadKey.class, custody::seed);
        byte[] msg = rnd(20_000);
        Identity other = Identity.generate(2);
        for (boolean anon : new boolean[] { false, true }) {
            byte[] env = OstrakonSealV2.seal(msg, List.of(other.publicKey(), local.publicKey()), AD, 2,
                new SealOptions().anonymous(anon));
            CALLS[0] = 0;
            c.exchanges[0] = 0;
            ok &= Arrays.equals(OstrakonSealV2.open(env, List.of(custody), AD, null).message, msg);
            ok &= anon ? CALLS[0] >= 1 && CALLS[0] <= 2 && c.exchanges[0] == CALLS[0] : CALLS[0] == 1 && c.exchanges[0] == 1;
            Identity n = Identity.generate(2);
            byte[] re = OstrakonSealV2.rewrap(env, List.of(custody), List.of(n.publicKey()));
            ok &= Arrays.equals(OstrakonSealV2.open(re, List.of(n), AD, null).message, msg);
        }
        // Custody failures of the P-384 half.
        byte[] env = OstrakonSealV2.seal(rnd(10), List.of(local.publicKey()), AD, 2, null);
        P384KeyExchange[] badOnes = {
            pt -> { throw new java.io.IOException("hsm down"); },
            pt -> { throw new IllegalStateException("bug"); },
            pt -> null,
            pt -> new byte[47],
            pt -> new byte[49],
        };
        for (P384KeyExchange x : badOnes) {
            Identity id = Identity.fromDecapsulator(local.publicKey(), c.mlkem, x);
            ok &= throwsKind(CustodyError.class, () -> OstrakonSealV2.open(env, List.of(id), AD, null));
        }
        // A failing ML-KEM-1024 half is CustodyError too.
        Identity mlkemDown = Identity.fromDecapsulator(local.publicKey(), testDecapsulator("throw"), c.exchange());
        ok &= throwsKind(CustodyError.class, () -> OstrakonSealV2.open(env, List.of(mlkemDown), AD, null));
        // A wrong 48-byte answer is an ordinary failed candidate.
        Identity wrong = Identity.fromDecapsulator(local.publicKey(), c.mlkem, pt -> new byte[48]);
        ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.open(env, List.of(wrong), AD, null));
        // Constructor rules.
        ok &= throwsKind(BadKey.class, () -> Identity.fromDecapsulator(local.publicKey(), c.mlkem));
        ok &= throwsKind(BadKey.class, () -> Identity.fromDecapsulator(local.publicKey(), c.mlkem, null));
        ok &= throwsKind(BadKey.class, () -> Identity.fromDecapsulator(Identity.generate(1).publicKey(), c.mlkem, c.exchange()));
        // I2: an invalid point reaches neither custodian.
        byte[] anon = OstrakonSealV2.seal(rnd(10), List.of(local.publicKey()), AD, 2, new SealOptions().anonymous(true));
        byte[] t = anon.clone();
        t[p2PointOffset(0)] = 0x03;
        CALLS[0] = 0;
        c.exchanges[0] = 0;
        ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.open(t, List.of(custody), AD, null));
        ok &= CALLS[0] == 0 && c.exchanges[0] == 0;
        // An OFF-CURVE point (0x04 prefix kept, a Y byte flipped): only the curve equation rejects
        // it, and it must still reach neither custodian.
        byte[] offCurve = anon.clone();
        offCurve[p2PointOffset(0) + 96] ^= 0x01;
        CALLS[0] = 0;
        c.exchanges[0] = 0;
        ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.open(offCurve, List.of(custody), AD, null));
        ok &= CALLS[0] == 0 && c.exchanges[0] == 0;
        expect(ok, "tseal00116_profile_0x02_custodian_identity_and_custody_errors");
    }

    static void testProfile2Epoch() throws Exception {
        SignerKey idKey = SignerKey.generate(), sender = SignerKey.generate();
        IssuedEpoch ie = OstrakonSealV2.issueEpochKey(idKey, 2, 3);
        byte[] bundle = ie.bundle.toBytes();
        boolean ok = ie.bundle.profile == 2 && ie.identity.seed().length == 32
            && Arrays.equals(ie.identity.recipientKid(), idKey.publicKey().keyId());
        RecipientPublicKey r = OstrakonSealV2.epochRecipient(bundle, List.of(idKey.publicKey()), 2);
        ok &= throwsKind(BadKey.class, () -> OstrakonSealV2.epochRecipient(bundle, List.of(idKey.publicKey()), 1));
        byte[] msg = rnd(25_000);
        byte[] env = OstrakonSealV2.seal(msg, List.of(r), AD, 2, new SealOptions().signer(sender));
        OpenOptions trusted = new OpenOptions().trustedSigners(List.of(sender.publicKey()));
        Identity ep = Identity.fromEpochSeed(ie.identity.seed(), bundle, List.of(idKey.publicKey()));
        Opened o = OstrakonSealV2.open(env, List.of(ep), AD, trusted);
        ok &= Arrays.equals(o.message, msg) && o.result.signer == SignerStatus.VERIFIED
            && Arrays.equals(o.result.recipientKid(), idKey.publicKey().keyId());
        // The wrong seed for the bundle is BadKey.
        ok &= throwsKind(BadKey.class, () -> Identity.fromEpochSeed(new byte[32], bundle, List.of(idKey.publicKey())));
        // Epoch custodian.
        P2Custody c = new P2Custody(ie.identity.seed());
        Identity ec = Identity.fromEpochDecapsulator(bundle, List.of(idKey.publicKey()), c.mlkem, c.exchange());
        Opened o2 = OstrakonSealV2.open(env, List.of(ec), AD, trusted);
        ok &= Arrays.equals(o2.message, msg) && Arrays.equals(o2.result.recipientKid(), idKey.publicKey().keyId());
        ok &= throwsKind(BadKey.class, () -> Identity.fromEpochDecapsulator(bundle, List.of(idKey.publicKey()), c.mlkem));
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.open(env, List.of(ec), AD,
            new OpenOptions().recipientKid(ec.recipientKid())));
        // Archive rewrap to a profile 0x02 archive key.
        Identity archive = Identity.generate(2);
        byte[] arch = OstrakonSealV2.rewrap(env, List.of(ep), List.of(archive.publicKey()));
        ok &= Arrays.equals(OstrakonSealV2.open(arch, List.of(archive), AD,
            new OpenOptions().trustedSigners(List.of(sender.publicKey())).recipientKid(ep.recipientKid()).requireSigner(true)).message, msg);
        ok &= !Arrays.equals(OstrakonSealV2.issueEpochKey(idKey, 2, 4).identity.seed(), ie.identity.seed());
        expect(ok, "tseal00116_profile_0x02_epoch_issue_seal_open_custodian_archive");
    }

    static void testSeamsNotPublic() {
        boolean ok = !java.lang.reflect.Modifier.isPublic(OstrakonSealV2.Seams.class.getModifiers());
        for (java.lang.reflect.Method meth : OstrakonSealV2.class.getMethods()) {
            for (Class<?> p : meth.getParameterTypes()) ok &= p != OstrakonSealV2.Seams.class;
        }
        for (java.lang.reflect.Field f : OstrakonSealV2.class.getFields()) ok &= f.getType() != OstrakonSealV2.Seams.class;
        expect(ok, "derandomisation_seams_not_public");
    }

    // ---- TSEAL-00102 (internal AI adversarial review of the v2 draft) ----------------

    /** Seams that put {@code real} last and write a corrupted stanza (tag kept) to {@code real}'s key for every decoy. */
    static OstrakonSealV2.Seams decoySeams(RecipientPublicKey real) {
        return new OstrakonSealV2.Seams() {
            @Override public byte[] fileKey() { return OstrakonSealV2.PRODUCTION.fileKey(); }
            @Override public byte[] salt() { return OstrakonSealV2.PRODUCTION.salt(); }
            @Override public void shuffle(List<RecipientPublicKey> order) {
                order.remove(real);
                order.add(real);
            }
            @Override public byte[] makeStanza(byte[] fk, RecipientPublicKey r, byte[] fixed, boolean anon) {
                byte[] st = OstrakonSealV2.makeStanza(fk, real, fixed, anon);
                if (!r.equals(real)) st[st.length - 1] ^= 1;   // HPKE_CT corrupted, TAG and HPKE_ENC kept
                return st;
            }
            @Override public byte[] sign(SignerKey k, byte[] msg) { return k.sign(msg); }
        };
    }

    static byte[] decoyEnvelope(RecipientPublicKey real, int decoys, byte[] msg, boolean anon) {
        List<RecipientPublicKey> rs = new ArrayList<>();
        for (int k = 0; k < decoys; k++) rs.add(Identity.generate(1).publicKey());
        rs.add(real);
        return OstrakonSealV2.sealWith(msg, rs, AD, 1, new SealOptions().anonymous(anon), decoySeams(real));
    }

    static void testTaggedBound() throws Exception {
        boolean ok = OstrakonSealV2.MAX_TAGGED_CANDIDATES == 4;
        OstrakonSeal.KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        REAL = KEM.getInstance("ML-KEM-1024", OstrakonSeal.sunJce()).newDecapsulator(OstrakonSeal.jdkKeyOf(kp.priv));
        RecipientPublicKey pk = RecipientPublicKey.fromBytes(1, kp.pub.bytes);
        Identity counted = Identity.fromDecapsulator(pk, testDecapsulator("real"));
        Identity local = Identity.fromSeed(1, kp.priv.seed);
        byte[] msg = rnd(1000);
        // Real stanza fourth among the matching stanzas: opens after 4 calls.
        byte[] four = decoyEnvelope(pk, 3, msg, false);
        ok &= OstrakonSealV2.inspect(four, List.of(pk)).matchingStanzas().get(0).size() == 4;
        CALLS[0] = 0;
        ok &= Arrays.equals(OstrakonSealV2.open(four, List.of(counted), AD, null).message, msg) && CALLS[0] == 4;
        // Real stanza fifth: never attempted, DecryptionError after exactly 4 calls.
        byte[] five = decoyEnvelope(pk, 4, msg, false);
        CALLS[0] = 0;
        ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.open(five, List.of(counted), AD, null)) && CALLS[0] == 4;
        ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.open(five, List.of(local), AD, null));
        // Rewrap goes through the same header opener.
        CALLS[0] = 0;
        ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.rewrap(five, List.of(counted),
            List.of(Identity.generate(1).publicKey()))) && CALLS[0] == 4;
        // 41 matching stanzas: still 4 calls.
        byte[] many = decoyEnvelope(pk, 40, msg, false);
        CALLS[0] = 0;
        ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.open(many, List.of(counted), AD, null)) && CALLS[0] == 4;
        // Anonymous mode is bounded by the anonymous bound, not by this one.
        byte[] anon = decoyEnvelope(pk, 5, msg, true);
        CALLS[0] = 0;
        ok &= Arrays.equals(OstrakonSealV2.open(anon, List.of(counted), AD, null).message, msg) && CALLS[0] == 6;
        // The cap counts per identity-LIST INDEX: the same object passed twice is two identities.
        CALLS[0] = 0;
        ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.open(five, List.of(counted, counted), AD, null)) && CALLS[0] == 8;
        expect(ok, "tseal00102_tagged_bound_max_4_candidates_per_identity");
    }

    static void testAnonymousBound() {
        Identity a = Identity.generate(1), b = Identity.generate(1);
        byte[] anon = OstrakonSealV2.seal(rnd(10), List.of(a.publicKey(), b.publicKey()), AD, 1, new SealOptions().anonymous(true));
        byte[] tagged = OstrakonSealV2.seal(rnd(10), List.of(a.publicKey(), b.publicKey()), AD, 1, null);
        boolean ok = throwsKind(InvalidFormat.class, () -> OstrakonSealV2.open(anon, List.of(a), AD,
            new OpenOptions().maxAnonymousStanzas(0)));
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.open(anon, List.of(a), AD,
            new OpenOptions().maxAnonymousStanzas(1)));
        ok &= OstrakonSealV2.open(anon, List.of(a), AD, new OpenOptions().maxAnonymousStanzas(2)).message.length == 10;
        ok &= OstrakonSealV2.open(anon, List.of(a), AD, null).message.length == 10;   // default 1 024
        ok &= OstrakonSealV2.open(tagged, List.of(a), AD, new OpenOptions().maxAnonymousStanzas(0)).message.length == 10;
        ok &= throwsKind(InvalidFormat.class, () -> new OpenOptions().maxAnonymousStanzas(-1));
        ok &= throwsKind(InvalidFormat.class, () -> {
            try {
                OstrakonSealV2.rewrapStream(new ByteArrayInputStream(anon), new ByteArrayOutputStream(), List.of(a),
                    List.of(b.publicKey()), 0);
            } catch (IOException e) { throw new UncheckedIOException(e); }
        });
        expect(ok, "tseal00102_anonymous_bound_zero_refuses_every_anonymous_envelope");
    }

    static void testRecipientKidOneIdentity() throws Exception {
        Identity a = Identity.generate(1), b = Identity.generate(1);
        byte[] env = OstrakonSealV2.seal(rnd(10), List.of(a.publicKey()), AD, 1, null);
        OpenOptions kid = new OpenOptions().recipientKid(a.recipientKid());
        boolean ok = throwsKind(InvalidFormat.class, () -> OstrakonSealV2.open(env, List.of(a, b), AD, kid));
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.open(env, List.of(), AD, kid));
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.open(env, List.of(a), AD,
            new OpenOptions().recipientKid(new byte[47])));
        // Refused before any secret is used: no custodian call.
        OstrakonSeal.KeyPair kp = OstrakonSeal.generateKeypair(OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        REAL = KEM.getInstance("ML-KEM-1024", OstrakonSeal.sunJce()).newDecapsulator(OstrakonSeal.jdkKeyOf(kp.priv));
        Identity counted = Identity.fromDecapsulator(RecipientPublicKey.fromBytes(1, kp.pub.bytes), testDecapsulator("real"));
        byte[] env2 = OstrakonSealV2.seal(rnd(10), List.of(counted.publicKey()), AD, 1, null);
        CALLS[0] = 0;
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.open(env2, List.of(counted, a), AD, kid)) && CALLS[0] == 0;
        ok &= OstrakonSealV2.open(env, List.of(a), AD, kid).message.length == 10;
        expect(ok, "tseal00102_supplied_recipient_kid_needs_exactly_one_identity");
    }

    static void testUnverifiedTrailerSkipsBinding() {
        Identity a = Identity.generate(1), unlisted = Identity.generate(1);
        SignerKey s = SignerKey.generate();
        byte[] msg = rnd(500);
        // Signed for kid(a) only, but wrapped to `unlisted` (a forwarded envelope).
        byte[] env = OstrakonSealV2.seal(msg, List.of(unlisted.publicKey()), AD, 1,
            new SealOptions().signer(s).signerRecipientKids(List.of(a.recipientKid())));
        Opened o = OstrakonSealV2.open(env, List.of(unlisted), AD, null);
        boolean ok = Arrays.equals(o.message, msg) && o.result.signer == SignerStatus.UNVERIFIED
            && Arrays.equals(o.result.signerKid(), s.publicKey().keyId());
        ok &= throwsKind(SignerError.class, () -> OstrakonSealV2.open(env, List.of(unlisted), AD, new OpenOptions().requireSigner(true)));
        ok &= throwsKind(SignerError.class, () -> OstrakonSealV2.open(env, List.of(unlisted), AD,
            new OpenOptions().trustedSigners(List.of(s.publicKey()))));
        expect(ok, "tseal00102_unverified_trailer_skips_recipient_binding");
    }

    static void testEpochReviewFixes() throws Exception {
        SignerKey idKey = SignerKey.generate(), sender = SignerKey.generate(), stranger = SignerKey.generate();
        IssuedEpoch ie = OstrakonSealV2.issueEpochKey(idKey, 1, 5);
        byte[] bundle = ie.bundle.toBytes();
        List<SignerPublicKey> pinned = List.of(idKey.publicKey());
        boolean ok = true;
        // B5: a parsed bundle exposes no sealable key.
        for (java.lang.reflect.Method meth : EpochBundle.class.getMethods()) ok &= meth.getReturnType() != RecipientPublicKey.class;
        for (java.lang.reflect.Field f : EpochBundle.class.getFields()) ok &= f.getType() != RecipientPublicKey.class;
        ok &= Arrays.equals(EpochBundle.fromBytes(bundle).epochPublicKeyBytes(), ie.identity.publicKey().toBytes());
        // Opener side: a seed that does not derive EPOCH_PK, an unpinned key: BadKey.
        ok &= throwsKind(BadKey.class, () -> Identity.fromEpochSeed(Identity.generate(1).seed(), bundle, pinned));
        ok &= throwsKind(BadKey.class, () -> Identity.fromEpochSeed(ie.identity.seed(), bundle, List.of(stranger.publicKey())));
        // B13: Identity.wipe (used on the refused throwaway identity) zeroes the seed copy.
        Identity w = Identity.generate(1);
        w.wipe();
        ok &= Arrays.equals(w.seed(), new byte[64]);
        // B10: decapsulator identity over the epoch key.
        OstrakonSeal.KeyPair kp = OstrakonSeal.generateKeypairFromSeed(ie.identity.seed(), OstrakonSeal.SUITE_MLKEM1024_AESGCM);
        KEM.Decapsulator d = KEM.getInstance("ML-KEM-1024", OstrakonSeal.sunJce()).newDecapsulator(OstrakonSeal.jdkKeyOf(kp.priv));
        Identity ed = Identity.fromEpochDecapsulator(bundle, pinned, d);
        ok &= ed.isDecapsulator() && Arrays.equals(ed.recipientKid(), idKey.publicKey().keyId())
            && Arrays.equals(ed.epochIdentityKid(), idKey.publicKey().keyId());
        ok &= throwsKind(BadKey.class, () -> Identity.fromEpochDecapsulator(bundle, List.of(stranger.publicKey()), d));
        byte[] tampered = bundle.clone();
        tampered[tampered.length - 1] ^= 1;
        ok &= throwsKind(BadKey.class, () -> Identity.fromEpochDecapsulator(tampered, pinned, d));
        RecipientPublicKey er = OstrakonSealV2.epochRecipient(bundle, pinned, 1);
        byte[] msg = rnd(3000);
        byte[] env = OstrakonSealV2.seal(msg, List.of(er), AD, 1, new SealOptions().signer(sender));
        OpenOptions trusted = new OpenOptions().trustedSigners(List.of(sender.publicKey()));
        Opened o = OstrakonSealV2.open(env, List.of(ed), AD, trusted);
        ok &= Arrays.equals(o.message, msg) && o.result.signer == SignerStatus.VERIFIED
            && Arrays.equals(o.result.recipientKid(), idKey.publicKey().keyId());
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.open(env, List.of(ed), AD,
            new OpenOptions().recipientKid(ed.recipientKid())));
        // fromDecapsulator over a key from epochRecipient keeps the epoch flag.
        Identity ed2 = Identity.fromDecapsulator(er, d);
        ok &= Arrays.equals(ed2.recipientKid(), idKey.publicKey().keyId())
            && throwsKind(InvalidFormat.class, () -> OstrakonSealV2.open(env, List.of(ed2), AD,
                new OpenOptions().recipientKid(ed2.recipientKid())));
        // Previous bundle (SEQ rules, scoped per identity and profile).
        long nb = ie.bundle.notBefore, na = ie.bundle.notAfter, life = OstrakonSealV2.DEFAULT_EPOCH_MAX_LIFETIME;
        byte[] resigned = OstrakonSealV2.signEpochBundle(idKey, er, nb, na, 5).toBytes();      // same signed part, new hedged BSIG
        byte[] otherContent = OstrakonSealV2.signEpochBundle(idKey, er, nb, na - 1, 5).toBytes(); // same SEQ, other signed part
        byte[] higher = OstrakonSealV2.signEpochBundle(idKey, er, nb, na, 6).toBytes();
        byte[] otherId = OstrakonSealV2.issueEpochKey(stranger, 1, 1).bundle.toBytes();
        Long now = nb;
        ok &= OstrakonSealV2.epochRecipient(bundle, pinned, 1, now, life, 0, bundle) != null;
        ok &= OstrakonSealV2.epochRecipient(higher, pinned, 1, now, life, 0, bundle) != null;
        ok &= throwsKind(BadKey.class, () -> OstrakonSealV2.epochRecipient(bundle, pinned, 1, now, life, 0, higher));
        ok &= !Arrays.equals(resigned, bundle)
            && OstrakonSealV2.epochRecipient(resigned, pinned, 1, now, life, 0, bundle) != null;
        try {
            OstrakonSealV2.epochRecipient(otherContent, pinned, 1, now, life, 0, bundle);
            ok = false;
        } catch (BadKey e) {
            ok &= e.getMessage().contains("(identity, profile)");
        }
        try {
            OstrakonSealV2.epochRecipient(bundle, pinned, 1, now, life, 6, null);
            ok = false;
        } catch (BadKey e) {
            ok &= e.getMessage().contains("(identity, profile)");
        }
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.epochRecipient(bundle, pinned, 1, now, life, 0, otherId));
        ok &= throwsKind(BadKey.class, () -> OstrakonSealV2.epochRecipient(bundle, pinned, 1, now, life, 0, new byte[10]));
        // B11: the window is checked again at sealing and rewrap against the real clock (or the
        // package-private test seam); a `now` given to epochRecipient is never reused.
        long t = System.currentTimeMillis() / 1000;
        IssuedEpoch live = OstrakonSealV2.issueEpochKey(idKey, 1, 9, t - 10, 100);
        RecipientPublicKey sr = OstrakonSealV2.epochRecipient(live.bundle.toBytes(), pinned, 1);
        RecipientPublicKey verifiedAtT = OstrakonSealV2.epochRecipient(live.bundle.toBytes(), pinned, 1, t, life, 0);
        ok &= OstrakonSealV2.seal(msg, List.of(sr), AD, 1, null).length > 0;
        Identity plain = Identity.generate(1);
        byte[] toPlain = OstrakonSealV2.seal(msg, List.of(plain.publicKey()), AD, 1, null);
        OstrakonSealV2.setEpochNowForTesting(t + 1_000);   // past NOT_AFTER = t + 90
        try {
            for (RecipientPublicKey rk : List.of(sr, verifiedAtT)) {
                ByteArrayOutputStream dst = new ByteArrayOutputStream();
                ok &= throwsKind(BadKey.class, () -> {
                    try {
                        OstrakonSealV2.sealStream(new ByteArrayInputStream(msg), dst, List.of(rk), AD, 1, null);
                    } catch (IOException e) { throw new UncheckedIOException(e); }
                }) && dst.size() == 0;
                ByteArrayOutputStream rdst = new ByteArrayOutputStream();
                ok &= throwsKind(BadKey.class, () -> {
                    try {
                        OstrakonSealV2.rewrapStream(new ByteArrayInputStream(toPlain), rdst, List.of(plain), List.of(rk),
                            OstrakonSealV2.MAX_RECIPIENTS);
                    } catch (IOException e) { throw new UncheckedIOException(e); }
                }) && rdst.size() == 0;
            }
        } finally {
            OstrakonSealV2.setEpochNowForTesting(null);
        }
        // Real clock, no seam: a bundle whose window has passed, verified with a `now` inside it.
        IssuedEpoch past = OstrakonSealV2.issueEpochKey(idKey, 1, 10, t - 1_000, 100);
        RecipientPublicKey pr = OstrakonSealV2.epochRecipient(past.bundle.toBytes(), pinned, 1, t - 950, life, 0);
        ok &= throwsKind(BadKey.class, () -> OstrakonSealV2.seal(msg, List.of(pr), AD, 1, null));
        ok &= OstrakonSealV2.seal(msg, List.of(sr), AD, 1, null).length > 0;   // seam reset
        expect(ok, "tseal00102_epoch_opener_side_decapsulator_previous_bundle_and_window");
    }

    static void testDeclaredLength() {
        Identity a = Identity.generate(1);
        List<RecipientPublicKey> r = List.of(a.publicKey());
        SignerKey s = SignerKey.generate();
        long max = OstrakonSealV2.MAX_PAYLOAD_PLAINTEXT;
        boolean ok = max == ((1L << 38) - 1) * 16_384;
        ok &= throwsKind(ArithmeticException.class, () -> OstrakonSealV2.padme(Long.MAX_VALUE));
        ok &= OstrakonSealV2.padme(Long.MAX_VALUE >> 1) > 0;
        long[][] bad = { { max + 1, 0 }, { Long.MAX_VALUE, 0 }, { Long.MAX_VALUE, 1 }, { max, 1 }, { max - 10, 1 } };
        for (long[] c : bad) {
            for (boolean signed : new boolean[] { false, true }) {
                ByteArrayOutputStream dst = new ByteArrayOutputStream();
                SealOptions so = new SealOptions().length(c[0]).pad(c[1] == 1);
                if (signed) so.signer(s);
                boolean refused = throwsKind(InvalidFormat.class, () -> {
                    try {
                        OstrakonSealV2.sealStream(new ByteArrayInputStream(new byte[0]), dst, r, AD, 1, so);
                    } catch (IOException e) { throw new UncheckedIOException(e); }
                });
                if (!refused || dst.size() != 0) {
                    System.out.println("  declared length " + c[0] + " pad=" + c[1] + " signed=" + signed + " not refused before writing");
                    ok = false;
                }
            }
        }
        // L + trailer over the limit, unpadded.
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.checkDeclaredLength(max - 10, OstrakonSealV2.TRAILER_MIN_LEN, false));
        // Accepted at the limit (checked directly, without streaming 4 PiB).
        OstrakonSealV2.checkDeclaredLength(max, 0, false);
        OstrakonSealV2.checkDeclaredLength(max - OstrakonSealV2.TRAILER_MIN_LEN, OstrakonSealV2.TRAILER_MIN_LEN, false);
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.checkDeclaredLength(max - 8, 0, true));
        expect(ok, "tseal00102_declared_length_checked_before_writing");
    }

    static void testFinalChunkHeldUntilEof() throws Exception {
        Identity a = Identity.generate(1);
        boolean ok = true;
        for (int len : new int[] { 0, 100, 16_384 + 100 }) {
            byte[] env = SealV2Primitives.concat(OstrakonSealV2.seal(rnd(len), List.of(a.publicKey()), AD, 1, null), new byte[] { 0 });
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ok &= throwsKind(DecryptionError.class, () -> {
                try {
                    OstrakonSealV2.openStream(new ByteArrayInputStream(env), out, List.of(a), AD, null);
                } catch (IOException e) { throw new UncheckedIOException(e); }
            });
            ok &= out.size() == (len / 16_384) * 16_384;   // only full chunks, never the final one
        }
        expect(ok, "tseal00102_final_chunk_not_released_before_end_of_input");
    }

    // ---- TSEAL-00103 (v2 test-coverage gaps from the internal AI review) -------------

    /** An InputStream over {@code b} that counts every byte it hands out. */
    static final class CountingInput extends InputStream {
        final byte[] b;
        int off;
        CountingInput(byte[] b) { this.b = b; }
        @Override public int read() { return off < b.length ? b[off++] & 0xff : -1; }
        @Override public int read(byte[] dst, int o, int len) {
            if (len == 0) return 0;
            if (off >= b.length) return -1;
            int k = Math.min(len, b.length - off);
            System.arraycopy(b, off, dst, o, k);
            off += k;
            return k;
        }
    }

    static void testMacBeforePayloadCountingSource() throws Exception {
        Identity a = Identity.generate(1), b = Identity.generate(1);
        byte[] ad = "record-0001 with some associated data".getBytes(StandardCharsets.US_ASCII);
        byte[] msg = rnd(2 * 16_384 + 7);
        boolean ok = true;
        for (boolean anon : new boolean[] { false, true }) {
            byte[] env = OstrakonSealV2.seal(msg, List.of(b.publicKey(), a.publicKey()), ad, 1, new SealOptions().anonymous(anon));
            int hdr = OstrakonSealV2.inspect(env, List.of()).headerLength;
            ok &= hdr == 16 + 2 * 1620 + 64 + ad.length;
            int macAt = 16 + 2 * 1620;
            for (int p : new int[] { macAt, macAt + 31, macAt + 63 }) {
                byte[] bad = env.clone();
                bad[p] ^= 0x04;
                CountingInput src = new CountingInput(bad);
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                boolean failed = throwsKind(DecryptionError.class, () -> {
                    try {
                        OstrakonSealV2.openStream(src, out, List.of(a), ad, null);
                    } catch (IOException e) { throw new UncheckedIOException(e); }
                });
                // FIXED || stanzas || HEADER_MAC || AD only: no salt, commitment or chunk byte.
                if (!failed || src.off != hdr || out.size() != 0) {
                    System.out.println("  MAC flip at " + p + " anonymous=" + anon + ": read " + src.off + " (header " + hdr
                        + "), released " + out.size() + ", DecryptionError " + failed);
                    ok = false;
                }
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            CountingInput src = new CountingInput(env);
            ok &= OstrakonSealV2.openStream(src, out, List.of(a), ad, null).messageLength == msg.length
                && Arrays.equals(out.toByteArray(), msg) && src.off == env.length;
        }
        expect(ok, "tseal00103_header_mac_verified_before_any_payload_byte_read");
    }

    /** Serves {@code env}, reports end of input (-1) once, then one byte 0x00 if {@code extra}, then -1. */
    static final class EofThenByte extends InputStream {
        final byte[] env;
        final boolean extra;
        int off;
        boolean eofGiven, extraGiven;
        EofThenByte(byte[] env, boolean extra) { this.env = env; this.extra = extra; }
        @Override public int read() {
            if (off < env.length) return env[off++] & 0xff;
            if (!eofGiven) { eofGiven = true; return -1; }
            if (extra && !extraGiven) { extraGiven = true; return 0; }
            return -1;
        }
        @Override public int read(byte[] dst, int o, int len) {
            if (len == 0) return 0;
            if (off < env.length) {
                int k = Math.min(len, env.length - off);
                System.arraycopy(env, off, dst, o, k);
                off += k;
                return k;
            }
            int c = read();
            if (c < 0) return -1;
            dst[o] = (byte) c;
            return 1;
        }
    }

    static void testByteAfterEndOfInput() throws Exception {
        Identity a = Identity.generate(1);
        boolean ok = true;
        for (int len : new int[] { 0, 5, 16_384 + 5 }) {
            byte[] msg = rnd(len);
            byte[] env = OstrakonSealV2.seal(msg, List.of(a.publicKey()), AD, 1, null);
            EofThenByte src = new EofThenByte(env, true);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            boolean failed = throwsKind(DecryptionError.class, () -> {
                try {
                    OstrakonSealV2.openStream(src, out, List.of(a), AD, null);
                } catch (IOException e) { throw new UncheckedIOException(e); }
            });
            if (!failed || out.size() != (len / 16_384) * 16_384 || !src.extraGiven) {
                System.out.println("  byte after end of input, len " + len + ": DecryptionError " + failed + ", released "
                    + out.size() + ", extra byte read " + src.extraGiven);
                ok = false;
            }
            // Control: the same source without the extra byte opens.
            ByteArrayOutputStream good = new ByteArrayOutputStream();
            OstrakonSealV2.openStream(new EofThenByte(env, false), good, List.of(a), AD, null);
            ok &= Arrays.equals(good.toByteArray(), msg);
        }
        expect(ok, "tseal00103_one_read_after_final_chunk_byte_after_eof_fails");
    }

    // ---- random-access opening (TSEAL-00106), mirroring the Python, Go and Rust tests ----

    static final int RA_CHUNK = OstrakonSealV2.CHUNK_SIZE, RA_E = RA_CHUNK + OstrakonSealV2.AEAD_TAG_LEN;

    /** An envelope whose payload plaintext is exactly {@code p} (no framing applied), profile 0x01, tagged. */
    static byte[] raRawEnvelope(byte[] p, List<RecipientPublicKey> recipients, int flags) {
        byte[] fixed = SealV2Primitives.concat(SealV2Primitives.be(0, 6), new byte[] { 0x06, 0x01 },
            SealV2Primitives.be(flags, 2), SealV2Primitives.be(AD.length, 4), SealV2Primitives.be(recipients.size(), 2));
        byte[] fk = OstrakonSealV2.PRODUCTION.fileKey();
        List<byte[]> stanzas = new ArrayList<>();
        for (RecipientPublicKey r : recipients) stanzas.add(OstrakonSealV2.makeStanza(fk, r, fixed, false));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(fixed);
        for (byte[] s : stanzas) out.writeBytes(s);
        out.writeBytes(OstrakonSealV2.headerMac(fk, fixed, stanzas, AD));
        out.writeBytes(AD);
        byte[] salt = OstrakonSealV2.PRODUCTION.salt();
        byte[][] k = OstrakonSealV2.cobblestoneKeys(fk, salt, OstrakonSealV2.payloadContext(Arrays.copyOf(fixed, 14), AD));
        out.writeBytes(salt);
        out.writeBytes(k[2]);
        SealV2Primitives.Gcm g = new SealV2Primitives.Gcm(k[0]);
        for (long i = 0, off = 0; ; i++, off += RA_CHUNK) {
            int len = (int) Math.min(RA_CHUNK, p.length - off);
            byte[] nonce = k[1].clone();
            for (int b = 0; b < 8; b++) nonce[11 - b] ^= (byte) (i >>> (8 * b));
            out.writeBytes(g.seal(nonce, p, (int) off, len));
            if (len < RA_CHUNK) break;
        }
        return out.toByteArray();
    }

    static byte[] raPadded(byte[] body, int padByte) {
        int total = (int) OstrakonSealV2.padme(8 + body.length);
        byte[] p = new byte[total];
        System.arraycopy(SealV2Primitives.be(body.length, 8), 0, p, 0, 8);
        System.arraycopy(body, 0, p, 8, body.length);
        Arrays.fill(p, 8 + body.length, total, (byte) padByte);
        return p;
    }

    /** m ‖ signer kid ‖ kids ‖ N ‖ a signature-sized blob (random access never verifies it). */
    static byte[] raSignedRaw(byte[] m, List<byte[]> kids, int n, RecipientPublicKey r) {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.writeBytes(m);
        b.writeBytes(rnd(OstrakonSealV2.KEY_ID_LEN));
        for (byte[] k : kids) b.writeBytes(k);
        b.writeBytes(SealV2Primitives.be(n, 2));
        b.writeBytes(rnd(OstrakonSealV2.MLDSA87_SIG_LEN));
        return raRawEnvelope(b.toByteArray(), List.of(r), OstrakonSealV2.FLAG_SIGNED);
    }

    static byte[] clampSlice(byte[] m, long off, int n) {
        int a = (int) Math.min(off, m.length);
        int z = off > m.length ? m.length : (int) Math.min(off + n, m.length);
        return Arrays.copyOfRange(m, a, z);
    }

    static void testRandomAccessRoundTrip() throws Exception {
        Identity a = Identity.generate(1), b = Identity.generate(1);
        SignerKey s = SignerKey.generate();
        boolean ok = true;
        for (int n : new int[] { 0, 1, RA_CHUNK - 1, RA_CHUNK, RA_CHUNK + 1, 3 * RA_CHUNK + 100 }) {
            byte[] m = rnd(n);
            for (int flags = 0; flags < 8; flags++) {
                SealOptions so = new SealOptions().pad((flags & 4) != 0).anonymous((flags & 2) != 0);
                if ((flags & 1) != 0) so.signer(s);
                byte[] env = OstrakonSealV2.seal(m, List.of(b.publicKey(), a.publicKey()), AD, 1, so);
                for (int src = 0; src < 2; src++) {
                    RandomAccessReader r = src == 0 ? OstrakonSealV2.openRandomAccess(env, List.of(a), AD, null)
                        : OstrakonSealV2.openRandomAccess(new MemChannel(env), List.of(a), AD, null);
                    ok &= r.messageLength() == n && r.signed == ((flags & 1) != 0) && r.nrecip == 2 && r.profile == 1
                        && r.flags == flags && Arrays.equals(r.ad(), AD) && Arrays.equals(r.recipientKid(), a.recipientKid());
                    long[][] reads = { { 0, n }, { 0, 5 }, { n / 2, RA_CHUNK + 7 }, { Math.max(n - 3, 0), 10 },
                        { RA_CHUNK - 2, 4 }, { n + 5, 3 }, { Long.MAX_VALUE, 16 } };
                    for (long[] rd : reads) {
                        if (!Arrays.equals(r.readAt(rd[0], (int) rd[1]), clampSlice(m, rd[0], (int) rd[1]))) {
                            System.out.println("  n=" + n + " flags=" + flags + " read " + rd[0] + "+" + rd[1]);
                            ok = false;
                        }
                    }
                    r.close();
                }
            }
        }
        // No signer is ever reported: the reader has no signer accessor at all.
        for (java.lang.reflect.Method mt : RandomAccessReader.class.getMethods()) {
            ok &= !mt.getName().toLowerCase(Locale.ROOT).contains("signer");
        }
        for (java.lang.reflect.Method mt : RandomAccessOptions.class.getMethods()) {
            String nm = mt.getName().toLowerCase(Locale.ROOT);
            ok &= !nm.contains("signer") && !nm.contains("kid");
        }
        expect(ok, "tseal00106_random_access_round_trip_every_flag_and_source");
    }

    static void testRandomAccessOpenFailures() {
        Identity a = Identity.generate(1), b = Identity.generate(1);
        byte[] m = rnd(2 * RA_CHUNK + 10);
        byte[] env = OstrakonSealV2.seal(m, List.of(a.publicKey()), AD, 1, null);
        int hl = OstrakonSealV2.inspect(env, List.of()).headerLength;
        int pay = hl + OstrakonSealV2.SALT_LEN + OstrakonSealV2.COMMITMENT_LEN;
        java.util.function.IntFunction<byte[]> flip = p -> { byte[] t = env.clone(); t[p] ^= 1; return t; };
        Object[][] cases = {
            { "header MAC", flip.apply(hl - AD.length - 1), a, AD, DecryptionError.class },
            { "AD", env, a, "record-0002".getBytes(StandardCharsets.US_ASCII), DecryptionError.class },
            { "salt", flip.apply(hl), a, AD, DecryptionError.class },
            { "commitment", flip.apply(hl + OstrakonSealV2.SALT_LEN), a, AD, DecryptionError.class },
            { "final chunk", flip.apply(env.length - 1), a, AD, DecryptionError.class },
            { "truncated 1", Arrays.copyOf(env, env.length - 1), a, AD, DecryptionError.class },
            { "cut at boundary", Arrays.copyOf(env, pay + 2 * RA_E), a, AD, DecryptionError.class },
            { "cut to 15", Arrays.copyOf(env, pay + 2 * RA_E + 15), a, AD, DecryptionError.class },
            { "no chunks", Arrays.copyOf(env, pay), a, AD, DecryptionError.class },
            { "no payload", Arrays.copyOf(env, hl + 10), a, AD, DecryptionError.class },
            { "extended 1", SealV2Primitives.concat(env, new byte[1]), a, AD, DecryptionError.class },
            { "extended chunk", SealV2Primitives.concat(env, new byte[RA_E]), a, AD, DecryptionError.class },
            { "wrong identity", env, b, AD, NoMatchingRecipient.class },
            { "bad variant", SealV2Primitives.concat(Arrays.copyOf(env, 6), new byte[] { 4 }, Arrays.copyOfRange(env, 7, env.length)),
                a, AD, InvalidFormat.class },
            { "truncated header", Arrays.copyOf(env, OstrakonSealV2.FIXED_LEN + 5), a, AD, InvalidFormat.class },
        };
        boolean ok = true;
        for (Object[] c : cases) {
            @SuppressWarnings("unchecked") Class<? extends Throwable> want = (Class<? extends Throwable>) c[4];
            boolean hit = throwsKind(want, () -> OstrakonSealV2.openRandomAccess((byte[]) c[1], List.of((Identity) c[2]), (byte[]) c[3], null));
            if (!hit) System.out.println("  random access open failure case: " + c[0]);
            ok &= hit;
        }
        // One message for every authentication failure.
        try {
            OstrakonSealV2.openRandomAccess(flip.apply(env.length - 1), List.of(a), AD, null);
            ok = false;
        } catch (DecryptionError e) {
            ok &= e.getMessage().equals("envelope failed authentication");
        }
        // Header MAC checked before any payload byte: a MAC flip reads only the header.
        byte[] bad = flip.apply(hl - AD.length - 1);
        CountingChannel cc = new CountingChannel(bad);
        ok &= throwsKind(DecryptionError.class, () -> {
            try { OstrakonSealV2.openRandomAccess(cc, List.of(a), AD, null); }
            catch (IOException e) { throw new UncheckedIOException(e); }
        }) && cc.maxEnd == hl;
        // maxAnonymousStanzas: 0 refuses every anonymous envelope, n bounds NRECIP.
        byte[] anon = OstrakonSealV2.seal(m, List.of(b.publicKey(), a.publicKey()), AD, 1, new SealOptions().anonymous(true));
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.openRandomAccess(anon, List.of(a), AD,
            new RandomAccessOptions().maxAnonymousStanzas(0)));
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.openRandomAccess(anon, List.of(a), AD,
            new RandomAccessOptions().maxAnonymousStanzas(1)));
        ok &= OstrakonSealV2.openRandomAccess(anon, List.of(a), AD, new RandomAccessOptions().maxAnonymousStanzas(2))
            .messageLength() == m.length;
        ok &= OstrakonSealV2.openRandomAccess(anon, List.of(a), AD, null).messageLength() == m.length;
        ok &= throwsKind(InvalidFormat.class, () -> new RandomAccessOptions().maxAnonymousStanzas(-1));
        // Tagged bound: the real stanza fifth among tag matches is never attempted.
        Identity real = Identity.generate(1);
        byte[] five = decoyEnvelope(real.publicKey(), 4, m, false);
        byte[] four = decoyEnvelope(real.publicKey(), 3, m, false);
        ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.openRandomAccess(five, List.of(real), AD, null));
        ok &= Arrays.equals(OstrakonSealV2.openRandomAccess(four, List.of(real), AD, null).readAt(0, m.length), m);
        // Wrong profile (no identity of the envelope's profile): BadKey, via a profile 0x02 header.
        byte[] p2 = env.clone();
        p2[7] = 0x02;
        ok &= throwsKind(BadKey.class, () -> OstrakonSealV2.openRandomAccess(p2, List.of(a), AD, null));
        expect(ok, "tseal00106_random_access_open_failures");
    }

    /** Records the furthest byte any read touched. */
    static final class CountingChannel extends MemChannel {
        long maxEnd;
        CountingChannel(byte[] d) { super(d); }
        @Override public int read(java.nio.ByteBuffer dst) {
            int n = super.read(dst);
            if (n > 0) maxEnd = Math.max(maxEnd, pos);
            return n;
        }
    }

    static void testRandomAccessSpentAndShrink() throws Exception {
        Identity a = Identity.generate(1);
        byte[] m = rnd(3 * RA_CHUNK + 10);
        byte[] env = OstrakonSealV2.seal(m, List.of(a.publicKey()), AD, 1, null);
        int pay = env.length - (m.length + 16 * 4);
        boolean ok = true;
        byte[] bad = env.clone();
        bad[pay + RA_E + 5] ^= (byte) 0x80;                                   // chunk 1, not read at open
        RandomAccessReader r = OstrakonSealV2.openRandomAccess(bad, List.of(a), AD, null);
        ok &= Arrays.equals(r.readAt(0, 100), Arrays.copyOf(m, 100));
        ok &= throwsKind(DecryptionError.class, () -> r.readAt(RA_CHUNK + 1, 10));
        ok &= throwsKind(DecryptionError.class, () -> r.readAt(0, 10));      // spent after a failure
        // Reordered chunks 0 and 1.
        byte[] sw = env.clone();
        System.arraycopy(env, pay + RA_E, sw, pay, RA_E);
        System.arraycopy(env, pay, sw, pay + RA_E, RA_E);
        RandomAccessReader r2 = OstrakonSealV2.openRandomAccess(sw, List.of(a), AD, null);
        ok &= throwsKind(DecryptionError.class, () -> r2.readAt(0, 1));
        // A source that shrinks after the open: DecryptionError, reader spent.
        MemChannel ch = new MemChannel(env.clone());
        RandomAccessReader r3 = OstrakonSealV2.openRandomAccess(ch, List.of(a), AD, null);
        ok &= Arrays.equals(r3.readAt(RA_CHUNK + 3, 4), Arrays.copyOfRange(m, RA_CHUNK + 3, RA_CHUNK + 7));
        ch.truncate(env.length - 2 * RA_E);
        ok &= throwsKind(DecryptionError.class, () -> r3.readAt(RA_CHUNK + 3, 4));
        ok &= throwsKind(DecryptionError.class, () -> r3.readAt(0, 1));
        // The same over a real file channel.
        Path dir = Files.createTempDirectory("ostrakon-ra");
        Path f = dir.resolve("env");
        Files.write(f, env);
        try (java.nio.channels.FileChannel fc = java.nio.channels.FileChannel.open(f, StandardOpenOption.READ)) {
            RandomAccessReader r4 = OstrakonSealV2.openRandomAccess(fc, List.of(a), AD, null);
            ok &= Arrays.equals(r4.readAt(2 * RA_CHUNK - 5, 20), Arrays.copyOfRange(m, 2 * RA_CHUNK - 5, 2 * RA_CHUNK + 15));
            try (java.nio.channels.FileChannel w = java.nio.channels.FileChannel.open(f, StandardOpenOption.WRITE)) {
                w.truncate(env.length - 2 * RA_E);
            }
            ok &= throwsKind(DecryptionError.class, () -> r4.readAt(RA_CHUNK + 3, 4));
        } finally {
            Files.deleteIfExists(f);
            Files.deleteIfExists(dir);
        }
        expect(ok, "tseal00106_random_access_failed_read_spends_reader_and_shrinking_source");
    }

    static void testRandomAccessPadding() {
        Identity a = Identity.generate(1);
        List<RecipientPublicKey> rs = List.of(a.publicKey());
        int fp = OstrakonSealV2.FLAG_PADDED;
        byte[] body = rnd(3 * RA_CHUNK + 500);
        boolean ok = true;
        // Non-zero padding in the final chunk.
        ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.openRandomAccess(raRawEnvelope(raPadded(body, 1), rs, fp),
            List.of(a), AD, null));
        // 8 + LEN > len(P); Padmé rule broken; LEN >= 2^63 (negative as a long).
        for (long ln : new long[] { body.length + (1L << 20), 0, -8, -1, Long.MIN_VALUE }) {
            byte[] p = raPadded(body, 0);
            System.arraycopy(SealV2Primitives.be(ln, 8), 0, p, 0, 8);
            ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.openRandomAccess(raRawEnvelope(p, rs, fp), List.of(a), AD, null));
        }
        // P shorter than the prefix.
        ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.openRandomAccess(raRawEnvelope(new byte[3], rs, fp), List.of(a), AD, null));
        // 8 + LEN = 2^21 + 1: Padmé pads to 2^21 + 65 536, so chunks 129-131 are all
        // padding. Non-zero padding there: random access opens (never read), a full open rejects.
        int blen = (1 << 21) - 7;
        byte[] p = raPadded(new byte[blen], 0);
        int mid = ((8 + blen) / RA_CHUNK + 1) * RA_CHUNK;
        p[mid + 3] = 7;
        byte[] env = raRawEnvelope(p, rs, fp);
        RandomAccessReader r = OstrakonSealV2.openRandomAccess(env, List.of(a), AD, null);
        ok &= r.messageLength() == blen;
        ok &= Arrays.equals(r.readAt(0, 16), new byte[16]) && Arrays.equals(r.readAt(blen - 1, 1), new byte[1]);
        ok &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.open(env, List.of(a), AD, null));
        // Non-zero padding in a (non-final) chunk a read touches: chunk 128 holds the
        // last body byte (P offset 2^21) and padding after it. The open succeeds, a
        // read away from it succeeds, a read touching it fails and spends the reader.
        byte[] p2 = raPadded(new byte[blen], 0);
        p2[(1 << 21) + 5] = 1;
        RandomAccessReader r2 = OstrakonSealV2.openRandomAccess(raRawEnvelope(p2, rs, fp), List.of(a), AD, null);
        ok &= Arrays.equals(r2.readAt(0, 16), new byte[16]);
        ok &= throwsKind(DecryptionError.class, () -> r2.readAt(blen - 1, 1));
        ok &= throwsKind(DecryptionError.class, () -> r2.readAt(0, 1));
        expect(ok, "tseal00106_random_access_padding");
    }

    static void testRandomAccessSigned() {
        Identity a = Identity.generate(1), b = Identity.generate(1);
        byte[] m = rnd(RA_CHUNK + 77);
        boolean ok = true;
        // Not listed / bogus signature: random access checks the structure only and reports no signer.
        for (byte[] kid : List.of(b.recipientKid(), a.recipientKid())) {
            RandomAccessReader r = OstrakonSealV2.openRandomAccess(raSignedRaw(m, List.of(kid), 1, a.publicKey()), List.of(a), AD, null);
            ok &= r.signed && r.messageLength() == m.length && Arrays.equals(r.readAt(0, m.length + 100), m);
            // A full open with that signer untrusted still works (unverified); random access agrees on M.
        }
        List<byte[]> ka = List.of(a.recipientKid());
        ok &= throwsKind(SignerError.class, () -> OstrakonSealV2.openRandomAccess(raSignedRaw(m, ka, 0, a.publicKey()), List.of(a), AD, null));
        ok &= throwsKind(SignerError.class, () -> OstrakonSealV2.openRandomAccess(raSignedRaw(m, ka, 1025, a.publicKey()), List.of(a), AD, null));
        ok &= throwsKind(SignerError.class, () -> OstrakonSealV2.openRandomAccess(raSignedRaw(new byte[0], ka, 2, a.publicKey()), List.of(a), AD, null));
        ok &= throwsKind(SignerError.class, () -> OstrakonSealV2.openRandomAccess(
            raRawEnvelope(rnd(OstrakonSealV2.TRAILER_MIN_LEN - 1), List.of(a.publicKey()), OstrakonSealV2.FLAG_SIGNED), List.of(a), AD, null));
        // A really signed envelope: M located correctly, still no signer reported.
        SignerKey s = SignerKey.generate();
        byte[] env = OstrakonSealV2.seal(m, List.of(a.publicKey()), AD, 1, new SealOptions().signer(s).pad(true));
        RandomAccessReader r = OstrakonSealV2.openRandomAccess(env, List.of(a), AD, null);
        ok &= r.signed && r.messageLength() == m.length && Arrays.equals(r.readAt(0, 1 << 20), m);
        expect(ok, "tseal00106_random_access_signed_structure_only_no_signer");
    }

    static void testRandomAccessArguments() throws Exception {
        Identity a = Identity.generate(1);
        byte[] m = "hello".getBytes(StandardCharsets.US_ASCII);
        RandomAccessReader r = OstrakonSealV2.openRandomAccess(OstrakonSealV2.seal(m, List.of(a.publicKey()), AD, 1, null), List.of(a), AD, null);
        boolean ok = true;
        ok &= throwsKind(InvalidFormat.class, () -> r.readAt(-1, 1));
        ok &= throwsKind(InvalidFormat.class, () -> r.readAt(0, -1));
        ok &= r.readAt(5, 3).length == 0 && r.readAt(Long.MAX_VALUE, Integer.MAX_VALUE >>> 8).length == 0;
        // The read bound: refused with InvalidFormat before any chunk is read, reader not spent.
        ok &= OstrakonSealV2.MAX_RANDOM_ACCESS_READ == 1 << 24;
        ok &= throwsKind(InvalidFormat.class, () -> r.readAt(0, OstrakonSealV2.MAX_RANDOM_ACCESS_READ + 1));
        ok &= Arrays.equals(r.readAt(0, OstrakonSealV2.MAX_RANDOM_ACCESS_READ), m);
        ok &= throwsKind(InvalidFormat.class, () -> OstrakonSealV2.openRandomAccess((byte[]) null, List.of(a), AD, null));
        ok &= throwsKind(BadKey.class, () -> OstrakonSealV2.openRandomAccess(new byte[100], null, AD, null));
        // Close: later reads refused, close is idempotent.
        r.close();
        r.close();
        ok &= throwsKind(InvalidFormat.class, () -> r.readAt(0, 1));
        // A null expected AD means the empty AD.
        byte[] noAd = OstrakonSealV2.seal(m, List.of(a.publicKey()), new byte[0], 1, null);
        ok &= Arrays.equals(OstrakonSealV2.openRandomAccess(noAd, List.of(a), null, null).readAt(0, 5), m);
        expect(ok, "tseal00106_random_access_arguments_read_bound_close");
    }

    static void testRandomAccessConcurrent() throws Exception {
        Identity a = Identity.generate(1);
        byte[] m = rnd(5 * RA_CHUNK + 123);
        RandomAccessReader r = OstrakonSealV2.openRandomAccess(new MemChannel(OstrakonSealV2.seal(m, List.of(a.publicKey()), AD, 1, null)),
            List.of(a), AD, null);
        // Every worker failure (a wrong byte or any Throwable) is collected; a
        // worker that dies is a failure, never a silent pass.
        List<String> errors = Collections.synchronizedList(new ArrayList<>());
        int[] done = new int[1];
        List<Thread> ts = new ArrayList<>();
        for (int t = 0; t < 6; t++) {
            final int seed = t;
            ts.add(new Thread(() -> {
                try {
                    byte[] rs = rnd(8 * 60 + seed);      // test data stream, not a PRNG
                    for (int k = 0; k < 60; k++) {
                        long v = SealV2Primitives.readBe(rs, seed + 8 * k, 8) & Long.MAX_VALUE;
                        int off = (int) (v % m.length), n = 1 + (int) ((v >>> 32) % (3 * RA_CHUNK));
                        if (!Arrays.equals(r.readAt(off, n), clampSlice(m, off, n))) errors.add("thread " + seed + ": read " + off + "+" + n);
                    }
                    synchronized (done) { done[0]++; }
                } catch (Throwable e) {
                    errors.add("thread " + seed + ": " + e);
                }
            }));
        }
        for (Thread t : ts) t.start();
        for (Thread t : ts) t.join();
        for (String e : errors) System.out.println("  " + e);
        expect(errors.isEmpty() && done[0] == ts.size(), "tseal00106_random_access_concurrent_reads");
    }

    /** A channel whose read() makes no progress: never data, never end of stream. */
    static final class StuckChannel extends MemChannel {
        StuckChannel(byte[] d) { super(d); }
        @Override public int read(java.nio.ByteBuffer dst) { return 0; }
    }

    static void testRandomAccessChannelSources() throws Exception {
        Identity a = Identity.generate(1);
        byte[] m = rnd(2 * RA_CHUNK + 9);
        byte[] env = OstrakonSealV2.seal(m, List.of(a.publicKey()), AD, 1, null);
        boolean ok = true;
        // A channel returning 0 forever: an I/O error after a bounded number of tries, no busy loop.
        try {
            OstrakonSealV2.openRandomAccess(new StuckChannel(env), List.of(a), AD, null);
            ok = false;
        } catch (IOException e) {
            ok &= e.getMessage().contains("no progress");
        }
        // A FileChannel is read positionally: its own position is never moved.
        Path dir = Files.createTempDirectory("ostrakon-ra-pos");
        Path f = dir.resolve("env");
        Files.write(f, env);
        try (java.nio.channels.FileChannel fc = java.nio.channels.FileChannel.open(f, StandardOpenOption.READ)) {
            fc.position(7);
            RandomAccessReader r = OstrakonSealV2.openRandomAccess(fc, List.of(a), AD, null);
            ok &= Arrays.equals(r.readAt(RA_CHUNK - 4, 20), Arrays.copyOfRange(m, RA_CHUNK - 4, RA_CHUNK + 16));
            ok &= fc.position() == 7;
            r.close();
            ok &= throwsKind(InvalidFormat.class, () -> r.readAt(0, 1));
        } finally {
            Files.deleteIfExists(f);
            Files.deleteIfExists(dir);
        }
        expect(ok, "tseal00106_random_access_channel_no_progress_and_positional_file_reads");
    }

    static void testSealerFreshness() {
        Identity a = Identity.generate(1);
        byte[] msg = "same input twice".getBytes(StandardCharsets.US_ASCII);
        SealOptions so = new SealOptions().tsMs(1_764_892_800_000L);
        byte[][] envs = { OstrakonSealV2.seal(msg, List.of(a.publicKey()), AD, 1, so),
                          OstrakonSealV2.seal(msg, List.of(a.publicKey()), AD, 1, so) };
        byte[][] enc = new byte[2][], salt = new byte[2][], fk = new byte[2][], mac = new byte[2][], fixed = new byte[2][];
        boolean ok = true;
        for (int k = 0; k < 2; k++) {
            byte[] env = envs[k];
            int hdr = OstrakonSealV2.inspect(env, List.of()).headerLength;
            fixed[k] = Arrays.copyOf(env, 16);
            byte[] stanza = Arrays.copyOfRange(env, 16, 16 + 1620);
            enc[k] = Arrays.copyOfRange(stanza, 4, 4 + 1568);
            mac[k] = Arrays.copyOfRange(env, 16 + 1620, 16 + 1620 + 64);
            salt[k] = Arrays.copyOfRange(env, hdr, hdr + 24);
            // Recover the file key through package-private access: the identity's KEM step and the HPKE open.
            byte[] ss = a.decapsulate(enc[k]);
            fk[k] = SealV2Primitives.hpkeOpenWithSecret(0x0042, ss, SealV2Primitives.concat(OstrakonSealV2.WRAP_INFO, fixed[k]),
                new byte[0], Arrays.copyOfRange(stanza, 4 + 1568, stanza.length));
            ok &= fk[k] != null && fk[k].length == 32
                && Arrays.equals(OstrakonSealV2.headerMac(fk[k], fixed[k], List.of(stanza), AD), mac[k]);
        }
        ok &= Arrays.equals(fixed[0], fixed[1]);
        ok &= !Arrays.equals(enc[0], enc[1]) && !Arrays.equals(salt[0], salt[1]) && !Arrays.equals(fk[0], fk[1])
            && !Arrays.equals(mac[0], mac[1]);
        expect(ok, "tseal00103_sealer_freshness_enc_salt_file_key");
    }

    static boolean refusesExisting(Path p) {
        try (var c = OstrakonSealV2.createExclusive(p)) {
            return false;
        } catch (FileAlreadyExistsException e) {
            return true;
        } catch (IOException e) {
            System.out.println("  createExclusive(" + p + "): " + e);
            return false;
        }
    }

    static void testOpenFileTempFile() throws Exception {
        Path dir = Files.createTempDirectory("ostrakon-v2-java-tmp");
        boolean posix = Files.getFileStore(dir).supportsFileAttributeView(java.nio.file.attribute.PosixFileAttributeView.class);
        try {
            Identity a = Identity.generate(1);
            byte[] msg = rnd(40_000);
            Path src = dir.resolve("env.bin"), dst = dir.resolve("out.bin");
            Files.write(src, OstrakonSealV2.seal(msg, List.of(a.publicKey()), AD, 1, null));
            OstrakonSealV2.openFile(src, dst, List.of(a), AD, null);
            boolean ok = Arrays.equals(Files.readAllBytes(dst), msg);
            if (posix) {
                ok &= java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(dst)).equals("rw-------");
            }
            // createExclusive refuses an existing file and an existing symbolic link (never follows it).
            Path existing = dir.resolve("existing");
            Files.write(existing, new byte[] { 1 });
            ok &= refusesExisting(existing);
            Path victim = dir.resolve("victim"), link = dir.resolve("link");
            Files.write(victim, new byte[] { 7 });
            boolean linked = true;
            try {
                Files.createSymbolicLink(link, victim);
            } catch (UnsupportedOperationException | IOException e) {
                linked = false;
            }
            if (linked) ok &= refusesExisting(link) && Arrays.equals(Files.readAllBytes(victim), new byte[] { 7 });
            Path fresh = dir.resolve("fresh");
            try (var c = OstrakonSealV2.createExclusive(fresh)) {
                c.write(java.nio.ByteBuffer.wrap(new byte[] { 1, 2 }));
            }
            if (posix) {
                ok &= java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(fresh)).equals("rw-------");
            }
            System.out.println("  POSIX mode checked: " + posix + ", symlink case: " + linked);
            expect(ok, "tseal00102_open_file_temp_exclusive_nofollow_0600");
        } finally {
            try (var ls = Files.list(dir)) {
                for (Path p : ls.toList()) Files.delete(p);
            }
            Files.delete(dir);
        }
    }

    // ---- 5. interop with the Python reference ----------------------------------------

    static final class Py implements AutoCloseable {
        final Process p;
        final BufferedWriter in;
        final BufferedReader out;

        Py(Process p) {
            this.p = p;
            this.in = new BufferedWriter(new OutputStreamWriter(p.getOutputStream(), StandardCharsets.UTF_8));
            this.out = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8), 1 << 20);
        }

        Map<String, Object> call(Map<String, Object> req) throws IOException {
            in.write(Json.write(req));
            in.write('\n');
            in.flush();
            String line = out.readLine();
            if (line == null) throw new IOException("python helper exited");
            return m(Json.parse(line));
        }

        Map<String, Object> must(Map<String, Object> req) throws IOException {
            Map<String, Object> r = call(req);
            if (r.containsKey("error")) throw new IllegalStateException("python " + req.get("op") + ": " + r.get("error") + ": " + r.get("detail"));
            return r;
        }

        @Override public void close() throws Exception {
            in.close();
            p.waitFor();
        }
    }

    static Map<String, Object> req(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int k = 0; k < kv.length; k += 2) m.put((String) kv[k], kv[k + 1]);
        return m;
    }

    static void testInteropPython() throws Exception {
        String py = Optional.ofNullable(System.getenv("OSTRAKON_PYTHON")).orElse("python3");
        boolean required = "require".equals(System.getenv("OSTRAKON_SEAL_V2_INTEROP"));
        Path script = Paths.get("../go/v2/testdata/py_interop.py").toAbsolutePath().normalize();
        int probe;
        try {
            Process pr = new ProcessBuilder(py, "-I", "-B", "-c",
                "import sys; assert sys.version_info >= (3, 11); "
                    + "from cryptography.hazmat.primitives import hpke; "
                    + "from cryptography.hazmat.primitives.asymmetric import mldsa; hpke.KEM.MLKEM1024")
                .redirectErrorStream(true).start();
            pr.getInputStream().readAllBytes();
            probe = pr.waitFor();
        } catch (IOException e) {
            probe = -1;
        }
        if (probe != 0) {
            String msg = "interop_python (Python with cryptography >= 51 not available: " + py + ")";
            if (required) expect(false, msg);
            else System.out.println("SKIP " + msg + "; set OSTRAKON_PYTHON, or OSTRAKON_SEAL_V2_INTEROP=require to fail instead");
            return;
        }
        ProcessBuilder pb = new ProcessBuilder(py, "-I", "-B", script.toString()).redirectError(ProcessBuilder.Redirect.INHERIT);
        pb.environment().put("PYTHONDONTWRITEBYTECODE", "1");
        boolean ok = true;
        int cases = 0;
        try (Py p = new Py(pb.start())) {
            SignerKey signer = SignerKey.generate();
            Map<String, Object> r = p.must(req("op", "signer", "seed", hx(signer.seed())));
            ok &= r.get("pk").equals(hx(signer.publicKey().toBytes())) && r.get("kid").equals(hx(signer.publicKey().keyId()));

          // Both profiles; profile 0x02 since TSEAL-00116 (seeds swapped both ways).
          for (int prof : new int[] { 1, 2 }) {
            final long lp = prof;
            Identity jid = Identity.generate(prof);
            Map<String, Object> g = p.must(req("op", "gen", "profile", lp));
            String pyHandle = (String) g.get("handle");
            RecipientPublicKey pyPk = RecipientPublicKey.fromBytes(prof, hex(g.get("pk")));
            r = p.must(req("op", "kid", "profile", lp, "pk", hx(jid.publicKey().toBytes())));
            ok &= r.get("kid").equals(hx(jid.publicKey().keyId()));
            r = p.must(req("op", "import", "profile", lp, "seed", hx(jid.seed())));
            ok &= r.get("pk").equals(hx(jid.publicKey().toBytes()));
            ok &= Identity.fromSeed(prof, hex(g.get("seed"))).publicKey().equals(pyPk);

            boolean[][] flagsets = { { false, false, false }, { true, false, false }, { false, true, false },
                { false, false, true }, { true, true, true } };   // pad, anonymous, signed
            byte[][] msgs = { new byte[0], "hello".getBytes(StandardCharsets.US_ASCII), rnd(16384), rnd(3 * 16384 + 777) };
            OpenOptions trusted = new OpenOptions().trustedSigners(List.of(signer.publicKey()));
            for (boolean[] fs : flagsets) {
                for (byte[] msg : msgs) {
                    cases++;
                    String tag = "profile=" + prof + " pad=" + fs[0] + " anon=" + fs[1] + " signed=" + fs[2] + " len=" + msg.length;
                    // Python seals to Java (and itself); Java opens.
                    r = p.must(req("op", "seal", "profile", lp,
                        "recipients", List.of(hx(jid.publicKey().toBytes()), hx(pyPk.toBytes())),
                        "ad", hx(AD), "msg", hx(msg), "pad", fs[0], "anonymous", fs[1],
                        "signer_seed", fs[2] ? hx(signer.seed()) : ""));
                    byte[] env = hex(r.get("env"));
                    Opened o = OstrakonSealV2.open(env, List.of(jid), AD, trusted);
                    SignerStatus want = fs[2] ? SignerStatus.VERIFIED : SignerStatus.UNSIGNED;
                    boolean good = Arrays.equals(o.message, msg) && o.result.signer == want && o.result.nrecip == 2;
                    Inspection ins = OstrakonSealV2.inspect(env, List.of(jid.publicKey()));
                    good &= ins.padded == fs[0] && ins.anonymous == fs[1] && ins.signed == fs[2];
                    byte[] bad = env.clone();
                    bad[bad.length - 1] ^= 1;
                    good &= throwsKind(DecryptionError.class, () -> OstrakonSealV2.open(bad, List.of(jid), AD, trusted));
                    // Java seals to Python (and itself); Python opens.
                    SealOptions so = new SealOptions().pad(fs[0]).anonymous(fs[1]);
                    if (fs[2]) so.signer(signer);
                    byte[] jenv = OstrakonSealV2.seal(msg, List.of(pyPk, jid.publicKey()), AD, prof, so);
                    r = p.must(req("op", "open", "env", hx(jenv), "handles", List.of(pyHandle), "ad", hx(AD),
                        "trusted", List.of(hx(signer.publicKey().toBytes()))));
                    good &= Boolean.TRUE.equals(r.get("ok")) && r.get("msg").equals(hx(msg))
                        && r.get("signer").equals(want.toString()) && r.get("recipient_kid").equals(hx(pyPk.keyId()));
                    byte[] jbad = jenv.clone();
                    jbad[jbad.length - 1] ^= 1;
                    r = p.call(req("op", "open", "env", hx(jbad), "handles", List.of(pyHandle), "ad", hx(AD)));
                    good &= "DecryptionError".equals(r.get("error"));
                    r = p.call(req("op", "open", "env", hx(jenv), "handles", List.of(pyHandle), "ad", hx("other".getBytes())));
                    good &= "DecryptionError".equals(r.get("error"));
                    if (!good) System.out.println("  interop case failed: " + tag);
                    ok &= good;
                }
            }
            // Rewrap across implementations; payload bytes unchanged.
            byte[] msg = rnd(2 * 16384 + 3);
            r = p.must(req("op", "seal", "profile", lp, "recipients", List.of(hx(jid.publicKey().toBytes())),
                "ad", hx(AD), "msg", hx(msg), "pad", false, "anonymous", false, "signer_seed", ""));
            byte[] env = hex(r.get("env"));
            byte[] env2 = OstrakonSealV2.rewrap(env, List.of(jid), List.of(pyPk));
            int h1 = OstrakonSealV2.inspect(env, List.of()).headerLength, h2 = OstrakonSealV2.inspect(env2, List.of()).headerLength;
            ok &= Arrays.equals(Arrays.copyOfRange(env, h1, env.length), Arrays.copyOfRange(env2, h2, env2.length));
            r = p.must(req("op", "open", "env", hx(env2), "handles", List.of(pyHandle), "ad", hx(AD)));
            ok &= r.get("msg").equals(hx(msg));
            byte[] jenv = OstrakonSealV2.seal(msg, List.of(pyPk), AD, prof, null);
            r = p.must(req("op", "rewrap", "env", hx(jenv), "handles", List.of(pyHandle), "recipients", List.of(hx(jid.publicKey().toBytes()))));
            ok &= Arrays.equals(OstrakonSealV2.open(hex(r.get("env")), List.of(jid), AD, null).message, msg);
            r = p.must(req("op", "inspect", "env", hx(jenv)));
            ok &= (Long) r.get("header_length") == OstrakonSealV2.inspect(jenv, List.of()).headerLength;
          }
        } catch (Exception e) {
            System.out.println("  " + e);
            ok = false;
        }
        expect(ok, "interop_python_both_directions (" + cases + " flag/length cases, profiles 0x01 and 0x02)");
    }
}
