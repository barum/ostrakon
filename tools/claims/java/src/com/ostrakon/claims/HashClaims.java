// SPDX-License-Identifier: Apache-2.0
package com.ostrakon.claims;

import static com.ostrakon.claims.Util.check;
import static com.ostrakon.claims.Util.hex;
import static com.ostrakon.claims.Util.num;
import static com.ostrakon.claims.Util.str;

import com.ostrakon.hash.HashHooks;
import com.ostrakon.hash.OstrakonHash;
import com.ostrakon.hash.OstrakonHashCodec;
import com.ostrakon.hash.OstrakonHashGenerator;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/** OstrakonHash claims (Java port, conformance-only). SHAKE-256 cross-checks use the
 *  JDK SUN provider's SHAKE256 (64-byte output), independent of common/java Keccak. */
final class HashClaims {
    private HashClaims() {}

    static final String B64 = IdClaims.B64;
    static final String CROCK = IdClaims.CROCK;

    static R layout() throws Exception {
        OstrakonHashGenerator g = new OstrakonHashGenerator();
        SecureRandom r = new SecureRandom();
        for (int k = 0; k < 1000; k++) {
            int len = k == 0 ? 0 : k < 10 ? k : r.nextInt(65_537);
            byte[] content = Util.rand(len);
            byte[] raw = g.next(content).toBytes();
            check(raw.length == 73 && raw[6] == 3, "length/variant");
            check(Arrays.equals(Arrays.copyOfRange(raw, 9, 73), Util.jdkShake256_64(content)), "tail == JDK SHAKE256");
        }
        int n = 0;
        for (Map<String, Object> v : Util.vectors("ostrakon-hash/conformance/vectors/tessera_hash_hash_only.json")) {
            if (!v.containsKey("input_hex")) continue;
            byte[] c = Util.hex(str(v, "input_hex"));
            check(hex(OstrakonHash.hashOnly(c)).equals(str(v, "expected_tail_hex")), "hash_only vector " + v.get("name"));
            check(hex(Util.jdkShake256_64(c)).equals(str(v, "expected_tail_hex")), "JDK SHAKE vector " + v.get("name"));
            n++;
        }
        return R.confirmed("1000 contents (0 B to 64 KiB, incl. empty): 73 B, byte 6 = 0x03, bytes 9-72 == JDK SUN SHAKE256(content) (64 B); "
            + n + " hash_only.json records (Python-produced) match", "");
    }

    static R encodings() throws Exception {
        OstrakonHashGenerator g = new OstrakonHashGenerator();
        for (int k = 0; k < 10_000; k++) {
            OstrakonHash h = g.next(Util.rand(k % 100));
            String b = OstrakonHashCodec.encodeBase64Url(h), c = OstrakonHashCodec.encodeCrockford(h);
            check(b.length() == 98 && c.length() == 117, "lengths");
            check(OstrakonHashCodec.decodeBase64Url(b).equals(h) && OstrakonHashCodec.decodeCrockford(c).equals(h), "round trip");
        }
        int n = 0;
        String dir = "ostrakon-hash/conformance/vectors/";
        for (String f : new String[] {"tessera_hash_encode_b64", "tessera_hash_encode_crockford"}) {
            for (Map<String, Object> v : Util.vectors(dir + f + ".json")) {
                if (!v.containsKey("expected_str")) continue;
                OstrakonHash h = new OstrakonHash(Util.hex(str(v, "input_hex")));
                String e = f.endsWith("b64") ? OstrakonHashCodec.encodeBase64Url(h) : OstrakonHashCodec.encodeCrockford(h);
                check(e.equals(str(v, "expected_str")), "encode vector");
                n++;
            }
        }
        for (String f : new String[] {"tessera_hash_decode_b64", "tessera_hash_decode_crockford"}) {
            for (Map<String, Object> v : Util.vectors(dir + f + ".json")) {
                if (!v.containsKey("expected_hex")) continue;
                OstrakonHash h = f.endsWith("b64") ? OstrakonHashCodec.decodeBase64Url(str(v, "input_str")) : OstrakonHashCodec.decodeCrockford(str(v, "input_str"));
                check(hex(h.toBytes()).equals(str(v, "expected_hex")), "decode vector " + v.get("name"));
                n++;
            }
        }
        return R.confirmed("10^4 hashes: Base64URL 98 chars, Crockford 117 chars, exact round trip; " + n + " encode/decode vectors pass", "");
    }

    static R padBits() {
        check(73 * 8 - 97 * 6 == 2 && 73 * 8 - 116 * 5 == 4, "bit arithmetic");
        OstrakonHashGenerator g = new OstrakonHashGenerator();
        int tried = 0, rejB = 0, triedC = 0, rejC = 0;
        Set<Character> finals = new TreeSet<>();
        for (int k = 0; k < 10_000; k++) {
            OstrakonHash h = g.next(Util.rand(16));
            String b = OstrakonHashCodec.encodeBase64Url(h), c = OstrakonHashCodec.encodeCrockford(h);
            finals.add(b.charAt(97));
            if (k >= 1000) continue;
            int vb = B64.indexOf(b.charAt(97)), vc = CROCK.indexOf(c.charAt(116));
            for (int pad = 1; pad < 16; pad++) {
                tried++;
                String bb = b.substring(0, 97) + B64.charAt((vb & 0x30) | pad);
                if (IdClaims.rejects(() -> OstrakonHashCodec.decodeBase64Url(bb), OstrakonHash.InvalidEncodingError.class)) rejB++;
            }
            triedC++;
            String cc = c.substring(0, 116) + CROCK.charAt((vc & 0x1e) | 1);
            if (IdClaims.rejects(() -> OstrakonHashCodec.decodeCrockford(cc), OstrakonHash.InvalidEncodingError.class)) rejC++;
        }
        check(rejB == tried && rejC == triedC && finals.equals(new TreeSet<>(List.of('A', 'Q', 'g', 'w'))), "pads " + finals);
        return R.confirmed("584 bits = 97x6+2 = 116x5+4; " + rejB + "/" + tried + " Base64URL (15 per string) and " + rejC + "/" + triedC
            + " Crockford non-zero-pad variants rejected; final Base64URL characters over 10^4 hashes = " + finals, "");
    }

    static R crockfordAliases() {
        OstrakonHashGenerator g = new OstrakonHashGenerator();
        SecureRandom r = new SecureRandom();
        for (int k = 0; k < 10_000; k++) {
            OstrakonHash h = g.next(Util.rand(8));
            String c = OstrakonHashCodec.encodeCrockford(h);
            for (char ch : c.toCharArray()) check(CROCK.indexOf(ch) >= 0, "canonical");
            check(OstrakonHashCodec.decodeCrockford(c.toLowerCase()).equals(h), "lowercase");
            check(OstrakonHashCodec.decodeCrockford(IdClaims.aliasCrockford(c, r)).equals(h), "aliases");
        }
        return R.confirmed("10^4 hashes: lowercase and I/i/L/l->1, O/o->0 substitutions decode to the same 73 bytes; encode emits the canonical alphabet only", "");
    }

    static R sortOrder() {
        OstrakonHashGenerator g = new OstrakonHashGenerator();
        List<OstrakonHash> v = new ArrayList<>();
        long t0 = System.currentTimeMillis();
        int k = 0;
        while (v.size() < 100_000 || System.currentTimeMillis() - t0 < 120) {
            v.add(g.next(("content-" + k++).getBytes(StandardCharsets.US_ASCII)));
        }
        int resets = 0;
        for (int i = 1; i < v.size(); i++) {
            OstrakonHash a = v.get(i - 1), b = v.get(i);
            check(a.compareTo(b) < 0, "binary order");
            check(OstrakonHashCodec.encodeCrockford(a).compareTo(OstrakonHashCodec.encodeCrockford(b)) < 0, "Crockford order");
            if (a.timestampMs() == b.timestampMs()) check(b.counter() == a.counter() + 1, "counter +1");
            else { check(b.counter() == 0 && b.timestampMs() > a.timestampMs(), "counter reset"); resets++; }
        }
        long span = v.get(v.size() - 1).timestampMs() - v.get(0).timestampMs();
        check(span >= 100, "span");
        return R.confirmed(v.size() + " hashes over " + span + " ms: binary and Crockford order == generation order; counter +1 within a ms, 0 at each of "
            + resets + " new milliseconds", "");
    }

    static R tailIdentity() throws Exception {
        byte[] content = "same content".getBytes(StandardCharsets.US_ASCII);
        OstrakonHash a, b;
        try {
            HashHooks.clock(1_800_000_000_000L);
            a = new OstrakonHashGenerator().next(content);
            HashHooks.clock(1_800_000_123_456L);
            b = new OstrakonHashGenerator().next(content);
        } finally {
            HashHooks.reset();
        }
        check(Arrays.equals(a.tail(), b.tail()), "tails equal");
        check(!Arrays.equals(Arrays.copyOf(a.toBytes(), 9), Arrays.copyOf(b.toBytes(), 9)) && !a.equals(b), "headers and values differ");
        OstrakonHash c = new OstrakonHashGenerator().next("other".getBytes(StandardCharsets.US_ASCII));
        check(!MessageDigest.isEqual(a.tail(), c.tail()), "different content");
        // cross-language: Python-produced decode vectors with the same content at other headers share the tail
        int crossed = 0;
        for (Map<String, Object> v : Util.vectors("ostrakon-hash/conformance/vectors/tessera_hash_hash_only.json")) {
            if (!v.containsKey("input_hex")) continue;
            OstrakonHash h = new OstrakonHashGenerator().next(Util.hex(str(v, "input_hex")));
            check(hex(h.tail()).equals(str(v, "expected_tail_hex")), "Java tail == Python tail");
            crossed++;
        }
        boolean hasSameContent = false;
        for (Method m : OstrakonHash.class.getMethods()) hasSameContent |= m.getName().toLowerCase().contains("same");
        return R.confirmed("same content at two test-clock times: tails equal, 9-byte headers differ, whole values differ; tail comparison true for equal "
            + "content and false for different content; Java tail == Python tail for " + crossed + " hash_only.json contents",
            hasSameContent ? "" : "The Java port has no same_content method (conformance-only port; Python has it); the test compares tail() in constant time "
            + "(MessageDigest.isEqual).");
    }

    static R forgedHeader() {
        byte[] content = Util.rand(100);
        OstrakonHash h = OstrakonHash.hashAt(content, 1_600_000_000_000L, 0xBEEF);
        byte[] raw = h.toBytes();
        OstrakonHash a = new OstrakonHash(raw);
        OstrakonHash b = OstrakonHashCodec.decodeBase64Url(Util.b64url(raw));
        OstrakonHash c = OstrakonHashCodec.decodeCrockford(Util.crockford(raw));
        check(a.equals(b) && b.equals(c) && a.verify(content) && a.timestampMs() == 1_600_000_000_000L, "forged header accepted");
        return R.confirmed("hand-set back-dated timestamp 1600000000000 and counter 0xBEEF over a real tail: accepted by binary, Base64URL and "
            + "Crockford decoders; verify(raw, content) = true", "");
    }

    static R variantSweep() {
        byte[] base = new OstrakonHashGenerator().next(Util.rand(10)).toBytes();
        Set<Integer> acc = new HashSet<>();
        for (int v = 0; v < 256; v++) {
            byte[] b = base.clone();
            b[6] = (byte) v;
            boolean bin = !IdClaims.rejects(() -> new OstrakonHash(b), OstrakonHash.UnknownVariantError.class);
            boolean b64 = !IdClaims.rejects(() -> OstrakonHashCodec.decodeBase64Url(Util.b64url(b)), OstrakonHash.UnknownVariantError.class);
            boolean cro = !IdClaims.rejects(() -> OstrakonHashCodec.decodeCrockford(Util.crockford(b)), OstrakonHash.UnknownVariantError.class);
            check(bin == b64 && b64 == cro, "surfaces agree");
            if (bin) acc.add(v);
        }
        check(acc.equals(Set.of(3)), "accepted " + acc);
        return R.confirmed("byte 6 swept over 256 values at binary, Base64URL and Crockford: only 0x03 accepted, 255 values UnknownVariantError", "");
    }

    static R hashOnly() {
        for (int k = 0; k < 1000; k++) {
            byte[] c = Util.rand(k);
            byte[] t = OstrakonHash.hashOnly(c);
            check(t.length == 64 && Arrays.equals(t, Util.jdkShake256_64(c)), "hash_only == SHAKE-256(x, 64)");
            check(Arrays.equals(t, Arrays.copyOfRange(new OstrakonHashGenerator().next(c).toBytes(), 9, 73)), "== bytes 9-72");
        }
        return R.confirmed("1000 contents: hashOnly 64 B == JDK SHAKE256(x, 64) == bytes 9-72 of the full value", "");
    }

    static String childTail(String pin) throws Exception {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        Process p = new ProcessBuilder(java, "-cp", System.getProperty("java.class.path"), "com.ostrakon.claims.Claims", "--child-hash", pin)
            .redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.US_ASCII).trim();
        check(p.waitFor() == 0, "child exit");
        return out;
    }

    static R pinRecovery() throws Exception {
        String pin = String.format("%04d", new SecureRandom().nextInt(10_000));
        byte[] observed = new OstrakonHashGenerator().next(pin.getBytes(StandardCharsets.US_ASCII)).tail();
        String found = null;
        int tries = 0;
        for (int k = 0; k < 10_000 && found == null; k++) {
            tries++;
            String cand = String.format("%04d", k);
            if (MessageDigest.isEqual(OstrakonHash.hashOnly(cand.getBytes(StandardCharsets.US_ASCII)), observed)) found = cand;
        }
        String other = childTail(pin);
        check(pin.equals(found) && other.equals(hex(observed)), "recovered / same across processes");
        return R.confirmed("4-digit PIN recovered from its tail after " + tries + " of 10^4 candidates; a second JVM process produced the identical tail (no salt)", "");
    }

    static R keyless() {
        List<String> sigs = new ArrayList<>();
        for (Class<?> c : new Class<?>[] {OstrakonHash.class, OstrakonHashGenerator.class}) {
            for (Method m : c.getDeclaredMethods()) {
                if (!Modifier.isPublic(m.getModifiers())) continue;
                for (Class<?> p : m.getParameterTypes()) {
                    check(!java.security.Key.class.isAssignableFrom(p), "no Key parameter");
                }
                if (m.getParameterCount() > 0) sigs.add(m.getName() + Arrays.toString(m.getParameterTypes()).replace("class ", ""));
            }
        }
        byte[] chosen = "attacker-chosen content".getBytes(StandardCharsets.US_ASCII);
        OstrakonHash h = OstrakonHash.hashAt(chosen, System.currentTimeMillis(), 7);
        check(h.verify(chosen), "verify accepts");
        return R.confirmed("public API takes no key (parameterised methods: " + String.join(", ", sigs) + "); any party's hashAt(content) verifies", "");
    }

    static String childHash(String pin) {
        return hex(OstrakonHash.hashOnly(pin.getBytes(StandardCharsets.US_ASCII)));
    }
}
