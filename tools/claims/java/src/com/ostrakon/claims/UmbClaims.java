// SPDX-License-Identifier: Apache-2.0
package com.ostrakon.claims;

import static com.ostrakon.claims.Util.check;
import static com.ostrakon.claims.Util.hex;
import static com.ostrakon.claims.Util.str;

import com.ostrakon.hash.HashHooks;
import com.ostrakon.hash.OstrakonHash;
import com.ostrakon.hash.OstrakonHashCodec;
import com.ostrakon.hash.OstrakonHashGenerator;
import com.ostrakon.id.Codec;
import com.ostrakon.id.IdHooks;
import com.ostrakon.id.OstrakonId;
import com.ostrakon.id.StandardGenerator;
import com.ostrakon.seal.OstrakonSeal;
import com.ostrakon.seal.OstrakonSeal.KeyPair;
import com.ostrakon.seal.SealHooks;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;

/** Umbrella (cross-project) claims, Java leg. */
final class UmbClaims {
    private UmbClaims() {}

    static boolean ok(Runnable r) {
        try {
            r.run();
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** Accept sets per decoder from the REGISTRY.md decoder table. */
    static Set<Integer> registryAccepts(String decoderPrefix) throws Exception {
        for (String line : Files.readAllLines(Util.root.resolve("REGISTRY.md"))) {
            if (!line.startsWith("| " + decoderPrefix)) continue;
            Matcher m = Pattern.compile("\\{([^}]*)\\}").matcher(line);
            if (!m.find()) continue;
            Set<Integer> s = new TreeSet<>();
            for (String t : m.group(1).split(",")) s.add(Integer.decode(t.replace("`", "").trim()));
            return s;
        }
        throw new IllegalStateException("REGISTRY.md row not found: " + decoderPrefix);
    }

    static R registrySweep() throws Exception {
        Set<Integer> wantId = registryAccepts("OstrakonID"), wantHash = registryAccepts("OstrakonHash"), wantSeal = registryAccepts("OstrakonSeal v1");
        byte[] id = new StandardGenerator().next().toBytes();
        byte[] content = Util.rand(20);
        byte[] h = new OstrakonHashGenerator().next(content).toBytes();
        Map<String, Object> r = Util.vectors(SealClaims.V + "decrypt.json").get(0);
        byte[] env = Util.hex(str(r, "envelope_hex"));
        KeyPair k = SealClaims.key(Util.hex(str(r, "private_key_seed_hex")), env[7]);
        Set<Integer> gotId = new TreeSet<>(), gotHash = new TreeSet<>(), gotSeal = new TreeSet<>();
        int surfaces = 0;
        for (int v = 0; v < 256; v++) {
            byte[] a = id.clone(), b = h.clone(), c = env.clone();
            a[6] = (byte) v; b[6] = (byte) v; c[6] = (byte) v;
            boolean[] idS = {ok(() -> new OstrakonId(a)), ok(() -> Codec.decodeBase64Url(Util.b64url(a))), ok(() -> Codec.decodeCrockford(Util.crockford(a)))};
            boolean[] hS = {ok(() -> new OstrakonHash(b)), ok(() -> OstrakonHashCodec.decodeBase64Url(Util.b64url(b))),
                ok(() -> OstrakonHashCodec.decodeCrockford(Util.crockford(b))), ok(() -> check(new OstrakonHash(b).verify(content), "verify"))};
            boolean[] sS = {ok(() -> OstrakonSeal.peekHeader(c)), ok(() -> OstrakonSeal.peekAd(c)), OstrakonSeal.validate(c),
                ok(() -> OstrakonSeal.decrypt(c, k.priv, new byte[0]))};
            surfaces = idS.length + hS.length + sS.length;
            if (all(idS)) gotId.add(v); else check(none(idS), "ID surfaces agree 0x" + Integer.toHexString(v));
            if (all(hS)) gotHash.add(v); else check(none(hS), "Hash surfaces agree");
            if (all(sS)) gotSeal.add(v); else check(none(sS), "Seal surfaces agree");
        }
        check(gotId.equals(wantId) && gotHash.equals(wantHash) && gotSeal.equals(wantSeal), "registry " + gotId + gotHash + gotSeal);
        return R.confirmed("256 variant bytes x " + surfaces + " Java decode entry points (ID binary/Base64URL/Crockford; Hash binary/Base64URL/"
            + "Crockford/verify; Seal peek_header/peek_ad/validate/decrypt): ID accepts " + hexSet(gotId) + ", Hash " + hexSet(gotHash) + ", Seal "
            + hexSet(gotSeal) + " == REGISTRY.md",
            "The quoted 2026-06 table is stale (0x05 is now OstrakonMark, 0x06 the OstrakonSeal v2 draft); every Java decoder rejects both. "
            + "OstrakonMark has no Java port.");
    }

    static boolean all(boolean[] b) { for (boolean x : b) if (!x) return false; return true; }

    static boolean none(boolean[] b) { for (boolean x : b) if (x) return false; return true; }

    static String hexSet(Set<Integer> s) {
        List<String> o = new ArrayList<>();
        for (int v : s) o.add(String.format("0x%02X", v));
        return "{" + String.join(", ", o) + "}";
    }

    static R sentinelBuffers() {
        KeyPair k = OstrakonSeal.generateKeypair(SealClaims.S1);
        int fed = 0, rejected = 0;
        for (int fill : new int[] {0x00, 0xFF}) {
            for (int len : new int[] {16, 41, 73, 1700}) {
                byte[] b = new byte[len];
                Arrays.fill(b, (byte) fill);
                String b64 = Util.b64url(b), cro = Util.crockford(b);
                Runnable[] all = {
                    () -> new OstrakonId(b), () -> Codec.decodeBase64Url(b64), () -> Codec.decodeCrockford(cro),
                    () -> new OstrakonHash(b), () -> OstrakonHashCodec.decodeBase64Url(b64), () -> OstrakonHashCodec.decodeCrockford(cro),
                    () -> OstrakonSeal.peekHeader(b), () -> OstrakonSeal.peekAd(b), () -> OstrakonSeal.decrypt(b, k.priv, new byte[0]),
                    () -> check(OstrakonSeal.validate(b), "validate"),
                };
                for (Runnable x : all) { fed++; if (!ok(x)) rejected++; }
            }
        }
        // canonical-length text forms of all-zero / all-ones values
        String[] texts = {"A".repeat(55), "0".repeat(66), "_".repeat(55), "Z".repeat(66), "A".repeat(98), "0".repeat(117), "_".repeat(98), "Z".repeat(117)};
        for (String t : texts) {
            fed += 2;
            if (!ok(() -> Codec.decodeBase64Url(t)) && !ok(() -> Codec.decodeCrockford(t))) rejected++;
            if (!ok(() -> OstrakonHashCodec.decodeBase64Url(t)) && !ok(() -> OstrakonHashCodec.decodeCrockford(t))) rejected++;
        }
        check(fed == rejected, "all rejected " + rejected + "/" + fed);
        return R.confirmed(rejected + "/" + fed + " decode attempts rejected: all-0x00 and all-0xFF buffers of 16/41/73/1700 B through ID, Hash and Seal "
            + "(peek_header, peek_ad, validate, decrypt) decoders and their Base64URL/Crockford text forms, plus canonical-length all-zero/all-ones text",
            "OstrakonMark has no Java port.");
    }

    static R sharedPrefix() {
        final long t = 1_800_000_000_000L;
        byte[] id, h;
        try {
            IdHooks.standardClock(t);
            HashHooks.clock(t);
            id = new StandardGenerator().next().toBytes();
            h = new OstrakonHashGenerator().next(new byte[] {1}).toBytes();
        } finally {
            IdHooks.reset();
            HashHooks.reset();
        }
        check(Arrays.equals(Arrays.copyOf(id, 6), Arrays.copyOf(h, 6)), "ID and Hash share TS");
        KeyPair k = OstrakonSeal.generateKeypair(SealClaims.S1);
        byte[] env = OstrakonSeal.encrypt(new byte[0], k.pub, SealClaims.S1, new byte[0], t, 0x1234);
        int bytes78 = ((env[7] & 0xff) << 8) | (env[8] & 0xff);
        int realCtr = OstrakonSeal.peekHeader(env).counter;
        check(Arrays.equals(Arrays.copyOf(env, 6), Arrays.copyOf(id, 6)) && bytes78 != realCtr, "seal counterexample");
        return R.refuted(String.format("ID and Hash minted at one test-clock instant share bytes 0-5 (and COUNTER at 7-8); an OstrakonSeal envelope with "
            + "counter 0x%04X has SUITE 0x%02X at byte 7, so bytes 7-8 read as a counter give 0x%04X (its counter is at bytes 8-9)", realCtr, env[7], bytes78),
            "The first 9 bytes are not layout-compatible across every format: OstrakonSeal puts SUITE at offset 7 and COUNTER at 8-9, and an "
            + "OstrakonMark record's bytes 0-5 are ATAG, not a timestamp (no Java Mark port to show it here). Truthful: 'Only the variant byte at "
            + "offset 6 is shared by every format; OstrakonID and OstrakonHash also share TS(6) and COUNTER(2), and OstrakonSeal shares TS(6).'");
    }

    static R minTimestamp() throws Exception {
        long idMin = OstrakonId.class.getField("MIN_TIMESTAMP_MS").getLong(null);
        long hashMin = OstrakonHash.class.getField("MIN_TIMESTAMP_MS").getLong(null);
        boolean sealConst = false;
        for (java.lang.reflect.Field f : OstrakonSeal.class.getDeclaredFields()) sealConst |= f.getName().contains("MIN_TIMESTAMP");
        int n = 0;
        for (Map<String, Object> r : Util.vectors(SealClaims.V + "min_timestamp.json")) {
            boolean got = OstrakonSeal.validateMinTimestamp(Util.hex(str(r, "envelope_hex")), Util.num(r, "min_ms"));
            check(got == (Boolean) r.get("expected"), "seal min_timestamp vector");
            n++;
        }
        check(idMin == 1_700_000_000_000L && hashMin == 1_700_000_000_000L && !sealConst, "constants");
        return R.refuted("OstrakonId.MIN_TIMESTAMP_MS = " + idMin + ", OstrakonHash.MIN_TIMESTAMP_MS = " + hashMin
            + "; OstrakonSeal (Java) declares no MIN_TIMESTAMP constant: validateMinTimestamp(env, minMs) takes the bound from the caller ("
            + n + " min_timestamp.json records pass with caller-supplied min_ms); OstrakonMark has no timestamp",
            "Two of four projects define the constant (the Python seal reference has none either). The claims.json rewrite, which lists Seal, is "
            + "also wrong for Java. Truthful: 'OstrakonID and OstrakonHash define MIN_TIMESTAMP_MS = 1_700_000_000_000 as a non-normative "
            + "sanity bound; OstrakonSeal's validate_min_timestamp takes the bound as an argument; OstrakonMark has no timestamp.'");
    }

    static R idIndependence() throws Exception {
        Path tmp = Files.createTempDirectory("claims-id-alone");
        try {
            List<String> args = new ArrayList<>(List.of("-d", tmp.toString(), "-implicit:none", "-proc:none"));
            try (Stream<Path> s = Files.list(Util.root.resolve("ostrakon-id/java/src/main/java/com/ostrakon/id"))) {
                s.filter(p -> p.toString().endsWith(".java")).sorted().forEach(p -> args.add(p.toString()));
            }
            JavaCompiler jc = ToolProvider.getSystemJavaCompiler();
            java.io.ByteArrayOutputStream err = new java.io.ByteArrayOutputStream();
            int rc = jc.run(null, null, err, args.toArray(new String[0]));
            check(rc == 0, "OstrakonID alone compiles: " + err);
            List<String> hits = new ArrayList<>();
            int classes = 0;
            String[] banned = {"com/ostrakon/hash", "com/ostrakon/seal", "com/ostrakon/common", "Keccak", "SHAKE", "ML-KEM", "MLKEM", "SHA3", "KEM"};
            try (Stream<Path> s = Files.walk(tmp)) {
                for (Path p : (Iterable<Path>) s.filter(x -> x.toString().endsWith(".class"))::iterator) {
                    classes++;
                    String txt = new String(Files.readAllBytes(p), StandardCharsets.ISO_8859_1);
                    for (String b : banned) if (txt.contains(b)) hits.add(p.getFileName() + ":" + b);
                }
            }
            String pom = Files.readString(Util.root.resolve("ostrakon-id/java/pom.xml"));
            boolean deps = pom.contains("<dependency>");
            check(hits.isEmpty() && !deps, "closure " + hits + " deps=" + deps);
            return R.confirmed("ostrakon-id/java main sources compile alone (no classpath, -implicit:none) into " + classes
                + " classes whose constant pools name no Keccak/SHAKE/SHA3/ML-KEM and no other ostrakon package; pom.xml declares no <dependency>",
                "Java leg only (Maven closure = JDK). The JDK itself contains SHAKE and ML-KEM in java.base; OstrakonID does not use them.");
        } finally {
            try (Stream<Path> s = Files.walk(tmp)) {
                s.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
    }

    static R placeholders() throws Exception {
        List<String> res = new ArrayList<>();
        Set<String> seen = new TreeSet<>();
        for (Map<String, Object> r : Util.vectors(SealClaims.V + "ad_binding.json")) {
            String adh = str(r, "expected_ad_hex");
            if (!"decrypt".equals(r.get("op")) || !seen.add(adh)) continue; // the two positive records carry the placeholders
            byte[] ad = Util.hex(adh);
            String e = SealClaims.errClass(() -> new OstrakonId(ad));
            check(ad.length == 41 && e.equals("UnknownVariantError"), "placeholder rejected");
            res.add(adh.substring(0, 8) + "... byte6=0x" + String.format("%02x", ad[6]) + " -> " + e);
        }
        check(res.size() == 2, "two placeholders");
        return R.confirmed("ad_binding.json 41-byte AD values decoded as OstrakonIDs: " + String.join("; ", res), "");
    }

    static R adBinding() {
        KeyPair k = OstrakonSeal.generateKeypair(SealClaims.S1);
        StandardGenerator g = new StandardGenerator();
        byte[] id1 = g.next().toBytes(), id2 = g.next().toBytes();
        byte[] env = OstrakonSeal.encrypt("record 1".getBytes(StandardCharsets.US_ASCII), k.pub, SealClaims.S1, id1);
        String repoint = SealClaims.errClass(() -> OstrakonSeal.decrypt(env, k.priv, id2));
        OstrakonSeal.PublicKey attackerView = OstrakonSeal.PublicKey.fromBytes(k.pub.bytes, SealClaims.S1);
        byte[] minted = OstrakonSeal.encrypt("attacker content".getBytes(StandardCharsets.US_ASCII), attackerView, SealClaims.S1, id1);
        String got = new String(OstrakonSeal.decrypt(minted, k.priv, id1), StandardCharsets.US_ASCII);
        check(repoint.equals("DecryptionError") && got.equals("attacker content"), "re-point/mint");
        return R.confirmed("envelope bound to id1 opened with expected AD id2 -> " + repoint + " (the generic auth class); attacker holding only the "
            + "public key minted a new envelope bound to id1 and the recipient accepted it", "");
    }

    static R hashAsAd() {
        KeyPair k = OstrakonSeal.generateKeypair(SealClaims.S1);
        String pin = String.format("%04d", Util.RNG.nextInt(10_000));
        byte[] p = pin.getBytes(StandardCharsets.US_ASCII);
        byte[] e1 = OstrakonSeal.encrypt(p, k.pub, SealClaims.S1, OstrakonHash.hashOnly(p));
        byte[] e2 = OstrakonSeal.encrypt(p, k.pub, SealClaims.S1, OstrakonHash.hashOnly(p));
        byte[] seen = OstrakonSeal.peekAd(e1);
        String found = null;
        for (int c = 0; c < 10_000 && found == null; c++) {
            String cand = String.format("%04d", c);
            if (MessageDigest.isEqual(OstrakonHash.hashOnly(cand.getBytes(StandardCharsets.US_ASCII)), seen)) found = cand;
        }
        boolean linked = Arrays.equals(OstrakonSeal.peekAd(e1), OstrakonSeal.peekAd(e2)) && !Arrays.equals(e1, e2);
        byte[] other = "9999-substitute".getBytes(StandardCharsets.US_ASCII);
        byte[] sub = OstrakonSeal.encrypt(other, OstrakonSeal.PublicKey.fromBytes(k.pub.bytes, SealClaims.S1), SealClaims.S1, OstrakonHash.hashOnly(other));
        byte[] accepted = OstrakonSeal.decrypt(sub, k.priv, OstrakonSeal.peekAd(sub));
        check(pin.equals(found) && linked && Arrays.equals(accepted, other), "withdrawn pattern flaws");
        return R.confirmed("PIN recovered from the cleartext AD by 10^4 trials; two envelopes of the same PIN linked by equal AD; a substitute "
            + "envelope with its own hash as AD accepted by a receiver that takes the expected AD from peek_ad", "");
    }

    static R pinTail() {
        byte[] content = Util.rand(500);
        OstrakonHash pinned;
        try {
            HashHooks.clock(1_750_000_000_000L);
            pinned = new OstrakonHashGenerator().next(content);
        } finally {
            HashHooks.reset();
        }
        KeyPair k = OstrakonSeal.generateKeypair(SealClaims.S2);
        byte[] env = OstrakonSeal.encrypt(content, k.pub, SealClaims.S2, new byte[0]);
        byte[] pt = OstrakonSeal.decrypt(env, k.priv, new byte[0]);
        OstrakonHash later = new OstrakonHashGenerator().next(pt);
        check(!pinned.equals(later), "different headers");
        check(MessageDigest.isEqual(OstrakonHash.hashOnly(pt), pinned.tail()) && pinned.verify(pt), "tail match");
        byte[] bad = pt.clone();
        bad[0] ^= 1;
        check(!pinned.verify(bad) && !MessageDigest.isEqual(OstrakonHash.hashOnly(bad), pinned.tail()), "tamper detected");
        check(Arrays.equals(OstrakonHash.hashOnly(env), Util.jdkShake256_64(env)), "form b");
        return R.confirmed("decrypted plaintext's hash_only == tail pinned earlier under a different header (MessageDigest.isEqual); "
            + "verify(pinned, pt) true, one flipped byte false; hash_only(envelope) == JDK SHAKE256(envelope, 64)", "");
    }

    static R sizes() {
        List<String> m = new ArrayList<>();
        byte[] b41 = new StandardGenerator().next().toBytes();
        b41[6] = 3;
        m.add("41 B with byte6=0x03: ID " + SealClaims.errClass(() -> new OstrakonId(b41)) + ", Hash " + SealClaims.errClass(() -> new OstrakonHash(b41)));
        for (int len : new int[] {40, 42}) {
            byte[] b = Util.rand(len);
            b[6] = 1;
            m.add(len + " B ID " + SealClaims.errClass(() -> new OstrakonId(b)));
        }
        for (int len : new int[] {72, 74}) {
            byte[] b = Util.rand(len);
            b[6] = 3;
            m.add(len + " B Hash " + SealClaims.errClass(() -> new OstrakonHash(b)));
        }
        byte[] h15 = new byte[15];
        h15[6] = 4;
        h15[7] = 1;
        m.add("15 B Seal peek_header " + SealClaims.errClass(() -> OstrakonSeal.peekHeader(h15)));
        String j = String.join("; ", m);
        check(m.get(0).equals("41 B with byte6=0x03: ID UnknownVariantError, Hash InvalidEncodingError")
            && j.contains("40 B ID InvalidEncodingError") && j.contains("42 B ID InvalidEncodingError")
            && j.contains("72 B Hash InvalidEncodingError") && j.contains("74 B Hash InvalidEncodingError")
            && j.contains("15 B Seal peek_header InvalidLength"), j);
        check(OstrakonId.SIZE_BYTES == 41 && OstrakonHash.SIZE_BYTES == 73 && OstrakonSeal.HEADER_BYTES == 16, "constants");
        return R.confirmed(j, "");
    }

    static R eightLanguages() throws Exception {
        List<String> missing = new ArrayList<>();
        String[] langs = {"python", "go", "rust", "c", "cpp", "typescript", "java", "cpython"};
        for (String p : new String[] {"ostrakon-id", "ostrakon-hash", "ostrakon-seal", "ostrakon-mark"}) {
            for (String l : langs) if (!Files.isDirectory(Util.root.resolve(p).resolve(l))) missing.add(p + "/" + l);
        }
        // Java side of the matrix: 1000 IDs, 1000 hashes (fixed contents), 100 envelopes decoded back and cross-checked
        StandardGenerator g = new StandardGenerator();
        for (int i = 0; i < 1000; i++) {
            OstrakonId id = g.next();
            check(Codec.decodeCrockford(Codec.encodeCrockford(id)).equals(id), "id");
            byte[] c = ("fixed content " + i).getBytes(StandardCharsets.US_ASCII);
            check(Arrays.equals(new OstrakonHashGenerator().next(c).tail(), Util.jdkShake256_64(c)), "hash tail");
        }
        KeyPair k = OstrakonSeal.generateKeypair(SealClaims.S1);
        for (int i = 0; i < 100; i++) {
            byte[] pt = Util.rand(i);
            check(Arrays.equals(IndepSeal.open(OstrakonSeal.encrypt(pt, k.pub, SealClaims.S1, new byte[0]), k.priv.seed).pt, pt), "seal");
        }
        check(missing.contains("ostrakon-mark/java"), "Mark has no Java port");
        return R.refuted("port directories absent: " + missing + "; Java-produced 1000 IDs, 1000 hashes (tails == JDK SHAKE256) and 100 envelopes "
            + "(opened by an independent JDK-primitive implementation) check out; Java rejects seal suite 0x06",
            "Not every project ships eight languages: OstrakonMark has no Java, C, C++ or CPython port, and Java does not implement OstrakonSeal "
            + "suite 0x06. Cross-language decoding of the Java artefacts by Python/Go/Rust is not run by this leg. Truthful: 'OstrakonID, "
            + "OstrakonHash and OstrakonSeal v1 (suites 0x01/0x02) have eight ports that pass the same cross-language KAT harness; OstrakonMark "
            + "has four (Python, Rust, Go, TypeScript); hybrid 0x06 is in seven (not Java).'");
    }

    static R csprngOnly() throws Exception {
        // (1) lexical scan of the repository
        String scan;
        try {
            Process p = new ProcessBuilder("python3", Util.root.resolve("tools/invariants/check_csprng_apis.py").toString(), "--root", Util.root.toString())
                .redirectErrorStream(true).start();
            String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
            int rc = p.waitFor();
            scan = "check_csprng_apis.py exit " + rc + (out.isEmpty() ? "" : " (" + out.lines().reduce((a, b) -> b).orElse("") + ")");
        } catch (java.io.IOException e) {
            scan = "check_csprng_apis.py not run (no python3)";
        }
        // (2) which source each Java port draws from when another provider is registered first
        FixedRandom.fail = false;
        FixedRandom.pos = 0;
        FixedRandom.served = 0;
        StandardGenerator g = FixedRandom.constructWith(StandardGenerator::new);
        byte[] tail = Arrays.copyOfRange(g.next().toBytes(), 9, 41);
        boolean idTookInjected = tail[0] == FixedRandom.patternByte(2);
        long servedBefore = FixedRandom.served;
        KeyPair kp = FixedRandom.constructWith(() -> OstrakonSeal.generateKeypair(SealClaims.S1));
        FixedRandom.constructWith(() -> OstrakonSeal.encrypt(new byte[1], kp.pub, SealClaims.S1, new byte[0]));
        boolean sealIgnored = FixedRandom.served == servedBefore;
        // (3) failure: no fallback, no output
        FixedRandom.fail = true;
        StandardGenerator gf = FixedRandom.constructWith(StandardGenerator::new);
        String failure = SealClaims.errClass(gf::next);
        FixedRandom.fail = false;
        String idDefault = new java.security.SecureRandom().getAlgorithm();
        String sealSrc = SealHooks.osRandomAlgorithm();
        check(!failure.equals("ok") && sealIgnored, "failure/no fallback");
        String measured = scan + "; OstrakonID Java with a provider registered first: tail taken from it = " + idTookInjected
            + "; OstrakonSeal Java keygen+encrypt with that provider first: injected bytes used = " + !sealIgnored + " (source " + sealSrc
            + "); injected source failure -> " + failure + ", no ID returned; OstrakonID default source = " + idDefault;
        return R.partial(measured,
            "No-fallback holds (a failing source raises and yields no ID), and OstrakonSeal Java pins SUN NativePRNGNonBlocking. But OstrakonID "
            + "Java takes the JCA default SecureRandom: on Linux that is NativePRNG, which XORs /dev/urandom with a SHA1PRNG mixing stream "
            + "(a userspace PRNG seeded from the OS), and any provider registered ahead of SUN silently supplies the tail (shown above). "
            + "Truthful: 'Randomness comes from the OS CSPRNG via each language's standard API; in Java, OstrakonID uses the JCA default "
            + "SecureRandom (unpinned) and OstrakonSeal the SUN NativePRNGNonBlocking source; no port has a non-OS fallback.'");
    }
}
