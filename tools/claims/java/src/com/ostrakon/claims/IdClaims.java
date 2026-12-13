// SPDX-License-Identifier: Apache-2.0
package com.ostrakon.claims;

import static com.ostrakon.claims.Util.check;
import static com.ostrakon.claims.Util.f;
import static com.ostrakon.claims.Util.hex;
import static com.ostrakon.claims.Util.num;
import static com.ostrakon.claims.Util.str;

import com.ostrakon.id.Codec;
import com.ostrakon.id.HLCGenerator;
import com.ostrakon.id.IdHooks;
import com.ostrakon.id.OstrakonId;
import com.ostrakon.id.StandardGenerator;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** OstrakonID claims (Java port, conformance-only). */
final class IdClaims {
    private IdClaims() {}

    static final String CROCK = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    static final String B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    static boolean rejects(Runnable r, Class<? extends Throwable> cls) {
        try {
            r.run();
            return false;
        } catch (Throwable t) {
            return cls.isInstance(t);
        }
    }

    static R layout() throws Exception {
        StandardGenerator s = new StandardGenerator();
        HLCGenerator h = new HLCGenerator();
        for (int v = 0; v < 2; v++) {
            for (int k = 0; k < 10_000; k++) {
                long before = System.currentTimeMillis();
                OstrakonId id = v == 0 ? s.next() : h.next();
                long after = System.currentTimeMillis();
                byte[] b = id.toBytes();
                check(b.length == 41, "length");
                long ts = 0;
                for (int j = 0; j < 6; j++) ts = (ts << 8) | (b[j] & 0xff);
                // Standard: ts in [before, after]; HLC may run ahead by its counter-overflow bump only.
                check(ts >= before && ts <= after, "timestamp window v=" + v + " ts=" + ts);
                check(b[6] == (v == 0 ? 1 : 2), "variant byte");
                check(id.counter() == (((b[7] & 0xff) << 8) | (b[8] & 0xff)), "counter at 7-8");
                check(id.timestampMs() == ts, "decoder timestamp");
            }
        }
        int n = 0;
        for (Map<String, Object> r : Util.vectors("ostrakon-id/conformance/vectors/decode.json")) {
            OstrakonId id = new OstrakonId(Util.hex(str(r, "input_hex")));
            @SuppressWarnings("unchecked") Map<String, Object> e = (Map<String, Object>) r.get("expected");
            check(id.variant() == num(e, "variant"), "vector variant " + r.get("name"));
            check(id.timestampMs() == num(e, "timestamp_ms"), "vector ts " + r.get("name"));
            check(id.counter() == num(e, "counter"), "vector counter " + r.get("name"));
            check(hex(Arrays.copyOfRange(id.toBytes(), 9, 41)).equals(str(e, "random_hex")), "vector tail");
            n++;
        }
        return R.confirmed("2x10^4 generated IDs: 41 B, TS@0..5 within [clock before, after], VARIANT@6 0x01/0x02, COUNTER@7..8, RANDOM@9..40; "
            + n + "/" + n + " decode.json records match field by field", "");
    }

    static R randomness() throws Exception {
        final int n = 1_000_000;
        StandardGenerator g = new StandardGenerator();
        long[] prefix = new long[n];
        long[] ones = new long[256];
        long[][] byteCounts = new long[32][256];
        for (int k = 0; k < n; k++) {
            byte[] b = g.next().toBytes();
            long p = 0;
            for (int j = 0; j < 8; j++) p = (p << 8) | (b[9 + j] & 0xff);
            prefix[k] = p;
            for (int j = 0; j < 32; j++) {
                int x = b[9 + j] & 0xff;
                byteCounts[j][x]++;
                for (int bit = 0; bit < 8; bit++) ones[j * 8 + bit] += (x >>> (7 - bit)) & 1;
            }
        }
        long[] sorted = prefix.clone();
        Arrays.sort(sorted);
        int dup64 = 0;
        for (int k = 1; k < n; k++) if (sorted[k] == sorted[k - 1]) dup64++;
        double sigma = Math.sqrt(n * 0.25);
        double maxZ = 0;
        for (long o : ones) maxZ = Math.max(maxZ, Math.abs(o - n / 2.0) / sigma);
        double minP = 1;
        for (int j = 0; j < 32; j++) {
            double exp = n / 256.0, chi = 0;
            for (long c : byteCounts[j]) chi += (c - exp) * (c - exp) / exp;
            minP = Math.min(minP, Util.chi2Sf(chi, 255));
        }
        // Seam: a SecureRandom provider registered first supplies the generator's randomness.
        StandardGenerator fixed = FixedRandom.constructWith(StandardGenerator::new);
        FixedRandom.pos = 0;
        boolean verbatim = true;
        for (int k = 0; k < 1000; k++) {
            byte[] b = fixed.next().toBytes();
            for (int j = 0; j < 32; j++) verbatim &= b[9 + j] == FixedRandom.patternByte(34 * k + 2 + j);
        }
        String algo = new SecureRandom().getAlgorithm() + "@" + new SecureRandom().getProvider().getName();
        String measured = "10^6 tails: " + dup64 + " duplicate 64-bit tail prefixes (so 0 duplicate tails), max per-bit |z| = "
            + f(maxZ) + " (bound 5), min per-byte-position chi-square p = " + String.format("%.3g", minP)
            + " (bound 1e-4); injected-source tails verbatim = " + verbatim + "; default source = " + algo;
        boolean stats = dup64 == 0 && maxZ < 5 && minP > 1e-4 && verbatim;
        check(stats, measured);
        return R.partial(measured,
            "Unguessable and collision-free as worded (256-bit tails, statistics pass). But the 'tail == OS-CSPRNG output, no userspace PRNG' "
            + "part does not hold for Java: StandardGenerator and HLCGenerator call `new SecureRandom()`, i.e. the JCA default, which is "
            + "SUN NativePRNG (/dev/urandom XORed with a SHA1PRNG mixing stream) and which any provider inserted first replaces: the "
            + "injected provider's bytes appeared verbatim in the tails. OstrakonSeal Java pins NativePRNGNonBlocking from SUN; OstrakonID "
            + "Java does not. Truthful Java wording: 'the 32-byte tail is copied verbatim from java.security.SecureRandom (JCA default, "
            + "NativePRNG on Linux); the provider is not pinned.'");
    }

    static R encodings() throws Exception {
        StandardGenerator g = new StandardGenerator();
        for (int k = 0; k < 100_000; k++) {
            OstrakonId id = g.next();
            String b = Codec.encodeBase64Url(id), c = Codec.encodeCrockford(id);
            check(b.length() == 55 && c.length() == 66, "lengths");
            check(Codec.decodeBase64Url(b).equals(id) && Codec.decodeCrockford(c).equals(id), "round trip");
            check(b.equals(Util.b64url(id.toBytes())), "Base64URL equals java.util.Base64 URL unpadded");
        }
        int n = 0;
        for (String file : new String[] {"encode_b64url", "encode_crockford"}) {
            for (Map<String, Object> r : Util.vectors("ostrakon-id/conformance/vectors/" + file + ".json")) {
                OstrakonId id = new OstrakonId(Util.hex(str(r, "input_hex")));
                String e = file.endsWith("b64url") ? Codec.encodeBase64Url(id) : Codec.encodeCrockford(id);
                check(e.equals(str(r, "expected_str")), "encode vector " + r.get("name"));
                n++;
            }
        }
        for (String file : new String[] {"decode_b64url", "decode_crockford"}) {
            for (Map<String, Object> r : Util.vectors("ostrakon-id/conformance/vectors/" + file + ".json")) {
                if (!r.containsKey("expected_hex")) continue;
                OstrakonId id = file.endsWith("b64url") ? Codec.decodeBase64Url(str(r, "input_str")) : Codec.decodeCrockford(str(r, "input_str"));
                check(hex(id.toBytes()).equals(str(r, "expected_hex")), "decode vector " + r.get("name"));
                n++;
            }
        }
        return R.confirmed("10^5 IDs: Base64URL 55 chars (== JDK Base64 URL unpadded), Crockford 66 chars, both round-trip byte-identical; "
            + n + " encode/decode vectors pass", "");
    }

    static String aliasCrockford(String s, SecureRandom r) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c == '1') b.append("IiLl".charAt(r.nextInt(4)));
            else if (c == '0') b.append("Oo".charAt(r.nextInt(2)));
            else b.append(c);
        }
        return b.toString();
    }

    static R crockfordAliases() {
        StandardGenerator g = new StandardGenerator();
        SecureRandom r = new SecureRandom();
        int aliased = 0;
        for (int k = 0; k < 10_000; k++) {
            OstrakonId id = g.next();
            String c = Codec.encodeCrockford(id);
            for (char ch : c.toCharArray()) check(CROCK.indexOf(ch) >= 0, "encode emits canonical alphabet");
            check(Codec.decodeCrockford(c.toLowerCase()).equals(id), "lowercase");
            String a = aliasCrockford(c, r);
            if (!a.equals(c)) aliased++;
            check(Codec.decodeCrockford(a).equals(id), "alias decode");
            for (String rep : new String[] {"I", "i", "L", "l"}) check(Codec.decodeCrockford(c.replace("1", rep)).equals(id), "1->" + rep);
            for (String rep : new String[] {"O", "o"}) check(Codec.decodeCrockford(c.replace("0", rep)).equals(id), "0->" + rep);
        }
        return R.confirmed("10^4 IDs: lowercase and every I/i/L/l->1, O/o->0 substitution decode to the same 41 bytes ("
            + aliased + " strings contained an aliasable character); encode only emits 0-9A-Z minus I,L,O,U", "");
    }

    static R padBits() {
        check(41 * 8 - 54 * 6 == 4 && 41 * 8 - 65 * 5 == 3, "bit arithmetic");
        StandardGenerator g = new StandardGenerator();
        int rejB = 0, rejC = 0, tried = 0;
        for (int k = 0; k < 1000; k++) {
            OstrakonId id = g.next();
            String b = Codec.encodeBase64Url(id), c = Codec.encodeCrockford(id);
            int vb = B64.indexOf(b.charAt(54)), vc = CROCK.indexOf(c.charAt(65));
            check((vb & 3) == 0 && (vc & 3) == 0, "canonical pad bits zero");
            for (int pad = 1; pad < 4; pad++) {
                tried++;
                String bb = b.substring(0, 54) + B64.charAt(vb | pad);
                String cc = c.substring(0, 65) + CROCK.charAt(vc | pad);
                if (rejects(() -> Codec.decodeBase64Url(bb), OstrakonId.InvalidEncodingError.class)) rejB++;
                if (rejects(() -> Codec.decodeCrockford(cc), OstrakonId.InvalidEncodingError.class)) rejC++;
            }
        }
        check(rejB == tried && rejC == tried, "rejections");
        return R.confirmed("328 bits = 54x6+4 (Base64URL final char: 4 value + 2 pad bits) = 65x5+3 (Crockford final char: 3 value + 2 pad bits); "
            + rejB + "/" + tried + " Base64URL and " + rejC + "/" + tried + " Crockford non-zero-pad variants rejected as InvalidEncodingError", "");
    }

    static R sortOrder() {
        StringBuilder m = new StringBuilder();
        String inversion = null;
        for (int v = 0; v < 2; v++) {
            List<OstrakonId> ids = new ArrayList<>();
            StandardGenerator s = new StandardGenerator();
            HLCGenerator h = new HLCGenerator();
            long t0 = System.currentTimeMillis();
            while (ids.size() < 100_000 || System.currentTimeMillis() - t0 < 120) {
                ids.add(v == 0 ? s.next() : h.next());
                if (ids.size() % 1000 == 0 && ids.size() < 100_000) Thread.onSpinWait();
            }
            long span = ids.get(ids.size() - 1).timestampMs() - ids.get(0).timestampMs();
            List<byte[]> bin = new ArrayList<>();
            List<String> cro = new ArrayList<>();
            for (OstrakonId id : ids) { bin.add(id.toBytes()); cro.add(Codec.encodeCrockford(id)); }
            List<byte[]> binSorted = new ArrayList<>(bin);
            binSorted.sort(Arrays::compareUnsigned);
            List<String> croSorted = new ArrayList<>(cro);
            croSorted.sort(String::compareTo);
            boolean binOk = true, croOk = true;
            for (int k = 0; k < bin.size(); k++) {
                binOk &= Arrays.equals(bin.get(k), binSorted.get(k));
                croOk &= cro.get(k).equals(croSorted.get(k));
            }
            check(binOk && croOk && span >= 100, "order v=" + v + " span=" + span);
            m.append(v == 0 ? "Standard" : "HLC").append(": ").append(ids.size()).append(" IDs over ").append(span)
                .append(" ms, binary and Crockford order == generation order; ");
            for (int k = 1; k < ids.size() && inversion == null; k++) {
                String a = Codec.encodeBase64Url(ids.get(k - 1)), b = Codec.encodeBase64Url(ids.get(k));
                if (a.compareTo(b) > 0) inversion = a + " > " + b + " (bytes ascending)";
            }
        }
        check(inversion != null, "Base64URL inversion found");
        return R.confirmed(m + "Base64URL ASCII inversion between consecutive IDs exhibited: " + inversion, "");
    }

    static R sortedness() {
        final int n = 1_000_000;
        StandardGenerator s = new StandardGenerator();
        HLCGenerator h = new HLCGenerator();
        List<byte[]> a = new ArrayList<>(n), b = new ArrayList<>(n), u4 = new ArrayList<>(n), ks = new ArrayList<>(n),
            v7jdk = new ArrayList<>(n), v7min = new ArrayList<>(n), v7m2 = new ArrayList<>(n), ulid = new ArrayList<>(n);
        Util.UuidV7Method2 m2 = new Util.UuidV7Method2();
        long sec = System.currentTimeMillis() / 1000;
        for (int k = 0; k < n; k++) {
            a.add(s.next().toBytes());
            b.add(h.next().toBytes());
            u4.add(Util.uuidBytes(java.util.UUID.randomUUID()));
            ks.add(Util.ksuid(sec)); // tight loop inside one KSUID second
            long ms = System.currentTimeMillis();
            v7jdk.add(Util.uuidBytes(java.util.UUID.ofEpochMillis(ms)));
            v7min.add(Util.uuidv7Minimal(ms));
            v7m2.add(m2.next(ms));
            // ULID (spec, non-monotonic): 48-bit ms || 80 random bits
            byte[] ul = Util.rand(16);
            for (int j = 0; j < 6; j++) ul[j] = (byte) (ms >>> (40 - 8 * j));
            ulid.add(ul);
        }
        double fa = Util.sortedFraction(a), fb = Util.sortedFraction(b), f4 = Util.sortedFraction(u4), fk = Util.sortedFraction(ks),
            fj = Util.sortedFraction(v7jdk), fm = Util.sortedFraction(v7min), f2 = Util.sortedFraction(v7m2), fu = Util.sortedFraction(ulid);
        String measured = "consecutive a<b over 10^6: OstrakonID Standard " + f(fa) + ", HLC " + f(fb) + ", UUIDv4 " + f(f4)
            + ", KSUID (one second) " + f(fk) + ", UUIDv7 JDK UUID.ofEpochMillis " + f(fj) + ", UUIDv7 spec-minimal " + f(fm)
            + ", UUIDv7 RFC 9562 Method 2 " + f(f2) + ", ULID non-monotonic " + f(fu);
        boolean pass = fa == 1.0 && fb == 1.0 && Math.abs(f4 - 0.5) < 0.02 && Math.abs(fk - 0.5) < 0.02 && Math.abs(fm - 0.5) < 0.02;
        check(pass, measured);
        return R.partial(measured,
            "OstrakonID is 100% sorted and UUIDv4/KSUID/spec-minimal UUIDv7 (and the JDK's UUID.ofEpochMillis) are ~50%, as the test plan "
            + "requires. But 'beating UUIDv7' is generator-dependent: an RFC 9562 Method 2 UUIDv7 measured 100%; and 'matching ULID' holds "
            + "only for ULID's optional monotonic mode (a plain ULID measured ~50%). Truthful: 'Consecutive OstrakonIDs from one generator are "
            + "100% time-sorted by construction; UUIDv4 and KSUID (within a second) are ~50%; UUIDv7 and ULID depend on whether the "
            + "generator uses a monotonic method.'");
    }

    static R intraMsMonotonic() {
        final long t = 1_800_000_000_000L;
        StringBuilder m = new StringBuilder();
        int stdIncMin = Integer.MAX_VALUE, stdIncMax = 0;
        long stdCpu = 0;
        try {
            for (int v = 0; v < 2; v++) {
                if (v == 0) IdHooks.standardClock(t); else IdHooks.hlcClock(t);
                StandardGenerator s = new StandardGenerator();
                HLCGenerator h = new HLCGenerator();
                byte[] prev = null;
                int prevCtr = -1, firstBump = -1, inMs = 0;
                long prevTs = -1, cpu0 = Util.cpuNanos();
                for (int k = 0; k < 70_000; k++) {
                    OstrakonId id = v == 0 ? s.next() : h.next();
                    byte[] b = id.toBytes();
                    if (prev != null) {
                        check(Arrays.compareUnsigned(prev, b) < 0, "strictly increasing v=" + v + " k=" + k);
                        if (id.timestampMs() == prevTs) {
                            int inc = id.counter() - prevCtr;
                            if (v == 1) check(inc == 1, "HLC counter +1");
                            else { stdIncMin = Math.min(stdIncMin, inc); stdIncMax = Math.max(stdIncMax, inc); }
                        } else {
                            check(id.timestampMs() == prevTs + 1, "exhaustion borrows last_ts + 1");
                            if (firstBump < 0) firstBump = k;
                        }
                    }
                    if (id.timestampMs() == t) inMs++;
                    prev = b; prevCtr = id.counter(); prevTs = id.timestampMs();
                }
                long cpu = Util.cpuNanos() - cpu0;
                if (v == 0) stdCpu = cpu;
                m.append(v == 0 ? "Standard" : "HLC").append(": 70000 IDs at a frozen ms strictly increasing, ").append(inMs)
                    .append(" IDs in the frozen ms, first last_ts+1 borrow at call ").append(firstBump).append(", CPU ")
                    .append(cpu / 1_000_000).append(" ms (no stall); ");
            }
        } finally {
            IdHooks.reset();
        }
        m.append("Standard per-call counter increment in [").append(stdIncMin).append(", ").append(stdIncMax).append("], HLC exactly +1");
        check(stdCpu < 30_000_000_000L, "no stall");
        return R.confirmed(m.toString(),
            "Strict monotonicity within and across the exhausted ms holds for both variants. The test plan's 'counter +1 per call' is true "
            + "only for HLC: the Standard generator (all ports, per the Python reference) adds a random 1..16, so about 7,700 Standard IDs, "
            + "not 65,536, fit in one millisecond before it borrows last_ts + 1.");
    }

    // ---- performance: shared by C-ID-009 and C-ID-057 ----
    static double[] perf; // {gen ns/op median, rng ns/op median, ratio median}

    static double[] measureGenerate() {
        if (perf != null) return perf;
        StandardGenerator g = new StandardGenerator();
        SecureRandom sr = new SecureRandom(); // the API the port uses
        byte[] buf = new byte[32];
        final int n = 1_000_000;
        long sink = 0;
        for (int w = 0; w < 300_000; w++) { sink += g.next().counter(); sr.nextBytes(buf); sink += buf[0]; }
        double[] gen = new double[5], rng = new double[5], ratio = new double[5];
        for (int rep = 0; rep < 5; rep++) {
            long c0 = Util.cpuNanos();
            for (int k = 0; k < n; k++) sink += g.next().counter();
            long c1 = Util.cpuNanos();
            for (int k = 0; k < n; k++) { sr.nextBytes(buf); sink += buf[0]; }
            long c2 = Util.cpuNanos();
            gen[rep] = (c1 - c0) / (double) n;
            rng[rep] = (c2 - c1) / (double) n;
            ratio[rep] = gen[rep] / rng[rep];
        }
        if (sink == 42) System.out.print("");
        perf = new double[] {Util.median(gen), Util.median(rng), Util.median(ratio)};
        return perf;
    }

    static R throughput() {
        double[] p = measureGenerate();
        String measured = String.format("CPU time per Standard generate() %.0f ns (%.2f M IDs per CPU-second), per 32-byte SecureRandom read %.0f ns; "
            + "ratio generate/CSPRNG %.2f (median of 5 x 10^6, thread CPU time)", p[0], 1000 / p[0], p[1], p[2]);
        boolean ok = p[2] <= 1.5 && p[0] <= 2200;
        if (!ok) {
            return R.refuted(measured, "Pass criterion: ratio <= 1.5 and <= 2.2 us per ID for Java. Truthful Java wording: 'the Java port generates about "
                + String.format("%.1f", 1000 / p[0]) + " M IDs per CPU-second; generate() costs " + String.format("%.1f", p[2])
                + "x a bare 32-byte SecureRandom read.'");
        }
        return R.confirmed(measured, "Java: generate() reads 34 bytes from java.security.SecureRandom (NativePRNG) per call; that read dominates.");
    }

    static R hlcDrift() throws Exception {
        final long t = 1_800_000_000_000L;
        try {
            IdHooks.hlcClock(t);
            HLCGenerator g = new HLCGenerator();
            OstrakonId ok = g.nextObserving(t + 60_000, 5);
            check(ok.timestampMs() == t + 60_000 && ok.counter() == 6, "T+60000 accepted and adopted");
            HLCGenerator g2 = new HLCGenerator();
            g2.next();
            long[] before = g2.currentHLC();
            boolean threw = rejects(() -> g2.nextObserving(t + 60_001, 0), HLCGenerator.HLCDriftError.class);
            long[] after = g2.currentHLC();
            check(threw, "T+60001 HLCDriftError");
            check(Arrays.equals(before, after), "state unchanged after error");
            OstrakonId next = g2.next();
            check(next.timestampMs() == t, "next ID not clamped to the peer");
            HLCGenerator g3 = new HLCGenerator(30_000);
            check(g3.nextObserving(t + 30_000, 0).timestampMs() == t + 30_000, "override accepts 30000");
            check(rejects(() -> g3.nextObserving(t + 30_001, 0), HLCGenerator.HLCDriftError.class), "override enforced");
            check(rejects(() -> new HLCGenerator(60_001), IllegalArgumentException.class), "override > 60000 rejected");
            check(HLCGenerator.HLC_MAX_DRIFT_MS == 60_000, "constant");
            int n = 0;
            for (Map<String, Object> r : Util.vectors("ostrakon-id/conformance/vectors/hlc_drift.json")) if (!"doc".equals(r.get("name"))) n++;
            return R.confirmed("T+60000 accepted; T+60001 HLCDriftError with state unchanged and next ID at T (not clamped); "
                + "HLCGenerator(30000) accepts T+30000 and rejects T+30001; HLCGenerator(60001) -> IllegalArgumentException ("
                + n + " hlc_drift.json records are run by the conformance harness)", "");
        } finally {
            IdHooks.reset();
        }
    }

    static R btreeAppend() {
        final int n = 1_000_000;
        StandardGenerator g = new StandardGenerator();
        double[] res = new double[4];
        long[] cpu = new long[2];
        for (int v = 0; v < 2; v++) {
            List<byte[]> keys = new ArrayList<>(n);
            for (int k = 0; k < n; k++) keys.add(v == 0 ? g.next().toBytes() : Util.uuidBytes(java.util.UUID.randomUUID()));
            // insertion rank via a Fenwick tree over the final sorted order
            Integer[] idx = new Integer[n];
            for (int k = 0; k < n; k++) idx[k] = k;
            Arrays.sort(idx, (x, y) -> Arrays.compareUnsigned(keys.get(x), keys.get(y)));
            int[] pos = new int[n];
            for (int k = 0; k < n; k++) pos[idx[k]] = k;
            int[] fen = new int[n + 1];
            long rightmost = 0;
            double rankFrac = 0;
            TreeMap<byte[], Boolean> tree = new TreeMap<>(Arrays::compareUnsigned);
            long c0 = Util.cpuNanos();
            for (int k = 0; k < n; k++) {
                byte[] key = keys.get(k);
                if (tree.isEmpty() || Arrays.compareUnsigned(key, tree.lastKey()) > 0) rightmost++;
                tree.put(key, Boolean.TRUE);
            }
            cpu[v] = Util.cpuNanos() - c0;
            for (int k = 0; k < n; k++) {
                int less = 0;
                for (int i = pos[k]; i > 0; i -= i & -i) less += fen[i];
                if (k > 0) rankFrac += less / (double) k;
                for (int i = pos[k] + 1; i <= n; i += i & -i) fen[i]++;
            }
            res[2 * v] = rightmost / (double) n;
            res[2 * v + 1] = rankFrac / (n - 1);
        }
        String measured = String.format("10^6 keys into a TreeMap in generation order: OstrakonID right-most appends %.4f, mean insertion rank %.4f of size; "
            + "UUIDv4 right-most appends %.6f, mean rank %.4f of size; TreeMap insert CPU UUIDv4/OstrakonID = %.2f", res[0], res[1], res[2], res[3],
            cpu[1] / (double) cpu[0]);
        check(res[0] == 1.0 && res[2] < 0.001 && Math.abs(res[3] - 0.5) < 0.01, measured);
        return R.partial(measured,
            "The key-placement part is confirmed. 'Destroys B-tree performance' is not measured by this test (a red-black TreeMap is not a "
            + "B-tree page cache; the CPU ratio above is informational). Truthful: 'Inserted in generation order, OstrakonIDs from one "
            + "generator always append at the right-most key; UUIDv4 keys land at uniformly random positions.'");
    }

    static R noAuthenticity() {
        byte[] forged = new byte[41];
        long ts = 1_700_000_000_000L;
        for (int j = 0; j < 6; j++) forged[j] = (byte) (ts >>> (40 - 8 * j));
        forged[6] = 1; forged[7] = 0x12; forged[8] = 0x34;
        System.arraycopy(Util.rand(32), 0, forged, 9, 32);
        byte[] copy = new StandardGenerator().next().toBytes().clone();
        for (byte[] raw : new byte[][] {forged, copy}) {
            OstrakonId a = new OstrakonId(raw);
            OstrakonId b = Codec.decodeBase64Url(Util.b64url(raw));
            OstrakonId c = Codec.decodeCrockford(Util.crockford(raw));
            check(a.equals(b) && b.equals(c), "every surface accepts");
        }
        OstrakonId f = new OstrakonId(forged);
        check(f.timestampMs() == ts && f.counter() == 0x1234, "forged fields reported");
        return R.confirmed("hand-built ID (ts 1700000000000, counter 0x1234, 32 random bytes) and a byte copy of a generated ID accepted by binary, "
            + "Base64URL and Crockford decoders; forged timestamp reported as " + f.timestampMs(), "");
    }

    static R uuidv4Facts() {
        long or = 0, and = -1, or2 = 0, and2 = -1;
        for (int k = 0; k < 100_000; k++) {
            java.util.UUID u = java.util.UUID.randomUUID();
            byte[] b = Util.uuidBytes(u);
            check(b.length == 16 && Util.b64url(b).length() == 22 && u.toString().length() == 36 && u.version() == 4, "sizes");
            or |= u.getMostSignificantBits(); and &= u.getMostSignificantBits();
            or2 |= u.getLeastSignificantBits(); and2 &= u.getLeastSignificantBits();
        }
        int varying = Long.bitCount(or & ~and) + Long.bitCount(or2 & ~and2);
        check(varying == 122, "122 varying bits, got " + varying);
        return R.confirmed("java.util.UUID.randomUUID: 16 B, 22 chars unpadded Base64URL, 36 chars canonical; " + varying
            + " bit positions vary over 10^5 samples", "");
    }

    static R hlcCausality() {
        final long base = 1_800_000_000_000L;
        SecureRandom r = new SecureRandom();
        int[] violations = new int[2];
        long[] pairs = new long[2];
        String phases = "";
        try {
            for (int variant = 0; variant < 2; variant++) {
                HLCGenerator ha = new HLCGenerator(), hb = new HLCGenerator();
                StandardGenerator sa = new StandardGenerator(), sb = new StandardGenerator();
                long t = base;
                byte[] lastA = null;
                for (int round = 0; round < 10_000; round++) {
                    long offB = round < 5_000 ? -5_000 : 59_000;
                    t += r.nextInt(5);
                    byte[] x1 = mint(variant, ha, sa, t, null);
                    if (lastA != null) { pairs[variant]++; if (Arrays.compareUnsigned(lastA, x1) >= 0) violations[variant]++; }
                    t += r.nextInt(5); // message delay A -> B
                    byte[] x2 = mint(variant, hb, sb, t + offB, x1);
                    byte[] x3 = mint(variant, hb, sb, t + offB + r.nextInt(3), null);
                    t += r.nextInt(5); // message delay B -> A
                    byte[] x4 = mint(variant, ha, sa, t, x3);
                    byte[][] seq = {x1, x2, x3, x4};
                    for (int k = 1; k < 4; k++) { pairs[variant]++; if (Arrays.compareUnsigned(seq[k - 1], seq[k]) >= 0) violations[variant]++; }
                    lastA = x4;
                }
            }
            phases = "rounds 0-4999 B at T-5000 ms, rounds 5000-9999 B at T+59000 ms";
        } finally {
            IdHooks.reset();
        }
        String measured = "10^4 rounds (" + phases + "): HLC causal-pair violations " + violations[0] + "/" + pairs[0]
            + "; Standard control violations " + violations[1] + "/" + pairs[1];
        check(violations[0] == 0 && violations[1] > 0, measured);
        return R.confirmed(measured, "The HLC and Standard clocks are process-global test hooks in Java; the harness sets each node's clock before each mint.");
    }

    private static byte[] mint(int variant, HLCGenerator h, StandardGenerator s, long clock, byte[] observed) {
        if (variant == 0) {
            IdHooks.hlcClock(clock);
            return (observed == null ? h.next() : h.nextObserving(new OstrakonId(observed))).toBytes();
        }
        IdHooks.standardClock(clock);
        return s.next().toBytes();
    }

    static R ksuidFacts() {
        long sec = System.currentTimeMillis() / 1000;
        List<byte[]> v = new ArrayList<>();
        for (int k = 0; k < 100_000; k++) {
            byte[] b = Util.ksuid(sec);
            check(b.length == 20 && Util.ksuidBase62(b).length() == 27 && Util.b64url(b).length() == 27, "sizes");
            v.add(b);
        }
        double fr = Util.sortedFraction(v);
        check(Math.abs(fr - 0.5) < 0.02, "within-second sortedness " + fr);
        return R.confirmed("KSUID per segmentio layout: 20 B, base62 27 chars, unpadded Base64URL 27 chars; 10^5 KSUIDs in one second sorted "
            + f(fr) + " of consecutive pairs", "");
    }

    static R summaryTable() {
        int[][] want = {{16, 22}, {20, 27}, {8, 11}, {41, 55}};
        for (int[] w : want) check(Util.b64url(Util.rand(w[0])).length() == w[1], "b64 " + w[0]);
        check(Util.crockford(Util.rand(8)).length() == 13, "crockford 64 bits");
        String nano = Util.nanoid();
        check(nano.length() == 21, "nanoid length");
        check(21 * 6 == 126, "nanoid bits");
        check(Codec.encodeBase64Url(new StandardGenerator().next()).length() == 55, "OstrakonID 55");
        return R.partial("unpadded Base64URL: 16 B -> 22, 20 B -> 27, 8 B -> 11, 41 B -> 55; Crockford 64 bits -> 13; NanoID default 21 chars x 6 bits = 126 bits",
            "Every length and bit count in the table reproduces. The NanoID 'Bytes ~16' cell is not a byte size: NanoID has no binary form, "
            + "its value is 21 ASCII bytes carrying 126 bits (15.75 bytes) of entropy. Truthful cell: 'NanoID: 126 bits, 21 B (ASCII), 21 chars'.");
    }

    static R foreignFormats() {
        java.util.UUID u = java.util.UUID.randomUUID();
        byte[] ub = Util.uuidBytes(u);
        String[] foreign = {
            u.toString(), u.toString().replace("-", ""), Util.b64url(ub),
            "01ARZ3NDEKTSV4RRFFQ69G5FAV", Util.ksuidBase62(Util.ksuid(System.currentTimeMillis() / 1000)), "1541815603606036480",
        };
        int rej = 0;
        for (String s : foreign) {
            if (rejects(() -> Codec.decodeBase64Url(s), OstrakonId.InvalidEncodingError.class)
                && rejects(() -> Codec.decodeCrockford(s), OstrakonId.InvalidEncodingError.class)) rej++;
        }
        OstrakonId id = new StandardGenerator().next();
        check(Codec.decodeBase64Url(Codec.encodeBase64Url(id)).equals(id) && Codec.decodeCrockford(Codec.encodeCrockford(id)).equals(id), "accept");
        check(rej == foreign.length, "rejected " + rej);
        return R.confirmed("UUID (36, 32 hex, 22 Base64URL), ULID (26), KSUID (27), Snowflake decimal: " + rej + "/" + foreign.length
            + " rejected by both OstrakonID text decoders; 55-char Base64URL and 66-char Crockford accepted", "");
    }

    static R variantSweep() {
        byte[] base = new StandardGenerator().next().toBytes();
        Set<Integer> acc = new HashSet<>();
        int unknownAll = 0;
        for (int v = 0; v < 256; v++) {
            byte[] b = base.clone();
            b[6] = (byte) v;
            boolean bin = !rejects(() -> new OstrakonId(b), OstrakonId.UnknownVariantError.class);
            boolean b64 = !rejects(() -> Codec.decodeBase64Url(Util.b64url(b)), OstrakonId.UnknownVariantError.class);
            boolean cro = !rejects(() -> Codec.decodeCrockford(Util.crockford(b)), OstrakonId.UnknownVariantError.class);
            check(bin == b64 && b64 == cro, "surfaces agree for 0x" + Integer.toHexString(v));
            if (bin) acc.add(v); else unknownAll++;
        }
        check(acc.equals(Set.of(1, 2)) && unknownAll == 254, "accepted " + acc);
        return R.confirmed("byte 6 swept over 256 values at binary, Base64URL and Crockford: accepted {0x01, 0x02}; 254 values UnknownVariantError at all three", "");
    }

    static R uuidv7Method2() {
        final int n = 1_000_000;
        final long ms = 1_800_000_000_000L;
        List<byte[]> none = new ArrayList<>(n), m2 = new ArrayList<>(n), jdk = new ArrayList<>(n);
        Util.UuidV7Method2 g = new Util.UuidV7Method2();
        for (int k = 0; k < n; k++) {
            none.add(Util.uuidv7Minimal(ms));
            m2.add(g.next(ms));
            jdk.add(Util.uuidBytes(java.util.UUID.ofEpochMillis(ms)));
        }
        double a = Util.sortedFraction(none), b = Util.sortedFraction(m2), c = Util.sortedFraction(jdk);
        String measured = "frozen ms, 10^6 each: no-method UUIDv7 " + f(a) + ", JDK UUID.ofEpochMillis " + f(c) + ", RFC 9562 Method 2 (monotonic random) " + f(b);
        check(Math.abs(a - 0.5) < 0.02 && b == 1.0, measured);
        return R.refuted(measured,
            "The ~50% disorder is real for a UUIDv7 generator that uses none of the section 6.2 methods (and for the JDK's UUID.ofEpochMillis), "
            + "but a Method-2 generator is 100% ordered within a millisecond, so attributing it to Method 2 is wrong. Truthful: 'A UUIDv7 "
            + "generator that uses none of RFC 9562's section 6.2 methods orders IDs within a millisecond about half the time.'");
    }

    static R clusterArithmetic() {
        double[] p = measureGenerate();
        double javaRate = 1e9 / p[0];
        double capture = 1_202_968; // ostrakon-id/benchmarks/java.txt, Standard generation
        double threadsGo = 1e9 / 4.6e6;
        String measured = String.format("Java %.2f M IDs per CPU-second (capture java.txt 1.20 M/s; ratio %.2f, tolerance 2x); 1e9/4.6e6 = %.1f threads; "
            + "640/1e6 = %.3f%%; at the Java rate 1e9 IDs/s needs %.0f threads", javaRate / 1e6, javaRate / capture, threadsGo, 640 / 1e6 * 100, 1e9 / javaRate);
        boolean within = javaRate / capture > 0.5 && javaRate / capture < 2.0;
        return R.partial(measured,
            "The Java leg cannot measure the C (2.3 M/s) or Go (4.6 M/s) rates; the Java rate " + (within ? "matches" : "does not match")
            + " its own capture within 2x. 217 threads recomputes; the 640-thread figure has no derivation in the quote, and 0.064% assumes one "
            + "core per node. Truthful: 'Generating 10^9 IDs/s needs about 1e9 / (measured per-thread rate) threads; see ostrakon-id/benchmarks "
            + "for the per-language rate.'");
    }
}
