// SPDX-License-Identifier: Apache-2.0

package com.ostrakon.id;

import java.util.HashSet;
import java.util.Set;

/**
 * Self-contained test runner. Run via {@code java com.ostrakon.id.OstrakonIdTest}.
 * Reports pass/fail per test and exits non-zero on any failure.
 */
public class OstrakonIdTest {

    private static int passed = 0;
    private static int failed = 0;

    public static void main(String[] args) {
        run("size",                       OstrakonIdTest::testSize);
        run("variant_byte_standard",      OstrakonIdTest::testVariantByteStandard);
        run("variant_byte_hlc",           OstrakonIdTest::testVariantByteHlc);
        run("variant_byte_rejected",      OstrakonIdTest::testVariantByteRejected);
        run("uniqueness_100k",            OstrakonIdTest::testUniqueness);
        run("monotonicity_10k",           OstrakonIdTest::testMonotonicity);
        run("base64url_roundtrip",        OstrakonIdTest::testB64Roundtrip);
        run("base64url_length_55",        OstrakonIdTest::testB64Length);
        run("crockford_roundtrip",        OstrakonIdTest::testCrockfordRoundtrip);
        run("crockford_length_66",        OstrakonIdTest::testCrockfordLength);
        run("crockford_case_insensitive", OstrakonIdTest::testCrockfordCaseInsensitive);
        run("crockford_confusables",      OstrakonIdTest::testCrockfordConfusables);
        run("crockford_sort_preserving",  OstrakonIdTest::testCrockfordSortPreserving);
        run("hlc_observation_advances",   OstrakonIdTest::testHLCObservation);
        run("hlc_drift_rejected",         OstrakonIdTest::testHLCDriftRejected);
        run("hlc_observe_decoded_id",     OstrakonIdTest::testHLCObserveDecodedId);
        run("hlc_observe_decoded_drift_rejected", OstrakonIdTest::testHLCObserveDecodedDriftRejected);
        run("hlc_drift_bound_relax_rejected",     OstrakonIdTest::testHLCDriftBoundRelaxRejected);
        run("hlc_drift_bound_stricter_allowed",   OstrakonIdTest::testHLCDriftBoundStricterAllowed);
        run("hlc_drift_bound_zero_is_default",    OstrakonIdTest::testHLCDriftBoundZeroIsDefault);
        run("error_taxonomy",                     OstrakonIdTest::testErrorTaxonomy);
        run("internal_bytes_not_exposed",         OstrakonIdTest::testInternalBytesNotExposed);
        run("no_caller_supplied_rng",             OstrakonIdTest::testNoCallerSuppliedRng);
        run("tail_ignores_first_provider",        OstrakonIdTest::testTailIgnoresFirstProvider);
        run("impostor_sun_provider_refused",      OstrakonIdTest::testImpostorSunProviderRefused);
        run("b64_decode_rejects_unknown_variant",      OstrakonIdTest::testB64DecodeRejectsUnknownVariant);
        run("crockford_decode_rejects_unknown_variant", OstrakonIdTest::testCrockfordDecodeRejectsUnknownVariant);
        run("standard_clock_regression_clamps",     OstrakonIdTest::testStandardClockRegressionClamps);
        run("standard_regression_exhaust_borrows", OstrakonIdTest::testStandardRegressionExhaustBorrows);
        run("standard_frozen_clock_never_stalls",  OstrakonIdTest::testStandardFrozenClockNeverStalls);
        run("standard_clock_range_error",          OstrakonIdTest::testStandardClockRangeError);
        run("standard_max_timestamp_exhaustion",   OstrakonIdTest::testStandardMaxTimestampExhaustion);
        run("locking_contract",           OstrakonIdTest::testLockingContract);
        run("synchronized_wrapper_concurrent",    OstrakonIdTest::testSynchronizedWrapperConcurrent);
        run("decoder_rejects_short",      OstrakonIdTest::testDecoderRejectsShort);
        run("decoder_rejects_bad_char",   OstrakonIdTest::testDecoderRejectsBadChar);
        run("decoder_rejects_bad_pad",    OstrakonIdTest::testDecoderRejectsBadPad);
        run("timestamp_extraction",       OstrakonIdTest::testTimestampExtraction);
        run("counter_extraction",         OstrakonIdTest::testCounterExtraction);

        System.out.printf("%n%d passed, %d failed%n", passed, failed);
        System.exit(failed == 0 ? 0 : 1);
    }

    private static void run(String name, Runnable r) {
        try {
            r.run();
            System.out.println("  PASS  " + name);
            passed++;
        } catch (Throwable t) {
            System.out.println("  FAIL  " + name + " : " + t.getMessage());
            failed++;
        }
    }

    private static void assertTrue(boolean b, String msg) {
        if (!b) throw new AssertionError(msg);
    }

    private static void testSize() {
        OstrakonId p = new StandardGenerator().next();
        assertTrue(p.toBytes().length == 41, "size != 41");
    }

    private static void testVariantByteStandard() {
        OstrakonId p = new StandardGenerator().next();
        assertTrue(p.variant() == 0x01, "variant byte != 0x01");
    }

    private static void testVariantByteHlc() {
        OstrakonId p = new HLCGenerator().next();
        assertTrue(p.variant() == 0x02, "variant byte != 0x02");
    }

    private static void testVariantByteRejected() {
        byte[] bad = new byte[41];
        bad[6] = 0x05;  // not 0x01 or 0x02
        try {
            new OstrakonId(bad);
            throw new AssertionError("expected rejection of variant 0x05");
        } catch (OstrakonId.UnknownVariantError expected) {
            // ok
        }
    }

    private static void testUniqueness() {
        StandardGenerator g = new StandardGenerator();
        Set<String> seen = new HashSet<>(100_000);
        for (int i = 0; i < 100_000; i++) {
            String s = Codec.encodeBase64Url(g.next());
            assertTrue(seen.add(s), "duplicate at i=" + i);
        }
    }

    private static void testMonotonicity() {
        StandardGenerator g = new StandardGenerator();
        OstrakonId prev = g.next();
        for (int i = 1; i < 10_000; i++) {
            OstrakonId cur = g.next();
            assertTrue(cur.compareTo(prev) > 0, "non-monotonic at i=" + i);
            prev = cur;
        }
    }

    private static void testB64Roundtrip() {
        StandardGenerator g = new StandardGenerator();
        for (int i = 0; i < 1000; i++) {
            OstrakonId p = g.next();
            String s = Codec.encodeBase64Url(p);
            OstrakonId decoded = Codec.decodeBase64Url(s);
            assertTrue(p.equals(decoded), "roundtrip failed at i=" + i);
        }
    }

    private static void testB64Length() {
        OstrakonId p = new StandardGenerator().next();
        assertTrue(Codec.encodeBase64Url(p).length() == 55, "B64URL length != 55");
    }

    private static void testCrockfordRoundtrip() {
        StandardGenerator g = new StandardGenerator();
        for (int i = 0; i < 1000; i++) {
            OstrakonId p = g.next();
            String s = Codec.encodeCrockford(p);
            OstrakonId decoded = Codec.decodeCrockford(s);
            assertTrue(p.equals(decoded), "Crockford roundtrip failed at i=" + i);
        }
    }

    private static void testCrockfordLength() {
        OstrakonId p = new StandardGenerator().next();
        assertTrue(Codec.encodeCrockford(p).length() == 66, "Crockford length != 66");
    }

    private static void testCrockfordCaseInsensitive() {
        OstrakonId p = new StandardGenerator().next();
        String upper = Codec.encodeCrockford(p);
        String lower = upper.toLowerCase();
        OstrakonId d1 = Codec.decodeCrockford(upper);
        OstrakonId d2 = Codec.decodeCrockford(lower);
        assertTrue(d1.equals(d2), "case-insensitive decode mismatch");
    }

    private static void testCrockfordConfusables() {
        OstrakonId p = new StandardGenerator().next();
        String s = Codec.encodeCrockford(p);
        // Replace any '1' with 'I' or 'L'; should still decode equal
        // Replace any '0' with 'O'; should still decode equal
        String mangled = s.replace('1', 'I').replace('0', 'O');
        OstrakonId d = Codec.decodeCrockford(mangled);
        assertTrue(p.equals(d), "confusable canonicalization failed");
    }

    private static void testCrockfordSortPreserving() {
        StandardGenerator g = new StandardGenerator();
        String prev = Codec.encodeCrockford(g.next());
        for (int i = 1; i < 100; i++) {
            String cur = Codec.encodeCrockford(g.next());
            assertTrue(cur.compareTo(prev) > 0, "Crockford not sort-preserving at i=" + i);
            prev = cur;
        }
    }

    private static void testHLCObservation() {
        HLCGenerator h = new HLCGenerator();
        OstrakonId first = h.next();
        long[] snap = h.currentHLC();
        OstrakonId afterObserve = h.nextObserving(snap[0], (int)snap[1]);
        assertTrue(afterObserve.compareTo(first) > 0, "HLC didn't advance after observation");
    }

    private static void testHLCDriftRejected() {
        HLCGenerator h = new HLCGenerator();
        long farFuture = System.currentTimeMillis() + 120_000L;  // 2 minutes ahead
        try {
            h.nextObserving(farFuture, 0);
            throw new AssertionError("expected drift rejection");
        } catch (HLCGenerator.HLCDriftError expected) {
            // ok
        }
    }

    private static void testHLCObserveDecodedId() {
        HLCGenerator a = new HLCGenerator();
        HLCGenerator b = new HLCGenerator();
        OstrakonId first = a.next();
        OstrakonId peer = b.next();
        OstrakonId merged = a.nextObserving(peer);
        assertTrue(merged.compareTo(first) > 0, "HLC didn't advance after decoded observation");
        assertTrue(merged.timestampMs() >= peer.timestampMs(), "merged l below observed l");
        try {
            a.nextObserving((OstrakonId) null);
            throw new AssertionError("expected null-observation rejection");
        } catch (IllegalArgumentException expected) { }
        // TID-00032: a Standard (0x01) ID is not an HLC observation.
        OstrakonId standard = new StandardGenerator().next();
        long[] before = a.currentHLC();
        try {
            a.nextObserving(standard);
            throw new AssertionError("expected Standard-variant observation rejection");
        } catch (OstrakonId.UnknownVariantError expected) { }
        long[] after = a.currentHLC();
        assertTrue(before[0] == after[0] && before[1] == after[1],
                   "rejected observation moved the HLC state");
    }

    private static void testHLCObserveDecodedDriftRejected() {
        HLCGenerator h = new HLCGenerator();
        long far = System.currentTimeMillis() + 120_000L;  // 2 minutes ahead
        byte[] raw = new byte[41];
        raw[0] = (byte)((far >>> 40) & 0xFF);
        raw[1] = (byte)((far >>> 32) & 0xFF);
        raw[2] = (byte)((far >>> 24) & 0xFF);
        raw[3] = (byte)((far >>> 16) & 0xFF);
        raw[4] = (byte)((far >>>  8) & 0xFF);
        raw[5] = (byte)( far         & 0xFF);
        raw[6] = OstrakonId.VARIANT_HLC;
        OstrakonId peer = new OstrakonId(raw);  // valid length + variant, far-future HLC
        try {
            h.nextObserving(peer);
            throw new AssertionError("expected drift rejection for decoded observation");
        } catch (HLCGenerator.HLCDriftError expected) {
            // ok
        }
    }

    private static void testHLCDriftBoundRelaxRejected() {
        // The normative 60 000 ms bound may be tightened, never relaxed.
        long[] invalid = { 60_001L, 120_000L, -1L, Long.MIN_VALUE };
        for (long bound : invalid) {
            try {
                new HLCGenerator(bound);
                throw new AssertionError("expected rejection of maxDriftMs=" + bound);
            } catch (IllegalArgumentException expected) { }
        }
        // The normative default itself is accepted.
        new HLCGenerator(HLCGenerator.DEFAULT_MAX_DRIFT_MS);
    }

    private static void testHLCDriftBoundStricterAllowed() {
        HLCGenerator strict = new HLCGenerator(30_000L);
        try {
            strict.nextObserving(System.currentTimeMillis() + 45_000L, 0);
            throw new AssertionError("expected stricter-bound rejection at +45s");
        } catch (HLCGenerator.HLCDriftError expected) { }
        strict.nextObserving(System.currentTimeMillis() + 10_000L, 0);   // within 30s: ok
        HLCGenerator dflt = new HLCGenerator();
        dflt.nextObserving(System.currentTimeMillis() + 45_000L, 0);     // within normative 60s: ok
    }

    // TID-00033: 0 means the normative default, as in the spec and the C reference.
    private static void testHLCDriftBoundZeroIsDefault() {
        HLCGenerator zero = new HLCGenerator(0L);
        zero.nextObserving(System.currentTimeMillis() + 45_000L, 0);     // within 60s: ok
        try {
            zero.nextObserving(System.currentTimeMillis() + 120_000L, 0);
            throw new AssertionError("expected drift rejection at +120s with bound 0 (= default)");
        } catch (HLCGenerator.HLCDriftError expected) { }
    }

    // TID-00033: the error taxonomy mirrors the Python reference.
    private static void testErrorTaxonomy() {
        byte[] raw = new byte[41];
        raw[6] = 0x04;
        try {
            new OstrakonId(raw);
            throw new AssertionError("expected UnknownVariantError");
        } catch (OstrakonId.UnknownVariantError e) {
            assertTrue(e instanceof OstrakonId.OstrakonIdError, "UnknownVariantError not an OstrakonIdError");
            assertTrue(e instanceof IllegalArgumentException, "OstrakonIdError not an IllegalArgumentException");
        }
        try {
            new OstrakonId(new byte[40]);
            throw new AssertionError("expected InvalidEncodingError for 40 bytes");
        } catch (OstrakonId.InvalidEncodingError e) {
            assertTrue(e instanceof OstrakonId.OstrakonIdError, "InvalidEncodingError not an OstrakonIdError");
        }
        try {
            new OstrakonId(null);
            throw new AssertionError("expected InvalidEncodingError for null");
        } catch (OstrakonId.InvalidEncodingError expected) { }
        String c = Codec.encodeCrockford(new StandardGenerator().next());
        try {
            Codec.decodeCrockford("İ" + c.substring(1));   // non-ASCII dotted capital I
            throw new AssertionError("expected InvalidEncodingError for non-ASCII Crockford");
        } catch (OstrakonId.InvalidEncodingError expected) { }
        try {
            Codec.decodeCrockford(null);
            throw new AssertionError("expected InvalidEncodingError for null Crockford");
        } catch (OstrakonId.InvalidEncodingError expected) { }
        // HLC drift is not an argument error.
        assertTrue(!IllegalArgumentException.class.isAssignableFrom(HLCGenerator.HLCDriftError.class),
            "HLCDriftError must not be an IllegalArgumentException");
    }

    // TID-00033: no public path to the internal array; the constructor copies.
    private static void testInternalBytesNotExposed() {
        try {
            java.lang.reflect.Method m = OstrakonId.class.getDeclaredMethod("bytesNoCopy");
            assertTrue(!java.lang.reflect.Modifier.isPublic(m.getModifiers()),
                "bytesNoCopy must not be public");
        } catch (NoSuchMethodException e) {
            // removed entirely: also fine
        }
        for (java.lang.reflect.Method m : OstrakonId.class.getMethods()) {
            if (m.getReturnType() == byte[].class) {
                assertTrue(m.getName().equals("toBytes"),
                    "unexpected public byte[] accessor: " + m.getName());
            }
        }
        byte[] raw = new StandardGenerator().next().toBytes();
        OstrakonId id = new OstrakonId(raw);
        raw[6] = 0x05;                      // mutate the caller's array after construction
        assertTrue(id.variant() == OstrakonId.VARIANT_STANDARD, "constructor did not copy its input");
        byte[] out = id.toBytes();
        out[6] = 0x05;                      // mutate the returned copy
        assertTrue(id.variant() == OstrakonId.VARIANT_STANDARD, "toBytes returned the internal array");
    }

    // TID-00033: no public constructor accepts a caller-supplied SecureRandom.
    private static void testNoCallerSuppliedRng() {
        Class<?>[] gens = { StandardGenerator.class, SynchronizedStandardGenerator.class, HLCGenerator.class };
        for (Class<?> g : gens) {
            for (java.lang.reflect.Constructor<?> k : g.getDeclaredConstructors()) {
                // Only primitive configuration (the HLC drift bound) may be
                // passed in; an object parameter could smuggle in a seeded RNG.
                for (Class<?> p : k.getParameterTypes()) {
                    assertTrue(p.isPrimitive(),
                        g.getSimpleName() + " has a constructor taking " + p.getName());
                }
            }
        }
    }

    // ---- Pinned OS CSPRNG (TID-00038) ---------------------------------------

    /** A SecureRandomSpi that serves only 0xA5 bytes: a planted, predictable source. */
    public static final class ConstantSpi extends java.security.SecureRandomSpi {
        @Override protected void engineSetSeed(byte[] seed) { }
        @Override protected void engineNextBytes(byte[] bytes) { java.util.Arrays.fill(bytes, (byte) 0xA5); }
        @Override protected byte[] engineGenerateSeed(int n) { byte[] b = new byte[n]; engineNextBytes(b); return b; }
    }

    /** A provider offering every SecureRandom name the JDK uses, all backed by ConstantSpi. */
    private static java.security.Provider constantProvider(String name) {
        return new java.security.Provider(name, "1.0", "TID-00038 test: constant randomness") {
            {
                for (String alg : new String[] { "NativePRNGNonBlocking", "NativePRNG", "DRBG",
                                                 "SHA1PRNG", "Windows-PRNG" }) {
                    putService(new java.security.Provider.Service(this, "SecureRandom", alg,
                            ConstantSpi.class.getName(), null, null) {
                        @Override public Object newInstance(Object param) { return new ConstantSpi(); }
                    });
                }
            }
        };
    }

    private static boolean tailIsConstant(OstrakonId id) {
        byte[] b = id.toBytes();
        for (int i = 9; i < 41; i++) if (b[i] != (byte) 0xA5) return false;
        return true;
    }

    private static void testTailIgnoresFirstProvider() {
        java.security.Provider fake = constantProvider("OstrakonIdFakeFirst");
        java.security.Security.insertProviderAt(fake, 1);
        try {
            // The planted provider is what an unpinned `new SecureRandom()` would use.
            byte[] probe = new byte[32];
            new java.security.SecureRandom().nextBytes(probe);
            assertTrue(probe[0] == (byte) 0xA5 && probe[31] == (byte) 0xA5,
                "test setup: planted provider is not the JCA default");
            assertTrue(!tailIsConstant(new StandardGenerator().next()), "StandardGenerator used the planted provider");
            assertTrue(!tailIsConstant(new SynchronizedStandardGenerator().next()),
                "SynchronizedStandardGenerator used the planted provider");
            assertTrue(!tailIsConstant(new HLCGenerator(0).next()), "HLCGenerator used the planted provider");
        } finally {
            java.security.Security.removeProvider(fake.getName());
        }
    }

    private static void testImpostorSunProviderRefused() {
        java.security.Provider real = java.security.Security.getProvider("SUN");
        int pos = java.util.Arrays.asList(java.security.Security.getProviders()).indexOf(real) + 1;
        java.security.Security.removeProvider("SUN");
        try {
            java.security.Security.insertProviderAt(constantProvider("SUN"), pos);
            Runnable[] ctors = {
                () -> new StandardGenerator(),
                () -> new SynchronizedStandardGenerator(),
                () -> new HLCGenerator(0),
            };
            for (Runnable c : ctors) {
                try {
                    c.run();
                    throw new AssertionError("generator built over an impostor SUN provider");
                } catch (IllegalStateException expected) {
                    // The impostor must be reported as SUN, not routed into the Windows fallback.
                    assertTrue(expected.getMessage() != null && expected.getMessage().contains("SUN"),
                        "impostor not reported as SUN: " + expected.getMessage());
                }
            }
        } finally {
            java.security.Security.removeProvider("SUN");
            java.security.Security.insertProviderAt(real, pos);
        }
        // The class check refuses this impostor; the module check is defence in depth
        // that a class-path test cannot reach (it cannot define a class in sun.security.provider).
        assertTrue(java.security.Security.getProvider("SUN") == real
            && java.util.Arrays.asList(java.security.Security.getProviders()).indexOf(real) + 1 == pos,
            "real SUN not restored at its position");
        assertTrue(!tailIsConstant(new StandardGenerator().next()), "real SUN not usable after restore");
    }

    private static final byte[] UNKNOWN_VARIANTS = { 0x00, 0x03, 0x05, (byte) 0xFF };

    private static void testB64DecodeRejectsUnknownVariant() {
        for (byte v : UNKNOWN_VARIANTS) {
            byte[] raw = new byte[41];
            raw[6] = v;
            String s = Codec.encodeBase64Url(raw);
            try {
                Codec.decodeBase64Url(s);
                throw new AssertionError(String.format(
                    "expected b64 decode rejection of variant 0x%02X", v));
            } catch (OstrakonId.UnknownVariantError expected) { }
        }
    }

    private static void testCrockfordDecodeRejectsUnknownVariant() {
        for (byte v : UNKNOWN_VARIANTS) {
            byte[] raw = new byte[41];
            raw[6] = v;
            String s = Codec.encodeCrockford(raw);
            try {
                Codec.decodeCrockford(s);
                throw new AssertionError(String.format(
                    "expected Crockford decode rejection of variant 0x%02X", v));
            } catch (OstrakonId.UnknownVariantError expected) { }
        }
    }

    private static void testStandardClockRegressionClamps() {
        final long t0 = 1_750_000_000_000L;
        try {
            StandardGenerator.setNowMsForTesting(t0);
            StandardGenerator g = new StandardGenerator();
            OstrakonId first = g.next();
            assertTrue(first.timestampMs() == t0, "ts != t0");
            // Regress the test clock 30 s; the generator must clamp to lastTs.
            StandardGenerator.setNowMsForTesting(t0 - 30_000L);
            OstrakonId second = g.next();
            assertTrue(second.timestampMs() == t0, "regressed clock leaked into timestamp");
            assertTrue(second.compareTo(first) > 0, "non-monotonic across regression");
        } finally {
            StandardGenerator.setNowMsForTesting(Long.MIN_VALUE);
        }
    }

    /**
     * Never-stall contract (TESS-00054, TID-00034): when the counter exhausts
     * while the wall clock has stepped back, the generator borrows
     * {@code lastTs + 1} without waiting for the clock, reading it exactly
     * once per call, and never emits a regressed timestamp.
     */
    private static void testStandardRegressionExhaustBorrows() {
        final long t0 = 1_750_000_000_000L;
        final long[] clock = {t0};
        final long[] reads = {0};
        try {
            StandardGenerator.setClockForTesting(() -> { reads[0]++; return clock[0]; });
            StandardGenerator g = new StandardGenerator();
            OstrakonId prev = g.next();
            assertTrue(prev.timestampMs() == t0, "ts != t0");

            clock[0] = t0 - 5_000L;
            reads[0] = 0;
            long calls = 0;
            boolean borrowed = false;
            for (int i = 0; i < 80_000; i++) {
                OstrakonId cur = g.next();
                calls++;
                assertTrue(cur.compareTo(prev) > 0, "non-monotonic at i=" + i);
                prev = cur;
                if (cur.timestampMs() != t0) {
                    assertTrue(cur.timestampMs() == t0 + 1,
                        "unexpected borrowed timestamp " + cur.timestampMs());
                    borrowed = true;
                    break;
                }
            }
            assertTrue(borrowed, "counter never exhausted within 80k iterations");
            assertTrue(reads[0] == calls, "clock read " + reads[0] + " times for " + calls + " calls");
            assertTrue(g.leadMs() == 5_001L, "leadMs " + g.leadMs() + " != 5001");
        } finally {
            StandardGenerator.setClockForTesting(null);
        }
    }

    private static void testStandardFrozenClockNeverStalls() {
        final long t0 = 1_750_000_000_000L;
        try {
            StandardGenerator.setNowMsForTesting(t0);
            StandardGenerator g = new StandardGenerator();
            OstrakonId prev = g.next();
            for (int i = 0; i < 200_000; i++) {
                OstrakonId cur = g.next();
                assertTrue(cur.compareTo(prev) > 0, "non-monotonic at i=" + i);
                prev = cur;
            }
            assertTrue(prev.timestampMs() > t0, "generator did not borrow ahead");
            assertTrue(g.leadMs() == prev.timestampMs() - t0, "leadMs mismatch");
        } finally {
            StandardGenerator.setNowMsForTesting(Long.MIN_VALUE);
        }
    }

    private static void testStandardClockRangeError() {
        final long t0 = 1_750_000_000_000L;
        try {
            StandardGenerator.setNowMsForTesting(t0);
            StandardGenerator g = new StandardGenerator();
            OstrakonId first = g.next();
            for (long bad : new long[] {-1L, -1_000_000L, OstrakonId.MAX_TIMESTAMP_MS + 1, Long.MAX_VALUE}) {
                StandardGenerator.setNowMsForTesting(bad);
                boolean threw = false;
                try { g.next(); } catch (StandardGenerator.ClockRangeError expected) { threw = true; }
                assertTrue(threw, "no ClockRangeError for reading " + bad);
            }
            StandardGenerator.setNowMsForTesting(-5L);
            assertTrue(g.leadMs() == t0 + 5, "leadMs with a pre-1970 reading");
            StandardGenerator.setNowMsForTesting(t0);
            OstrakonId second = g.next();
            assertTrue(second.timestampMs() == t0 && second.compareTo(first) > 0,
                "state changed by a rejected reading");
        } finally {
            StandardGenerator.setNowMsForTesting(Long.MIN_VALUE);
        }
    }

    private static void testStandardMaxTimestampExhaustion() {
        try {
            StandardGenerator.setNowMsForTesting(OstrakonId.MAX_TIMESTAMP_MS);
            StandardGenerator g = new StandardGenerator();
            OstrakonId prev = g.next();
            assertTrue(prev.timestampMs() == OstrakonId.MAX_TIMESTAMP_MS, "not emitted at 2^48-1");
            boolean threw = false;
            for (int i = 0; i < 80_000; i++) {
                try {
                    OstrakonId cur = g.next();
                    assertTrue(cur.compareTo(prev) > 0, "non-monotonic at i=" + i);
                    prev = cur;
                } catch (StandardGenerator.ClockRangeError expected) {
                    threw = true;
                    break;
                }
            }
            assertTrue(threw, "exhaustion at 2^48-1 did not throw ClockRangeError");
        } finally {
            StandardGenerator.setNowMsForTesting(Long.MIN_VALUE);
        }
    }

    private static void testLockingContract() {
        try {
            java.lang.reflect.Method base = StandardGenerator.class.getDeclaredMethod("next");
            assertTrue(!java.lang.reflect.Modifier.isSynchronized(base.getModifiers()),
                "StandardGenerator.next() must NOT be synchronized (cross-language contract)");
            java.lang.reflect.Method wrap = SynchronizedStandardGenerator.class.getDeclaredMethod("next");
            assertTrue(java.lang.reflect.Modifier.isSynchronized(wrap.getModifiers()),
                "SynchronizedStandardGenerator.next() must be synchronized");
            java.lang.reflect.Method hlc = HLCGenerator.class.getDeclaredMethod("next");
            assertTrue(java.lang.reflect.Modifier.isSynchronized(hlc.getModifiers()),
                "HLCGenerator.next() must be synchronized (cross-language contract)");
        } catch (NoSuchMethodException e) {
            throw new AssertionError(e);
        }
    }

    private static void testSynchronizedWrapperConcurrent() {
        final SynchronizedStandardGenerator g = new SynchronizedStandardGenerator();
        final int nThreads = 8;
        final int perThread = 5_000;
        final Set<String> all = java.util.Collections.synchronizedSet(
            new HashSet<>(nThreads * perThread * 2));
        final java.util.concurrent.atomic.AtomicBoolean dup =
            new java.util.concurrent.atomic.AtomicBoolean(false);
        Thread[] workers = new Thread[nThreads];
        for (int t = 0; t < nThreads; t++) {
            workers[t] = new Thread(() -> {
                for (int i = 0; i < perThread; i++) {
                    if (!all.add(Codec.encodeBase64Url(g.next()))) {
                        dup.set(true);
                    }
                }
            });
            workers[t].start();
        }
        for (Thread w : workers) {
            try { w.join(); } catch (InterruptedException e) { throw new RuntimeException(e); }
        }
        assertTrue(!dup.get(), "duplicate ID from shared synchronized generator");
        assertTrue(all.size() == nThreads * perThread, "lost IDs under concurrency");
    }

    private static void testDecoderRejectsShort() {
        try {
            Codec.decodeBase64Url("tooshort");
            throw new AssertionError("expected length rejection");
        } catch (OstrakonId.InvalidEncodingError expected) { }
    }

    private static void testDecoderRejectsBadChar() {
        OstrakonId p = new StandardGenerator().next();
        String s = Codec.encodeBase64Url(p);
        // Substitute a definitely-invalid character
        String bad = "*" + s.substring(1);
        try {
            Codec.decodeBase64Url(bad);
            throw new AssertionError("expected character rejection");
        } catch (OstrakonId.InvalidEncodingError expected) { }
    }

    private static void testDecoderRejectsBadPad() {
        // Construct a valid B64URL string and corrupt the trailing pad bits.
        OstrakonId p = new StandardGenerator().next();
        String s = Codec.encodeBase64Url(p);
        // The last char's low 2 bits MUST be zero. Find a char that has nonzero low 2 bits and
        // substitute it for the last char to force a bad-pad rejection.
        // 'B' = index 1, low 2 bits = 0b01 != 0 -> non-zero pad
        String bad = s.substring(0, 54) + "B";
        try {
            Codec.decodeBase64Url(bad);
            throw new AssertionError("expected pad-bit rejection");
        } catch (OstrakonId.InvalidEncodingError expected) { }
    }

    private static void testTimestampExtraction() {
        long before = System.currentTimeMillis();
        OstrakonId p = new StandardGenerator().next();
        long after = System.currentTimeMillis();
        long ts = p.timestampMs();
        assertTrue(ts >= before && ts <= after, "timestamp out of range: " + ts);
    }

    private static void testCounterExtraction() {
        OstrakonId p = new StandardGenerator().next();
        int c = p.counter();
        assertTrue(c >= 0 && c <= 0xFFFF, "counter out of range: " + c);
    }
}
