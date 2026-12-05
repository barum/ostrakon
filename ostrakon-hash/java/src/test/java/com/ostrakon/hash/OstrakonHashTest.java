// SPDX-License-Identifier: Apache-2.0

package com.ostrakon.hash;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Self-contained test runner. Run via {@code java com.ostrakon.hash.OstrakonHashTest}.
 * Reports pass/fail per test and exits non-zero on any failure.
 */
public class OstrakonHashTest {

    private static int passed = 0;
    private static int failed = 0;

    public static void main(String[] args) {
        run("hash_only_kat_empty",            OstrakonHashTest::testHashOnlyKatEmpty);
        run("generator_roundtrip",            OstrakonHashTest::testGeneratorRoundtrip);
        run("generator_tail_equals_hash_only", OstrakonHashTest::testGeneratorTailEqualsHashOnly);
        run("counter_increments_within_ms",   OstrakonHashTest::testCounterIncrementsWithinMs);
        run("counter_resets_on_new_ms",       OstrakonHashTest::testCounterResetsOnNewMs);
        run("counter_exhaust_borrows_next_ms", OstrakonHashTest::testCounterExhaustBorrows);
        run("never_stall_backward_step",      OstrakonHashTest::testNeverStallBackwardStep);
        run("clock_range_state_unchanged",    OstrakonHashTest::testClockRange);
        run("clock_range_at_max_timestamp",   OstrakonHashTest::testClockRangeAtMax);
        run("lead_ms",                        OstrakonHashTest::testLeadMs);
        run("generator_monotonic_10k",        OstrakonHashTest::testGeneratorMonotonic);
        run("generator_concurrent_uniqueness", OstrakonHashTest::testGeneratorConcurrentUniqueness);
        run("unknown_variant_rejected_binary", OstrakonHashTest::testUnknownVariantRejectedBinary);
        run("unknown_variant_rejected_b64",   OstrakonHashTest::testUnknownVariantRejectedB64);
        run("unknown_variant_rejected_crockford", OstrakonHashTest::testUnknownVariantRejectedCrockford);
        run("hash_at_out_of_range_timestamp", OstrakonHashTest::testHashAtOutOfRangeTimestamp);
        run("hash_at_out_of_range_counter",   OstrakonHashTest::testHashAtOutOfRangeCounter);
        run("hash_at_field_extraction",       OstrakonHashTest::testHashAtFieldExtraction);
        run("base64url_roundtrip_98",         OstrakonHashTest::testB64Roundtrip);
        run("crockford_roundtrip_117",        OstrakonHashTest::testCrockfordRoundtrip);
        run("verify_content",                 OstrakonHashTest::testVerifyContent);
        run("error_classes",                  OstrakonHashTest::testErrorClasses);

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

    private static void assertThrows(Runnable r, String msg) {
        try {
            r.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError(msg);
    }

    private static byte[] content(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    // ---- SHAKE-256 KAT ----

    /** SHAKE-256(""), 64-byte output — canonical Keccak test vector. */
    private static final String SHAKE256_EMPTY_64 =
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f" +
        "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be";

    private static void testHashOnlyKatEmpty() {
        byte[] tail = OstrakonHash.hashOnly(new byte[0]);
        assertTrue(tail.length == 64, "hashOnly digest must be 64 bytes");
        assertTrue(SHAKE256_EMPTY_64.equals(hex(tail)), "SHAKE-256 empty-input KAT mismatch");
    }

    // ---- Generator ----

    private static void testGeneratorRoundtrip() {
        OstrakonHashGenerator g = new OstrakonHashGenerator();
        OstrakonHash h = g.next(content("ostrakon generator roundtrip"));
        assertTrue(h.toBytes().length == 73, "size != 73");
        assertTrue(h.variant() == OstrakonHash.VARIANT, "variant != 0x03");

        String b64 = OstrakonHashCodec.encodeBase64Url(h);
        assertTrue(b64.length() == 98, "b64 length != 98");
        assertTrue(h.equals(OstrakonHashCodec.decodeBase64Url(b64)), "b64 roundtrip mismatch");

        String b32 = OstrakonHashCodec.encodeCrockford(h);
        assertTrue(b32.length() == 117, "crockford length != 117");
        assertTrue(h.equals(OstrakonHashCodec.decodeCrockford(b32)), "crockford roundtrip mismatch");
    }

    private static void testGeneratorTailEqualsHashOnly() {
        byte[] c = content("hashOnly equivalence");
        OstrakonHashGenerator g = new OstrakonHashGenerator();
        OstrakonHash h = g.next(c);
        assertTrue(Arrays.equals(h.tail(), OstrakonHash.hashOnly(c)),
            "generator tail != hashOnly(content)");
        assertTrue(h.verify(c), "generator output must verify against content");
    }

    private static void testCounterIncrementsWithinMs() {
        // Pin last_ts 10 s in the future: the regression clamp keeps ts == last_ts,
        // so successive calls exercise the same-ms counter path deterministically.
        long future = System.currentTimeMillis() + 10_000L;
        OstrakonHashGenerator g = new OstrakonHashGenerator();
        g.setStateForTesting(future, 0);

        byte[] c = content("same-ms counter");
        OstrakonHash h1 = g.next(c);
        OstrakonHash h2 = g.next(c);
        assertTrue(h1.timestampMs() == future, "ts must clamp to last_ts");
        assertTrue(h2.timestampMs() == future, "ts must stay clamped to last_ts");
        assertTrue(h1.counter() == 1, "first same-ms counter != 1, got " + h1.counter());
        assertTrue(h2.counter() == 2, "second same-ms counter != 2, got " + h2.counter());
    }

    private static void testCounterResetsOnNewMs() {
        OstrakonHashGenerator g = new OstrakonHashGenerator();
        g.setStateForTesting(1_700_000_000_000L, 1234);   // far in the past
        OstrakonHash h = g.next(content("new ms resets counter"));
        assertTrue(h.timestampMs() > 1_700_000_000_000L, "ts must advance past stale last_ts");
        assertTrue(h.counter() == 0, "counter must reset to 0 on new ms, got " + h.counter());
    }

    // ---- Never stall (TESS-00054, THASH-00016) ----

    private static final long T = 1_750_000_000_000L;

    /** A test clock that counts its reads. */
    private static final class TestClock implements java.util.function.LongSupplier {
        volatile long value;
        int reads;
        TestClock(long v) { value = v; }
        @Override public long getAsLong() { reads++; return value; }
    }

    private static void withClock(TestClock clk, Runnable r) {
        OstrakonHashGenerator.setClockForTesting(clk);
        try {
            r.run();
        } finally {
            OstrakonHashGenerator.setClockForTesting(null);
        }
    }

    private static void assertClockRange(Runnable r, String msg) {
        try {
            r.run();
        } catch (OstrakonHashGenerator.ClockRangeException expected) {
            return;
        }
        throw new AssertionError(msg);
    }

    private static void testCounterExhaustBorrows() {
        TestClock clk = new TestClock(T);
        withClock(clk, () -> {
            OstrakonHashGenerator g = new OstrakonHashGenerator();
            g.setStateForTesting(T, OstrakonHashGenerator.MAX_COUNTER);
            OstrakonHash h = g.next(content("counter exhaust"));
            assertTrue(h.timestampMs() == T + 1, "exhaustion must borrow last_ts + 1");
            assertTrue(h.counter() == 0, "counter must reset to 0 on the borrowed ms");
            assertTrue(clk.reads == 1, "exhaustion must read the clock once, got " + clk.reads);
            OstrakonHash h2 = g.next(content("counter exhaust"));
            assertTrue(h2.timestampMs() == T + 1 && h2.counter() == 1,
                "after a borrow the generator stays on the borrowed ms");
        });
    }

    private static void testNeverStallBackwardStep() {
        TestClock clk = new TestClock(T - 10_000L);
        withClock(clk, () -> {
            OstrakonHashGenerator g = new OstrakonHashGenerator();
            g.setStateForTesting(T, OstrakonHashGenerator.MAX_COUNTER);
            byte[] c = content("backward step");
            OstrakonHash prev = null;
            for (int i = 0; i < 3 * 65536; i++) {
                OstrakonHash cur = g.next(c);
                if (prev != null) {
                    assertTrue(prev.compareTo(cur) < 0, "not strictly increasing at i=" + i);
                }
                prev = cur;
            }
            assertTrue(prev.timestampMs() == T + 3, "3 x 65536 calls must end on T + 3");
            assertTrue(clk.reads == 3 * 65536, "one clock read per call");
        });
    }

    private static void testClockRange() {
        TestClock clk = new TestClock(T);
        withClock(clk, () -> {
            OstrakonHashGenerator g = new OstrakonHashGenerator();
            g.setStateForTesting(T, 5);
            byte[] c = content("clock range");
            for (long bad : new long[] {-1L, Long.MIN_VALUE, OstrakonHashGenerator.MAX_TIMESTAMP_MS + 1}) {
                clk.value = bad;
                assertClockRange(() -> g.next(c), "reading " + bad + " must throw ClockRangeException");
            }
            clk.value = T;
            OstrakonHash h = g.next(c);
            assertTrue(h.timestampMs() == T && h.counter() == 6,
                "state must be unchanged after ClockRangeException");
        });
    }

    private static void testClockRangeAtMax() {
        long max = OstrakonHashGenerator.MAX_TIMESTAMP_MS;
        TestClock clk = new TestClock(max);
        withClock(clk, () -> {
            OstrakonHashGenerator g = new OstrakonHashGenerator();
            g.setStateForTesting(max, OstrakonHashGenerator.MAX_COUNTER - 1);
            OstrakonHash h = g.next(content("max"));
            assertTrue(h.timestampMs() == max && h.counter() == OstrakonHashGenerator.MAX_COUNTER,
                "2^48 - 1 edge: last counter value");
            assertClockRange(() -> g.next(content("max")),
                "exhaustion at 2^48 - 1 must throw ClockRangeException");
            assertTrue(!IllegalArgumentException.class.isInstance(
                    new OstrakonHashGenerator.ClockRangeException("x")),
                "ClockRangeException must not be an IllegalArgumentException");
        });
    }

    private static void testLeadMs() {
        TestClock clk = new TestClock(T);
        withClock(clk, () -> {
            OstrakonHashGenerator g = new OstrakonHashGenerator();
            assertTrue(g.leadMs() == 0, "fresh generator: leadMs 0");
            g.setStateForTesting(T, OstrakonHashGenerator.MAX_COUNTER);
            g.next(content("lead"));
            assertTrue(g.leadMs() == 1, "after a borrow: leadMs 1");
            clk.value = T - 500;
            assertTrue(g.leadMs() == 501, "after a backward step: leadMs 501");
            clk.value = -1;
            assertTrue(g.leadMs() == T + 2, "pre-1970 clock: leadMs last_ts + 1");
        });
    }

    private static void testGeneratorMonotonic() {
        OstrakonHashGenerator g = new OstrakonHashGenerator();
        byte[] c = content("monotonicity");
        OstrakonHash prev = g.next(c);
        for (int i = 0; i < 10_000; i++) {
            OstrakonHash cur = g.next(c);
            assertTrue(prev.compareTo(cur) < 0, "sequence not strictly increasing at i=" + i);
            prev = cur;
        }
    }

    private static void testGeneratorConcurrentUniqueness() {
        final OstrakonHashGenerator g = new OstrakonHashGenerator();
        final int threads = 4;
        final int perThread = 5_000;
        final String[][] out = new String[threads][perThread];
        Thread[] ts = new Thread[threads];
        for (int t = 0; t < threads; t++) {
            final int ti = t;
            ts[t] = new Thread(() -> {
                byte[] c = content("concurrent");
                for (int i = 0; i < perThread; i++) {
                    out[ti][i] = OstrakonHashCodec.encodeBase64Url(g.next(c));
                }
            });
            ts[t].start();
        }
        for (Thread th : ts) {
            try {
                th.join();
            } catch (InterruptedException e) {
                throw new AssertionError("interrupted");
            }
        }
        Set<String> all = new HashSet<>(threads * perThread * 2);
        for (String[] lane : out) {
            for (String s : lane) {
                assertTrue(all.add(s), "duplicate OstrakonHash under concurrency: " + s);
            }
        }
        assertTrue(all.size() == threads * perThread, "lost IDs under concurrency");
    }

    // ---- Variant rejection (binary + both text forms; TP-028 contract) ----

    /** Valid 73-byte buffer except for a non-0x03 variant byte. */
    private static byte[] rawWithVariant(byte variant) {
        byte[] raw = OstrakonHash.hashAt(content("variant rejection"), 1_750_000_000_000L, 7).toBytes();
        raw[6] = variant;
        return raw;
    }

    private static final byte[] BAD_VARIANTS = {
        (byte)0x00,                 // permanently reserved
        (byte)0x01, (byte)0x02,     // OstrakonID Standard / HLC — must be rejected here
        (byte)0x04,                 // OstrakonSeal — must be rejected here
        (byte)0x05, (byte)0x7F,     // reserved-future
        (byte)0xFF,                 // permanently reserved
    };

    private static void testUnknownVariantRejectedBinary() {
        for (byte v : BAD_VARIANTS) {
            final byte[] raw = rawWithVariant(v);
            assertThrows(() -> new OstrakonHash(raw),
                String.format("variant 0x%02X must be rejected (binary)", v));
        }
    }

    private static void testUnknownVariantRejectedB64() {
        for (byte v : BAD_VARIANTS) {
            final String s = OstrakonHashCodec.encodeBase64Url(rawWithVariant(v));
            assertThrows(() -> OstrakonHashCodec.decodeBase64Url(s),
                String.format("variant 0x%02X must be rejected at Base64URL decode", v));
        }
    }

    private static void testUnknownVariantRejectedCrockford() {
        for (byte v : BAD_VARIANTS) {
            final String s = OstrakonHashCodec.encodeCrockford(rawWithVariant(v));
            assertThrows(() -> OstrakonHashCodec.decodeCrockford(s),
                String.format("variant 0x%02X must be rejected at Crockford decode", v));
        }
    }

    // ---- hashAt range validation (TP-036 parity) ----

    private static void testHashAtOutOfRangeTimestamp() {
        final byte[] c = content("range");
        assertThrows(() -> OstrakonHash.hashAt(c, 1L << 48, 0),
            "timestamp 2^48 must raise, not mask");
        assertThrows(() -> OstrakonHash.hashAt(c, -1L, 0),
            "negative timestamp must raise");
        // Boundary: max 48-bit timestamp is valid.
        OstrakonHash h = OstrakonHash.hashAt(c, (1L << 48) - 1, 0);
        assertTrue(h.timestampMs() == (1L << 48) - 1, "max 48-bit timestamp must round-trip");
    }

    private static void testHashAtOutOfRangeCounter() {
        final byte[] c = content("range");
        assertThrows(() -> OstrakonHash.hashAt(c, 1_750_000_000_000L, 0x10000),
            "counter 0x10000 must raise");
        assertThrows(() -> OstrakonHash.hashAt(c, 1_750_000_000_000L, -1),
            "negative counter must raise");
        OstrakonHash h = OstrakonHash.hashAt(c, 1_750_000_000_000L, 0xFFFF);
        assertTrue(h.counter() == 0xFFFF, "max counter must round-trip");
    }

    private static void testHashAtFieldExtraction() {
        byte[] c = content("field extraction");
        OstrakonHash h = OstrakonHash.hashAt(c, 1_751_234_567_890L, 0xBEEF);
        assertTrue(h.timestampMs() == 1_751_234_567_890L, "timestamp extraction mismatch");
        assertTrue(h.counter() == 0xBEEF, "counter extraction mismatch");
        assertTrue(h.variant() == OstrakonHash.VARIANT, "variant mismatch");
        assertTrue(Arrays.equals(h.tail(), OstrakonHash.hashOnly(c)), "tail mismatch");
    }

    // ---- Codec round-trips ----

    private static void testB64Roundtrip() {
        OstrakonHash h = OstrakonHash.hashAt(content("b64"), 1_750_000_000_000L, 42);
        String s = OstrakonHashCodec.encodeBase64Url(h);
        assertTrue(s.length() == 98, "b64 length != 98");
        assertTrue(h.equals(OstrakonHashCodec.decodeBase64Url(s)), "b64 roundtrip mismatch");
    }

    private static void testCrockfordRoundtrip() {
        OstrakonHash h = OstrakonHash.hashAt(content("b32"), 1_750_000_000_000L, 42);
        String s = OstrakonHashCodec.encodeCrockford(h);
        assertTrue(s.length() == 117, "crockford length != 117");
        assertTrue(h.equals(OstrakonHashCodec.decodeCrockford(s)), "crockford roundtrip mismatch");
        assertTrue(h.equals(OstrakonHashCodec.decodeCrockford(s.toLowerCase())),
            "crockford decode must be case-insensitive");
    }

    // ---- Error classes (TESS-00068) ----

    private static void assertThrowsExactly(Runnable r, Class<? extends Throwable> want, String msg) {
        try {
            r.run();
        } catch (Throwable t) {
            if (t.getClass() == want) return;
            throw new AssertionError(msg + ": got " + t.getClass().getName());
        }
        throw new AssertionError(msg + ": nothing thrown");
    }

    private static void testErrorClasses() {
        final byte[] c = content("classes");
        final byte[] wrongVariant = rawWithVariant((byte) 0x01);
        assertThrowsExactly(() -> new OstrakonHash(wrongVariant),
            OstrakonHash.UnknownVariantError.class, "binary wrong variant");
        assertThrowsExactly(() -> OstrakonHashCodec.decodeBase64Url(OstrakonHashCodec.encodeBase64Url(wrongVariant)),
            OstrakonHash.UnknownVariantError.class, "Base64URL wrong variant");
        assertThrowsExactly(() -> new OstrakonHash(new byte[72]),
            OstrakonHash.InvalidEncodingError.class, "72 bytes");
        assertThrowsExactly(() -> OstrakonHashCodec.decodeBase64Url("A".repeat(97)),
            OstrakonHash.InvalidEncodingError.class, "Base64URL 97 chars");
        assertThrowsExactly(() -> OstrakonHashCodec.decodeBase64Url("!".repeat(98)),
            OstrakonHash.InvalidEncodingError.class, "Base64URL bad character");
        assertThrowsExactly(() -> OstrakonHashCodec.decodeCrockford("U".repeat(117)),
            OstrakonHash.InvalidEncodingError.class, "Crockford bad character");
        // A range error is a plain IllegalArgumentException, never an
        // OstrakonHashError (Python raises ValueError there).
        assertThrowsExactly(() -> OstrakonHash.hashAt(c, 1L << 48, 0),
            IllegalArgumentException.class, "hashAt timestamp 2^48");
        assertThrowsExactly(() -> OstrakonHash.hashAt(c, 0L, 0x10000),
            IllegalArgumentException.class, "hashAt counter 0x10000");
    }

    private static void testVerifyContent() {
        byte[] c = content("verify me");
        OstrakonHash h = OstrakonHash.hashAt(c, 1_750_000_000_000L, 0);
        assertTrue(h.verify(c), "verify(content) must be true");
        assertTrue(!h.verify(content("verify me NOT")), "verify(other) must be false");
    }
}
