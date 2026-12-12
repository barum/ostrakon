// SPDX-License-Identifier: Apache-2.0

package com.ostrakon.id;

import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;

/**
 * Generator for Standard OstrakonIDs (variant 0x01). Wall-clock time source.
 *
 * <p><b>Thread-safety: NOT internally locked.</b> This matches the documented
 * cross-language contract ("StandardGenerator is not internally locked —
 * one-per-thread, or caller wraps it"). Use one generator per thread, guard
 * calls with external synchronization, or use
 * {@link SynchronizedStandardGenerator} for a drop-in internally-synchronized
 * convenience wrapper. Sharing a plain {@code StandardGenerator} across
 * threads without synchronization may corrupt the (lastTs, counter) state and
 * break per-generator monotonicity; it never weakens the 256-bit random tail
 * ({@link SecureRandom} is itself thread-safe).
 *
 * <p>Behavior matches the reference algorithm in the spec. The generator
 * never stalls (TESS-00054, whitepaper sec03 "Clock rules"; TID-00034):
 * <ul>
 *   <li>The clock is read exactly once per call.
 *   <li>A reading at or behind last_ts stays on last_ts (timestamps never
 *       move backward); the counter steps by a random amount in [1, 16].
 *   <li>Counter exhaustion emits at last_ts + 1 with a fresh random counter
 *       offset, without consulting the clock — no spin, no wait.
 *       {@link #leadMs()} reports how far the generator runs ahead.
 *   <li>A reading outside [0, {@link OstrakonId#MAX_TIMESTAMP_MS}], or
 *       exhaustion at that maximum, throws {@link ClockRangeError} with the
 *       generator state unchanged.
 * </ul>
 */
public class StandardGenerator {

    /**
     * Test-only clock override. {@code Long.MIN_VALUE} means "use real clock".
     * Mirrors the C reference's {@code ostrakon_id_set_now_ms_for_testing()} and
     * the override in {@link HLCGenerator}. Package-private (TESS-00062): only
     * the unit tests in this package can set it; it is not public API.
     */
    private static volatile long nowMsOverride = Long.MIN_VALUE;

    /**
     * Test-only clock function (TID-00034), so tests can count clock reads
     * and drive step-backs. {@code null} means "not set". Takes precedence
     * over {@link #nowMsOverride}. Package-private like the fixed override.
     */
    private static volatile java.util.function.LongSupplier clockOverride = null;

    static void setNowMsForTesting(long valueMs) {
        nowMsOverride = valueMs;
    }

    static void setClockForTesting(java.util.function.LongSupplier clock) {
        clockOverride = clock;
    }

    private static long currentMillis() {
        java.util.function.LongSupplier c = clockOverride;
        if (c != null) return c.getAsLong();
        long o = nowMsOverride;
        return o != Long.MIN_VALUE ? o : System.currentTimeMillis();
    }

    private final SecureRandom rng;
    private long lastTs = 0L;
    private int  counter = 0;        // 16-bit unsigned, held in an int

    /**
     * The random tail always comes from the OS CSPRNG of a pinned JDK
     * provider ({@link #osRandom()}, TID-00038). There is deliberately no constructor taking a caller's
     * {@code SecureRandom} (TID-00033): such an instance can be seeded into a
     * deterministic stream, which the CSPRNG invariant forbids.
     */
    public StandardGenerator() {
        this.rng = osRandom();
    }

    // ---- OS CSPRNG (TID-00038) ----------------------------------------------
    //
    // The tail is requested from a named JDK provider object, never by
    // algorithm name alone and never through `new SecureRandom()`: a provider
    // registered ahead of the JDK ones would otherwise silently supply the
    // bytes. The provider object is checked to be the JDK's own class in its
    // JDK module, so a third-party provider that merely registers under the
    // name "SUN" is refused. Missing or substituted providers fail closed
    // with IllegalStateException and no generator is built (umbrella security
    // invariant 1). Same rule as the OstrakonSeal Java port (TSEAL-00079).

    private static Provider jdkProvider(String name, String className, String module) {
        Provider p = Security.getProvider(name);
        if (p == null || !p.getClass().getName().equals(className)
                || p.getClass().getModule() == null
                || !module.equals(p.getClass().getModule().getName())) {
            throw new IllegalStateException("JDK provider " + name + " (" + className
                + ") is missing or is not the JDK's own class; refusing to use another provider for the random tail");
        }
        return p;
    }

    /**
     * The OS CSPRNG: {@code NativePRNGNonBlocking} from SUN on Unix-like
     * systems ({@code /dev/urandom} XORed with an OS-seeded SHA1PRNG stream
     * inside the JDK), or {@code Windows-PRNG} from SunMSCAPI
     * ({@code BCryptGenRandom}) on Windows. No userspace-PRNG fallback.
     * Shared with {@link HLCGenerator}.
     *
     * @throws IllegalStateException if neither OS source is available
     */
    static SecureRandom osRandom() {
        try {
            return SecureRandom.getInstance("NativePRNGNonBlocking",
                jdkProvider("SUN", "sun.security.provider.Sun", "java.base"));
        } catch (NoSuchAlgorithmException e) {
            // Not a Unix-like platform; try the Windows OS source.
        }
        try {
            Provider ms = jdkProvider("SunMSCAPI", "sun.security.mscapi.SunMSCAPI", "jdk.crypto.mscapi");
            return SecureRandom.getInstance("Windows-PRNG", ms);
        } catch (NoSuchAlgorithmException | IllegalStateException e) {
            throw new IllegalStateException(
                "no OS CSPRNG available (NativePRNGNonBlocking / Windows-PRNG)", e);
        }
    }

    /**
     * @deprecated {@code StandardGenerator} is now unsynchronized by default,
     * matching the cross-language locking contract; this method returns
     * {@code this}. For an internally locked generator, construct a
     * {@link SynchronizedStandardGenerator} instead.
     */
    @Deprecated
    public StandardGenerator unsynchronized() {
        return this;
    }

    /**
     * Generates the next Standard OstrakonID. <b>Not synchronized</b> — see the
     * class javadoc for the thread-safety contract.
     *
     * @throws ClockRangeError if the clock reading is outside
     *         [0, {@link OstrakonId#MAX_TIMESTAMP_MS}] (for example a pre-1970
     *         clock) or the counter is exhausted at that maximum; the
     *         generator state is left unchanged.
     */
    public OstrakonId next() {
        // rnd[0]: counter step; rnd[1]: counter offset for a new millisecond
        // or an exhaustion; rnd[2..33]: the 256-bit tail.
        byte[] rnd = new byte[34];
        rng.nextBytes(rnd);

        long now = currentMillis();   // read once per call
        if (now < 0 || now > OstrakonId.MAX_TIMESTAMP_MS) {
            throw new ClockRangeError("clock reading " + now
                + " ms outside [0, " + OstrakonId.MAX_TIMESTAMP_MS + "]");
        }

        long ts;
        int newCounter;
        if (now > lastTs) {
            ts = now;
            newCounter = rnd[1] & 0xFF;       // randomized initial offset
        } else {
            // Same ms, or the clock is behind lastTs: stay on lastTs.
            ts = lastTs;
            newCounter = counter + 1 + (rnd[0] & 0x0F);
            if (newCounter > 0xFFFF) {
                // Counter exhausted: borrow the next millisecond instead of
                // waiting for the clock.
                if (lastTs >= OstrakonId.MAX_TIMESTAMP_MS) {
                    throw new ClockRangeError(
                        "counter exhausted at the maximum 48-bit timestamp");
                }
                ts = lastTs + 1;
                newCounter = rnd[1] & 0xFF;
            }
        }

        lastTs = ts;
        counter = newCounter;

        byte[] out = new byte[OstrakonId.SIZE_BYTES];
        // 48-bit big-endian timestamp at offsets 0..5
        out[0] = (byte)((ts >>> 40) & 0xFF);
        out[1] = (byte)((ts >>> 32) & 0xFF);
        out[2] = (byte)((ts >>> 24) & 0xFF);
        out[3] = (byte)((ts >>> 16) & 0xFF);
        out[4] = (byte)((ts >>>  8) & 0xFF);
        out[5] = (byte)( ts         & 0xFF);
        // variant
        out[6] = OstrakonId.VARIANT_STANDARD;
        // 16-bit counter at offsets 7..8
        out[7] = (byte)((newCounter >>> 8) & 0xFF);
        out[8] = (byte)( newCounter        & 0xFF);
        // 32 bytes of random tail at offsets 9..40
        System.arraycopy(rnd, 2, out, 9, 32);

        return new OstrakonId(out);
    }

    /**
     * Milliseconds by which the last emitted timestamp is ahead of the clock
     * now: {@code max(0, lastTs - now)}, saturating at {@code Long.MAX_VALUE}.
     * Non-zero after a backward clock step or sustained counter exhaustion;
     * callers may alarm on it.
     */
    public long leadMs() {
        long now = currentMillis();
        if (now >= lastTs) return 0L;
        long lead = lastTs - now;
        return lead < 0 ? Long.MAX_VALUE : lead;   // overflow for huge negative now
    }

    /**
     * The clock reading is outside [0, {@link OstrakonId#MAX_TIMESTAMP_MS}],
     * or the counter is exhausted at that maximum (TESS-00054; Python
     * {@code ClockRangeError}, Go {@code ErrClockRange}). Like
     * {@link HLCGenerator.HLCDriftError} it extends {@link RuntimeException},
     * not {@link OstrakonId.OstrakonIdError}: a clock fault is not a bad
     * argument.
     */
    public static final class ClockRangeError extends RuntimeException {
        public ClockRangeError(String msg) { super(msg); }
    }
}
