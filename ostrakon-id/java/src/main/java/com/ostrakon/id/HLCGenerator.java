// SPDX-License-Identifier: Apache-2.0

package com.ostrakon.id;

import java.security.SecureRandom;

/**
 * Generator for HLC OstrakonIDs (variant 0x02). Maintains a hybrid logical clock
 * that combines wall time with a logical counter and absorbs peer observations.
 *
 * <p>Always serialized: HLC's read-modify-write of (l, c) requires it. Methods
 * synchronize on {@code this}.
 *
 * <p>The drift bound defaults to the normative 60,000 ms — observations more
 * than {@code maxDriftMs} ahead of the local physical clock are rejected via
 * {@link HLCDriftError}, never clamped. A caller MAY configure a STRICTER
 * (smaller) bound; attempting to configure a bound larger than the normative
 * 60,000 ms is an {@link IllegalArgumentException} (relaxing the bound would
 * defeat the monotonicity guarantee).
 */
public class HLCGenerator {
    /**
     * Normative drift bound (spec: {@code HLC_MAX_DRIFT_MS}). This is both the
     * default and the maximum permitted value for {@code maxDriftMs}.
     */
    public static final long HLC_MAX_DRIFT_MS = 60_000L;

    /** Alias of {@link #HLC_MAX_DRIFT_MS}, kept for existing callers. */
    public static final long DEFAULT_MAX_DRIFT_MS = HLC_MAX_DRIFT_MS;

    /**
     * Test-only clock override. Long.MIN_VALUE means "use real clock".
     * Package-private (TESS-00062): it is not part of the public API. The unit
     * tests share this package; the conformance runner reaches the setter
     * reflectively to drive HLC drift and overflow records deterministically.
     */
    private static volatile long nowMsOverride = Long.MIN_VALUE;

    static void setNowMsForTesting(long valueMs) {
        nowMsOverride = valueMs;
    }

    private static long currentMillis() {
        long o = nowMsOverride;
        return o != Long.MIN_VALUE ? o : System.currentTimeMillis();
    }

    private final SecureRandom rng;
    private final long maxDriftMs;
    private long l = 0L;   // logical time, ms-grained
    private int  c = 0;    // 16-bit logical counter

    /** HLC generator with the normative 60,000 ms drift bound. */
    public HLCGenerator() {
        this(DEFAULT_MAX_DRIFT_MS);
    }

    /**
     * @param maxDriftMs drift bound in milliseconds. {@code 0} means the
     *        normative default {@link #HLC_MAX_DRIFT_MS}, as in the spec and the
     *        C reference (TID-00033). Values in {@code [1, HLC_MAX_DRIFT_MS]}
     *        tighten the bound locally; negative values and values above the
     *        normative 60,000 ms are rejected with
     *        {@link IllegalArgumentException}.
     *
     * <p>The random tail always comes from the OS CSPRNG of a pinned JDK
     * provider ({@code StandardGenerator.osRandom()}, TID-00038); there is deliberately no constructor taking a caller's
     * {@code SecureRandom}, which could be seeded into a deterministic stream.
     */
    public HLCGenerator(long maxDriftMs) {
        if (maxDriftMs == 0) {
            maxDriftMs = HLC_MAX_DRIFT_MS;
        }
        if (maxDriftMs < 1 || maxDriftMs > DEFAULT_MAX_DRIFT_MS) {
            throw new IllegalArgumentException(
                "maxDriftMs must be 0 (default) or in [1, " + DEFAULT_MAX_DRIFT_MS + "] ms: the "
                + "normative HLC drift bound may be tightened locally but never relaxed (got "
                + maxDriftMs + ")");
        }
        this.rng = StandardGenerator.osRandom();
        this.maxDriftMs = maxDriftMs;
    }

    /**
     * Test-only: force internal (l, c) state. Package-private (TESS-00070):
     * not part of the public API; the conformance runner reaches it
     * reflectively, like {@link #setNowMsForTesting}.
     */
    synchronized void setStateForTesting(long lNew, int cNew) {
        this.l = lNew;
        this.c = cNew;
    }

    /** Generate a new HLC OstrakonID without peer observation. */
    public synchronized OstrakonId next() {
        return generate(null);
    }

    /** Generate a new HLC OstrakonID after observing a peer's raw HLC value. */
    public synchronized OstrakonId nextObserving(long peerL, int peerC) {
        return generate(new long[] { peerL, peerC });
    }

    /**
     * Generate a new HLC OstrakonID after observing a received, decoded
     * OstrakonID. The {@link OstrakonId} type guarantees the observation already
     * passed length (41 bytes) and variant-byte validation at decode time.
     * The observation must be an HLC ID (variant 0x02): a Standard ID's
     * counter is not an HLC counter, so it is rejected, matching the Python
     * reference's {@code new(observe=...)} (TID-00032). Only the timestamp
     * and counter fields are merged.
     *
     * @throws IllegalArgumentException if {@code peer} is null, or
     *         {@link OstrakonId.UnknownVariantError} (a subclass) if it is not
     *         an HLC ID; the generator state is unchanged.
     * @throws HLCDriftError if the observed HLC is more than {@code maxDriftMs}
     *         ahead of the local physical clock.
     */
    public synchronized OstrakonId nextObserving(OstrakonId peer) {
        if (peer == null) {
            throw new IllegalArgumentException("observed OstrakonId must not be null");
        }
        if (peer.variant() != OstrakonId.VARIANT_HLC) {
            throw new OstrakonId.UnknownVariantError(
                "observed OstrakonId must carry the HLC variant 0x02, got 0x"
                + String.format("%02X", peer.variant() & 0xFF));
        }
        return generate(new long[] { peer.timestampMs(), peer.counter() });
    }

    /** Snapshot the current (l, c) for transmission to peers. */
    public synchronized long[] currentHLC() {
        return new long[] { l, c };
    }

    private OstrakonId generate(long[] observe) {
        byte[] rnd = new byte[32];
        rng.nextBytes(rnd);

        long pt = currentMillis();
        long lOld = l;
        int  cOld = c;

        long lNew;
        int  cNew;

        if (observe != null) {
            long lMsg = observe[0];
            int  cMsg = (int)(observe[1] & 0xFFFFL);
            if (lMsg > pt && (lMsg - pt) > maxDriftMs) {
                throw new HLCDriftError(
                    "observed HLC " + (lMsg - pt) + " ms ahead of physical clock "
                    + "(drift bound " + maxDriftMs + " ms)");
            }
            lNew = Math.max(Math.max(lOld, lMsg), pt);
            if (lNew == lOld && lNew == lMsg) {
                cNew = Math.max(cOld, cMsg) + 1;
            } else if (lNew == lOld) {
                cNew = cOld + 1;
            } else if (lNew == lMsg) {
                cNew = cMsg + 1;
            } else {
                cNew = 0;
            }
        } else {
            lNew = Math.max(lOld, pt);
            cNew = (lNew == lOld) ? (cOld + 1) : 0;
        }

        if (cNew > 0xFFFF) {
            lNew += 1;
            cNew = 0;
        }

        l = lNew;
        c = cNew;

        byte[] out = new byte[OstrakonId.SIZE_BYTES];
        out[0] = (byte)((lNew >>> 40) & 0xFF);
        out[1] = (byte)((lNew >>> 32) & 0xFF);
        out[2] = (byte)((lNew >>> 24) & 0xFF);
        out[3] = (byte)((lNew >>> 16) & 0xFF);
        out[4] = (byte)((lNew >>>  8) & 0xFF);
        out[5] = (byte)( lNew         & 0xFF);
        out[6] = OstrakonId.VARIANT_HLC;
        out[7] = (byte)((cNew >>> 8) & 0xFF);
        out[8] = (byte)( cNew        & 0xFF);
        System.arraycopy(rnd, 0, out, 9, 32);

        return new OstrakonId(out);
    }

    /**
     * Thrown when an observed peer HLC exceeds the drift bound. Name aligns
     * with the cross-language taxonomy (Python {@code HLCDriftError}, Go
     * {@code ErrHLCDrift}); formerly {@code DriftExceededException}.
     */
    public static final class HLCDriftError extends RuntimeException {
        public HLCDriftError(String msg) { super(msg); }
    }
}
