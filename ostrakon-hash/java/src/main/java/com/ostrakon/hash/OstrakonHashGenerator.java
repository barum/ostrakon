// SPDX-License-Identifier: Apache-2.0

package com.ostrakon.hash;

import com.ostrakon.common.Keccak;

import java.util.function.LongSupplier;

/**
 * Generator for OstrakonHash identifiers (variant 0x03). Wall-clock time source.
 *
 * <p>Never blocks (TESS-00054, whitepaper sec03 "Counter", THASH-00016); the
 * same algorithm as the Python reference, Go, Rust and C:
 * <ul>
 *   <li>State is a (last_ts, counter) pair; the 2-byte counter increments
 *       deterministically — no randomness is involved.
 *   <li>One clock read per call. A reading later than last_ts is used with
 *       counter 0; a reading at or behind last_ts (same ms, or a backward
 *       clock step) stays on last_ts and increments the counter.
 *   <li>Counter exhaustion (more than 65,536 hashes on one ms) borrows
 *       {@code last_ts + 1} with counter 0 — no spin, no second clock read.
 *   <li>A reading outside {@code [0, 2^48 - 1]} (e.g. a pre-1970 clock), or
 *       exhaustion at {@code 2^48 - 1}, throws {@link ClockRangeException}
 *       and leaves the state unchanged.
 *   <li>{@link #leadMs()} reports {@code max(0, last_ts - now)} so callers can
 *       alarm on a clock that stepped back or on sustained exhaustion.
 * </ul>
 *
 * <p>Thread safety: this class IS internally synchronized, per the
 * cross-language contract ("internally locked where the language has
 * shared-memory threading"). The SHAKE-256 digest is computed outside the
 * lock; only the (last_ts, counter) read-modify-write is serialized.
 */
public class OstrakonHashGenerator {

    /** Maximum 16-bit counter value (inclusive). */
    public static final int MAX_COUNTER = 0xFFFF;

    /** Maximum 48-bit timestamp in ms (inclusive). */
    public static final long MAX_TIMESTAMP_MS = (1L << 48) - 1;

    /**
     * The generator's clock reading is outside {@code [0, 2^48 - 1]}, or the
     * counter is exhausted at the maximum timestamp. The generator state is
     * left unchanged. Mirrors Python {@code ClockRangeError}, Go
     * {@code ErrClockRange}, Rust {@code OstrakonHashError::ClockRange} and C
     * {@code OSTRAKON_HASH_E_CLOCK_RANGE}. Distinct from the
     * {@link IllegalArgumentException} that {@code hashAt} and the decoders
     * throw.
     */
    public static final class ClockRangeException extends IllegalStateException {
        private static final long serialVersionUID = 1L;

        ClockRangeException(String msg) {
            super(msg);
        }
    }

    /**
     * Test-only clock (TESS-00062, THASH-00016). {@code null} means the wall
     * clock. Package-private: only the unit tests in this package can set it;
     * it is not public API. Read once per call through the volatile field.
     */
    private static volatile LongSupplier clockOverride = null;

    static void setClockForTesting(LongSupplier clock) {
        clockOverride = clock;
    }

    private static long nowMs() {
        LongSupplier c = clockOverride;
        return c != null ? c.getAsLong() : System.currentTimeMillis();
    }

    private long lastTs  = 0L;
    private int  counter = 0;        // 16-bit unsigned, held in an int

    /**
     * Returns an OstrakonHash over the given content using the live clock.
     *
     * @throws ClockRangeException the clock reading is outside
     *     {@code [0, 2^48 - 1]}, or the counter is exhausted at
     *     {@code 2^48 - 1}; the generator state is unchanged.
     */
    public OstrakonHash next(byte[] content) {
        byte[] tail = Keccak.shake256(content, OstrakonHash.TAIL_BYTES);

        long ts;
        int  ctr;
        synchronized (this) {
            long now = nowMs();
            if (now < 0 || now > MAX_TIMESTAMP_MS) {
                throw new ClockRangeException(
                    "clock reading " + now + " ms outside [0, 2^48 - 1]");
            }
            if (now > lastTs) {
                ts = now;
                ctr = 0;
            } else {
                ts = lastTs;              // same ms or backward step: stay
                ctr = counter + 1;
                if (ctr > MAX_COUNTER) {
                    if (lastTs >= MAX_TIMESTAMP_MS) {
                        throw new ClockRangeException(
                            "counter exhausted at the maximum 48-bit timestamp");
                    }
                    ts = lastTs + 1;      // borrow the next ms; never spin
                    ctr = 0;
                }
            }
            lastTs = ts;
            counter = ctr;
        }

        byte[] out = new byte[OstrakonHash.SIZE_BYTES];
        out[0] = (byte)((ts >>> 40) & 0xFF);
        out[1] = (byte)((ts >>> 32) & 0xFF);
        out[2] = (byte)((ts >>> 24) & 0xFF);
        out[3] = (byte)((ts >>> 16) & 0xFF);
        out[4] = (byte)((ts >>>  8) & 0xFF);
        out[5] = (byte)( ts         & 0xFF);
        out[6] = OstrakonHash.VARIANT;
        out[7] = (byte)((ctr >>> 8) & 0xFF);
        out[8] = (byte)( ctr        & 0xFF);
        System.arraycopy(tail, 0, out, OstrakonHash.TAIL_OFFSET, OstrakonHash.TAIL_BYTES);
        return new OstrakonHash(out);
    }

    /**
     * Milliseconds by which last_ts is ahead of the clock now:
     * {@code max(0, last_ts - now)}. Non-zero after a backward clock step or
     * sustained counter exhaustion; callers may alarm on it. Reads the clock
     * once. Saturates at {@link Long#MAX_VALUE}.
     */
    public long leadMs() {
        long now = nowMs();
        long last;
        synchronized (this) {
            last = lastTs;
        }
        if (now >= last) {
            return 0L;
        }
        long d = last - now;
        return d < 0 ? Long.MAX_VALUE : d;   // overflow only for absurd clocks
    }

    /**
     * Forces the generator's internal state. Test hook; mirrors Go
     * {@code setStateForTesting} / Rust {@code set_state_for_testing}.
     * Package-private (TESS-00070): not part of the public API; only this
     * package's unit tests call it.
     */
    synchronized void setStateForTesting(long ts, int counter) {
        if (counter < 0 || counter > MAX_COUNTER) {
            throw new IllegalArgumentException("counter out of range [0, 65535]");
        }
        this.lastTs  = ts;
        this.counter = counter;
    }
}
