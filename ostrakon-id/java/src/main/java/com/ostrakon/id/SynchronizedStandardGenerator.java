// SPDX-License-Identifier: Apache-2.0

package com.ostrakon.id;

/**
 * Internally synchronized convenience wrapper around {@link StandardGenerator}.
 *
 * <p>The base {@link StandardGenerator} is deliberately <b>not</b> internally
 * locked (cross-language contract: one generator per thread, or the caller
 * wraps it). This class is the explicit "caller wraps it" affordance: every
 * {@link #next()} call synchronizes on {@code this}, so a single instance may
 * be shared across threads while preserving per-generator strict monotonicity.
 *
 * <p>For high-throughput single-thread hot paths, prefer the plain
 * {@link StandardGenerator}. Like the base class, it draws its random tail
 * from a fresh platform {@code SecureRandom} only (TID-00033).
 */
public final class SynchronizedStandardGenerator extends StandardGenerator {

    public SynchronizedStandardGenerator() {
        super();
    }

    /** Generates the next Standard OstrakonID, serialized on {@code this}. */
    @Override
    public synchronized OstrakonId next() {
        return super.next();
    }

    /** {@link StandardGenerator#leadMs()}, serialized on {@code this}. */
    @Override
    public synchronized long leadMs() {
        return super.leadMs();
    }
}
