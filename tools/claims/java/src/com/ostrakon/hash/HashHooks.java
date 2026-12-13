// SPDX-License-Identifier: Apache-2.0
package com.ostrakon.hash;

/**
 * Claim-validation access to the package-private OstrakonHash test clock
 * (TESS-00091). Compiled only into the tools/claims/java scratch build.
 */
public final class HashHooks {
    private HashHooks() {}

    /** Freeze the generator clock at ms; reset() restores the wall clock. */
    public static void clock(long ms) {
        OstrakonHashGenerator.setClockForTesting(() -> ms);
    }

    public static void reset() {
        OstrakonHashGenerator.setClockForTesting(null);
    }
}
