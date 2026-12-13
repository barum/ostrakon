// SPDX-License-Identifier: Apache-2.0
package com.ostrakon.id;

/**
 * Claim-validation access to the package-private OstrakonID test hooks
 * (TESS-00091). Compiled only into the tools/claims/java scratch build, never
 * into a release artefact.
 */
public final class IdHooks {
    private IdHooks() {}

    /** Freeze the Standard generator clock at ms (Long.MIN_VALUE restores the wall clock). */
    public static void standardClock(long ms) {
        StandardGenerator.setClockForTesting(null);
        StandardGenerator.setNowMsForTesting(ms);
    }

    /** Freeze the HLC generator clock at ms (Long.MIN_VALUE restores the wall clock). */
    public static void hlcClock(long ms) {
        HLCGenerator.setNowMsForTesting(ms);
    }

    public static void reset() {
        StandardGenerator.setClockForTesting(null);
        StandardGenerator.setNowMsForTesting(Long.MIN_VALUE);
        HLCGenerator.setNowMsForTesting(Long.MIN_VALUE);
    }

    public static void hlcState(HLCGenerator g, long l, int c) {
        g.setStateForTesting(l, c);
    }
}
