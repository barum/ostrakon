// SPDX-License-Identifier: Apache-2.0
package com.ostrakon.seal;

/**
 * Claim-validation access to package-private OstrakonSeal members
 * (TESS-00091). Compiled only into the tools/claims/java scratch build.
 */
public final class SealHooks {
    private SealHooks() {}

    public static void clock(Long ms) {
        OstrakonSeal.setNowMsForTesting(ms);
    }

    /** The port's own UtC commitment over (header, kem_ct, ad, aead_ct). */
    public static byte[] utcCommit(byte[] kCommit, byte[] header, byte[] kemCt, byte[] ad, byte[] aeadCt) {
        return OstrakonSeal.utcCommit(kCommit, header, kemCt, ad, aeadCt);
    }

    /** The algorithm of the port's OS randomness source. */
    public static String osRandomAlgorithm() {
        java.security.SecureRandom r = OstrakonSeal.osRandom();
        return r.getAlgorithm() + "@" + r.getProvider().getName();
    }
}
