// SPDX-License-Identifier: Apache-2.0
package com.ostrakon.claims;

import java.security.Provider;
import java.security.SecureRandomSpi;
import java.security.Security;
import java.util.function.Supplier;

/**
 * A JCA provider, registered at position 1 only for the duration of one
 * constructor call, whose SecureRandom serves a known byte stream (or fails).
 * Used to prove which bytes a port copies into its output and whether it
 * falls back when the source fails. The ports have no CSPRNG test seam in
 * Java; the JCA provider list is the seam.
 */
public final class FixedRandom {
    private FixedRandom() {}

    static volatile byte[] stream = new byte[0];
    static volatile int pos;
    static volatile boolean fail;
    static volatile long served;

    /** Stream byte k: a fixed, recognisable pattern. */
    static byte patternByte(int k) { return (byte) ((k * 131 + 17) ^ (k >>> 8)); }

    public static final class Spi extends SecureRandomSpi {
        private static final long serialVersionUID = 1L;

        public Spi() {}

        @Override protected void engineSetSeed(byte[] seed) {}

        @Override protected synchronized void engineNextBytes(byte[] out) {
            if (fail) throw new IllegalStateException("claims: injected CSPRNG failure");
            for (int k = 0; k < out.length; k++) out[k] = patternByte(pos++);
            served += out.length;
        }

        @Override protected byte[] engineGenerateSeed(int n) {
            byte[] b = new byte[n];
            engineNextBytes(b);
            return b;
        }
    }

    static final class Prov extends Provider {
        private static final long serialVersionUID = 1L;

        Prov() {
            super("ClaimsFixed", "1", "claims: fixed SecureRandom");
            putService(new Provider.Service(this, "SecureRandom", "ClaimsFixed", Spi.class.getName(), null, null));
        }
    }

    /** Construct an object while the fixed provider is first in the provider list. */
    static <T> T constructWith(Supplier<T> ctor) {
        Prov p = new Prov();
        Security.insertProviderAt(p, 1);
        try {
            return ctor.get();
        } finally {
            Security.removeProvider(p.getName());
        }
    }
}
