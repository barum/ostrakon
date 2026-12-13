// SPDX-License-Identifier: Apache-2.0
package com.ostrakon.claims;

import java.lang.management.ManagementFactory;
import java.lang.management.ThreadMXBean;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/** Shared helpers: hex, CPU time, statistics, vector loading, comparator formats. */
final class Util {
    private Util() {}

    static Path root;
    static final SecureRandom RNG = new SecureRandom();
    private static final ThreadMXBean TMX = ManagementFactory.getThreadMXBean();

    static long cpuNanos() { return TMX.getCurrentThreadCpuTime(); }

    static byte[] hex(String h) {
        byte[] out = new byte[h.length() / 2];
        for (int k = 0; k < out.length; k++) out[k] = (byte) Integer.parseInt(h.substring(2 * k, 2 * k + 2), 16);
        return out;
    }

    static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x & 0xff));
        return s.toString();
    }

    static byte[] rand(int n) { byte[] b = new byte[n]; RNG.nextBytes(b); return b; }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> vectors(String rel) throws Exception {
        Object o = Json.parse(Files.readString(root.resolve(rel)));
        return (List<Map<String, Object>>) o;
    }

    static String str(Map<String, Object> m, String k) { return (String) m.get(k); }

    static long num(Map<String, Object> m, String k) { return ((Number) m.get(k)).longValue(); }

    static String b64url(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }

    static void check(boolean ok, String what) {
        if (!ok) throw new Fail(what);
    }

    /** A measured property did not hold (distinct from a harness exception). */
    static final class Fail extends RuntimeException {
        Fail(String m) { super(m); }
    }

    static double median(double[] v) {
        double[] c = v.clone();
        Arrays.sort(c);
        return c.length % 2 == 1 ? c[c.length / 2] : (c[c.length / 2 - 1] + c[c.length / 2]) / 2;
    }

    // ---- independent SHAKE-256 (JDK SUN provider, not common/java Keccak) ----
    static byte[] jdkShake256_64(byte[] in) {
        try {
            return MessageDigest.getInstance("SHAKE256", "SUN").digest(in);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // ---- chi-square upper tail: Q(k/2, x/2), Numerical Recipes gammq ----
    static double chi2Sf(double x, int dof) { return gammq(dof / 2.0, x / 2.0); }

    private static double gammq(double a, double x) {
        if (x < a + 1) return 1 - gser(a, x);
        return gcf(a, x);
    }

    private static double lnGamma(double xx) {
        double[] cof = {76.18009172947146, -86.50532032941677, 24.01409824083091,
            -1.231739572450155, 0.1208650973866179e-2, -0.5395239384953e-5};
        double x = xx, y = xx, tmp = x + 5.5;
        tmp -= (x + 0.5) * Math.log(tmp);
        double ser = 1.000000000190015;
        for (double c : cof) ser += c / ++y;
        return -tmp + Math.log(2.5066282746310005 * ser / x);
    }

    private static double gser(double a, double x) {
        double ap = a, sum = 1.0 / a, del = sum;
        for (int n = 0; n < 10000; n++) {
            ap++;
            del *= x / ap;
            sum += del;
            if (Math.abs(del) < Math.abs(sum) * 1e-15) break;
        }
        return sum * Math.exp(-x + a * Math.log(x) - lnGamma(a));
    }

    private static double gcf(double a, double x) {
        double b = x + 1 - a, c = 1 / 1e-300, d = 1 / b, h = d;
        for (int i = 1; i < 10000; i++) {
            double an = -i * (i - a);
            b += 2;
            d = an * d + b;
            if (Math.abs(d) < 1e-300) d = 1e-300;
            c = b + an / c;
            if (Math.abs(c) < 1e-300) c = 1e-300;
            d = 1 / d;
            double del = d * c;
            h *= del;
            if (Math.abs(del - 1) < 1e-15) break;
        }
        return Math.exp(-x + a * Math.log(x) - lnGamma(a)) * h;
    }

    // ---- comparator formats, implemented from their specifications ----

    /** UUIDv4 bytes from java.util.UUID.randomUUID (RFC 9562 section 5.4). */
    static byte[] uuidBytes(java.util.UUID u) {
        byte[] b = new byte[16];
        long hi = u.getMostSignificantBits(), lo = u.getLeastSignificantBits();
        for (int k = 0; k < 8; k++) {
            b[k] = (byte) (hi >>> (56 - 8 * k));
            b[8 + k] = (byte) (lo >>> (56 - 8 * k));
        }
        return b;
    }

    /** Spec-minimal RFC 9562 UUIDv7: 48-bit ms, version, 74 random bits, no section 6.2 method. */
    static byte[] uuidv7Minimal(long ms) {
        byte[] b = rand(16);
        for (int k = 0; k < 6; k++) b[k] = (byte) (ms >>> (40 - 8 * k));
        b[6] = (byte) ((b[6] & 0x0f) | 0x70);
        b[8] = (byte) ((b[8] & 0x3f) | 0x80);
        return b;
    }

    /** RFC 9562 section 6.2 Method 2 (monotonic random): within a ms the 74-bit random field
     *  is incremented by a random positive amount; reseeded at a new ms. */
    static final class UuidV7Method2 {
        private long lastMs = -1;
        private java.math.BigInteger rnd;
        private static final java.math.BigInteger MAX74 = java.math.BigInteger.ONE.shiftLeft(74);

        byte[] next(long ms) {
            if (ms != lastMs || rnd == null) {
                rnd = new java.math.BigInteger(73, RNG); // top bit clear leaves room to increment
                lastMs = ms;
            } else {
                rnd = rnd.add(java.math.BigInteger.valueOf(1 + RNG.nextInt(1 << 20)));
                if (rnd.compareTo(MAX74) >= 0) throw new IllegalStateException("UUIDv7 method 2 overflow");
            }
            // layout: ms(48) | ver(4) | rand_a(12) | var(2) | rand_b(62); the 74 bits are rand_a||rand_b
            java.math.BigInteger randA = rnd.shiftRight(62);
            java.math.BigInteger randB = rnd.and(java.math.BigInteger.ONE.shiftLeft(62).subtract(java.math.BigInteger.ONE));
            long hi = (ms << 16) | (0x7L << 12) | randA.longValue();
            long lo = (0x2L << 62) | randB.longValue();
            byte[] b = new byte[16];
            for (int k = 0; k < 8; k++) {
                b[k] = (byte) (hi >>> (56 - 8 * k));
                b[8 + k] = (byte) (lo >>> (56 - 8 * k));
            }
            return b;
        }
    }

    /** KSUID (segmentio/ksuid layout): 4-byte BE seconds since 1400000000 || 16 random bytes. */
    static byte[] ksuid(long unixSeconds) {
        byte[] b = new byte[20];
        long t = unixSeconds - 1_400_000_000L;
        b[0] = (byte) (t >>> 24); b[1] = (byte) (t >>> 16); b[2] = (byte) (t >>> 8); b[3] = (byte) t;
        System.arraycopy(rand(16), 0, b, 4, 16);
        return b;
    }

    /** KSUID base62 text form: 27 characters, zero-padded (alphabet 0-9A-Za-z). */
    static String ksuidBase62(byte[] b) {
        final String alpha = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        java.math.BigInteger v = new java.math.BigInteger(1, b);
        java.math.BigInteger sixtyTwo = java.math.BigInteger.valueOf(62);
        StringBuilder s = new StringBuilder();
        while (v.signum() > 0) {
            java.math.BigInteger[] qr = v.divideAndRemainder(sixtyTwo);
            s.append(alpha.charAt(qr[1].intValue()));
            v = qr[0];
        }
        while (s.length() < 27) s.append('0');
        return s.reverse().toString();
    }

    /** Generic Crockford Base32 (RFC 4648 bit order, 0-pad the final group). */
    static String crockford(byte[] in) {
        final String a = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        StringBuilder s = new StringBuilder();
        long buf = 0;
        int bits = 0;
        for (byte x : in) {
            buf = (buf << 8) | (x & 0xff);
            bits += 8;
            while (bits >= 5) { bits -= 5; s.append(a.charAt((int) ((buf >>> bits) & 31))); }
        }
        if (bits > 0) s.append(a.charAt((int) ((buf << (5 - bits)) & 31)));
        return s.toString();
    }

    /** NanoID default: 21 symbols from the 64-character URL alphabet. */
    static String nanoid() {
        final String a = "useandom-26T198340PX75pxJACKVERYMINDBUSHWOLF_GQZbfghjklqvwyzrict";
        byte[] r = rand(21);
        StringBuilder s = new StringBuilder();
        for (byte x : r) s.append(a.charAt(x & 63));
        return s.toString();
    }

    /** Fraction of consecutive pairs with a < b bytewise (unsigned). */
    static double sortedFraction(List<byte[]> v) {
        long ok = 0;
        for (int k = 1; k < v.size(); k++) if (Arrays.compareUnsigned(v.get(k - 1), v.get(k)) < 0) ok++;
        return ok / (double) (v.size() - 1);
    }

    static String f(double d) { return String.format("%.4f", d); }
}
