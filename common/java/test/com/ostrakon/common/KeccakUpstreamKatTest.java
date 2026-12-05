// SPDX-License-Identifier: Apache-2.0

package com.ostrakon.common;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.List;

/**
 * Upstream known-answer tests for {@link Keccak} (TESS-00053).
 *
 * Runs the pinned NIST ACVP SHAKE-256 subset
 * (tools/upstream-vectors/data/acvp-shake-256.txt: AFT, VOT and the Monte
 * Carlo test) and the local, NON-upstream rate-boundary cases
 * (local-shake-256-rate-boundary.txt: messages and outputs of k*136-1, k*136
 * and k*136+1 bytes, expected values from hashlib.shake_256; ACVP SHAKE-256
 * has no exact-rate message) through {@link Keccak#shake256(byte[], int)}. The Java ports
 * take SHA3-256 and HMAC from the JDK, so SHAKE-256 is the only primitive
 * {@code common/java} provides.
 *
 * Usage: java com.ostrakon.common.KeccakUpstreamKatTest [DATA_DIR]
 * (default ../../tools/upstream-vectors/data). Exit 0 when every record passes.
 */
public final class KeccakUpstreamKatTest {

    private static byte[] unhex(String s) {
        if (s.equals("-")) return new byte[0];
        if (s.length() % 2 != 0) throw new IllegalArgumentException("odd hex length");
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) {
            int hi = Character.digit(s.charAt(2 * i), 16);
            int lo = Character.digit(s.charAt(2 * i + 1), 16);
            if (hi < 0 || lo < 0) throw new IllegalArgumentException("bad hex");
            b[i] = (byte) (hi << 4 | lo);
        }
        return b;
    }

    public static void main(String[] args) throws IOException {
        Path dir = Paths.get(args.length > 0 ? args[0] : "../../tools/upstream-vectors/data");
        boolean ok = true;
        for (String file : new String[] {"acvp-shake-256.txt", "local-shake-256-rate-boundary.txt"}) {
            ok &= runFile(dir, file);
        }
        if (!ok) System.exit(1);
    }

    private static boolean runFile(Path dir, String file) throws IOException {
        List<String> lines = Files.readAllLines(dir.resolve(file), StandardCharsets.US_ASCII);
        int pass = 0, fail = 0;
        byte[] prev = null;
        int lo = 0, hi = 0, outLen = 0;
        for (String line : lines) {
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] f = line.split(" ");
            switch (f[0]) {
                case "aft", "vot", "rb" -> {
                    int n = Integer.parseInt(f[3]);
                    byte[] got = Keccak.shake256(unhex(f[2]), n);
                    if (Arrays.equals(got, unhex(f[4]))) pass++;
                    else { fail++; System.out.println("  FAIL shake-256 " + f[0] + " tcId " + f[1]); }
                }
                case "mct-seed" -> {
                    prev = unhex(f[2]);
                    lo = Integer.parseInt(f[3]);
                    hi = Integer.parseInt(f[4]);
                    outLen = hi;
                }
                case "mct" -> {
                    // ACVP SHAKE Monte Carlo (standard): message = leftmost 128
                    // bits of the previous output, zero padded; next output
                    // length = minOutBytes + (rightmost 16 bits mod range).
                    for (int i = 0; i < 1000; i++) {
                        byte[] m = Arrays.copyOf(prev, 16);
                        prev = Keccak.shake256(m, outLen);
                        int r = (prev[prev.length - 2] & 0xFF) << 8 | (prev[prev.length - 1] & 0xFF);
                        outLen = lo + r % (hi - lo + 1);
                    }
                    if (prev.length == Integer.parseInt(f[2]) && Arrays.equals(prev, unhex(f[3]))) pass++;
                    else { fail++; System.out.println("  FAIL shake-256 mct j=" + f[1]); }
                }
                default -> { fail++; System.out.println("  FAIL malformed record: " + f[0]); }
            }
        }
        System.out.println((fail == 0 ? "PASS " : "FAIL ") + file + ": " + pass + " passed, " + fail + " failed");
        return fail == 0 && pass > 0;
    }

    private KeccakUpstreamKatTest() {}
}
