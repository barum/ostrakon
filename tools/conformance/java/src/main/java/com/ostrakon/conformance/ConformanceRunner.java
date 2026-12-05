// SPDX-License-Identifier: Apache-2.0

package com.ostrakon.conformance;

import com.ostrakon.id.OstrakonId;
import com.ostrakon.id.Codec;
import com.ostrakon.id.HLCGenerator;
import com.ostrakon.hash.OstrakonHash;
import com.ostrakon.hash.OstrakonHashCodec;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;

/**
 * Java conformance runner for OstrakonID and OstrakonHash (report-only).
 *
 * <pre>
 *   python3 tools/conformance/judge.py feed X.json \
 *     | java -cp build com.ostrakon.conformance.ConformanceRunner - \
 *     | python3 tools/conformance/judge.py records X.json
 * </pre>
 *
 * The runner does not read JSON (TESS-00068, remediation T7.1,
 * harness-core-12). {@code judge.py feed} hands it one pre-parsed line per
 * vector record, {@code <name> <op> key=value ...}, with {@code s:<hex of
 * UTF-8 bytes>}, {@code i:<decimal>}, {@code true}/{@code false}/{@code null}
 * values, dotted keys for nested objects and no expected value. For every
 * line the runner calls the library and prints one report line:
 * {@code <name> ok <value>...}, {@code <name> err <CLASS> [detail]} or
 * {@code <name> unsupported <why>}; judge.py decides. A missing input field
 * is {@code err HARNESS} (a FAIL), never a skipped comparison. Binary inputs
 * of any length go to the constructors, the library's validating entry
 * points: the runner decides no length or variant itself (harness-core-6).
 *
 * Exit status: 0 once every line was reported, 2 on a usage or read error.
 */
public final class ConformanceRunner {

    /** A problem with the vector record itself; reported as err HARNESS. */
    static final class HarnessError extends Exception {
        HarnessError(String msg) { super(msg); }
    }

    static final HexFormat HEX = HexFormat.of();

    static final class Rec {
        final String name;
        final String op;
        final Map<String, String> fields = new HashMap<>();

        Rec(String line) throws IOException {
            String[] parts = line.trim().split(" +");
            if (parts.length < 2) throw new IOException("malformed feed line");
            name = parts[0];
            op = parts[1];
            for (int i = 2; i < parts.length; i++) {
                int eq = parts[i].indexOf('=');
                if (eq < 0) throw new IOException("malformed feed field " + parts[i]);
                fields.put(parts[i].substring(0, eq), parts[i].substring(eq + 1));
            }
        }

        boolean has(String key) { return fields.containsKey(key); }

        String raw(String key) throws HarnessError {
            String v = fields.get(key);
            if (v == null) throw new HarnessError("no " + key);
            return v;
        }

        /** The string value of key, decoded from its exact UTF-8 bytes. */
        String str(String key) throws HarnessError {
            String v = raw(key);
            if (!v.startsWith("s:")) throw new HarnessError(key + " is not a string");
            try {
                return new String(HEX.parseHex(v.substring(2)), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                throw new HarnessError(key + ": bad feed hex");
            }
        }

        /** A string field that is itself hex in the vector (input_hex, content_hex). */
        byte[] hex(String key) throws HarnessError {
            String s = str(key);
            try {
                return HEX.parseHex(s);
            } catch (IllegalArgumentException e) {
                throw new HarnessError(key + ": bad hex");
            }
        }

        long integer(String key) throws HarnessError {
            String v = raw(key);
            if (!v.startsWith("i:")) throw new HarnessError(key + " is not an integer");
            try {
                return Long.parseLong(v.substring(2));
            } catch (NumberFormatException e) {
                throw new HarnessError(key + " is not an integer");
            }
        }
    }

    static String okHex(byte[] b) { return "ok " + HEX.formatHex(b); }

    static String okBool(boolean b) { return b ? "ok true" : "ok false"; }

    // ---- OstrakonID ----

    static String decode(Rec r) throws HarnessError {
        OstrakonId p = new OstrakonId(r.hex("input_hex"));
        byte[] b = p.toBytes();
        byte[] rnd = new byte[32];
        System.arraycopy(b, 9, rnd, 0, 32);
        return "ok " + (p.variant() & 0xFF) + " " + p.timestampMs() + " " + (p.counter() & 0xFFFF)
            + " " + HEX.formatHex(rnd);
    }

    static String idText(String s, boolean crockford) {
        OstrakonId p = crockford ? Codec.decodeCrockford(s) : Codec.decodeBase64Url(s);
        return okHex(p.toBytes());
    }

    /** A 41-byte encode input; any other size is a vector problem, not a rejection. */
    static OstrakonId encodeInputId(Rec r) throws HarnessError {
        byte[] raw = r.hex("input_hex");
        if (raw.length != OstrakonId.SIZE_BYTES) {
            throw new HarnessError("input is " + raw.length + " bytes, the encoder takes 41");
        }
        return new OstrakonId(raw);
    }

    /** A reject record goes to the one entry point its input_kind names; a
     *  text decoder is never chained into the constructor (harness-core-7). */
    static String validateInvalid(Rec r) throws HarnessError {
        String kind = r.str("input_kind");
        switch (kind) {
            case "binary_hex":
                new OstrakonId(r.hex("input_hex"));
                return "ok accepted";
            case "b64":
            case "crockford":
                return idText(r.str("input_str"), kind.equals("crockford"));
            default:
                throw new HarnessError("unknown input_kind " + kind);
        }
    }

    // HLCGenerator.setNowMsForTesting is package-private: the clock hook is
    // not public API (TESS-00062). The runner is a test harness and reaches it
    // reflectively; a missing hook is reported as err HARNESS.
    private static void setHlcNowMs(long valueMs) throws HarnessError {
        try {
            java.lang.reflect.Method m =
                HLCGenerator.class.getDeclaredMethod("setNowMsForTesting", long.class);
            m.setAccessible(true);
            m.invoke(null, valueMs);
        } catch (ReflectiveOperationException e) {
            throw new HarnessError("HLCGenerator clock hook unavailable: " + e);
        }
    }

    // HLCGenerator.setStateForTesting is package-private for the same reason
    // (TESS-00070); reached reflectively, a missing hook is err HARNESS.
    private static void setHlcState(HLCGenerator g, long l, int c) throws HarnessError {
        try {
            java.lang.reflect.Method m = HLCGenerator.class.getDeclaredMethod(
                "setStateForTesting", long.class, int.class);
            m.setAccessible(true);
            m.invoke(g, l, c);
        } catch (ReflectiveOperationException e) {
            throw new HarnessError("HLCGenerator state hook unavailable: " + e);
        }
    }

    /** One HLC step from (start, clock, observation); the judge checks
     *  variant 0x02, l and c, or the HLC_DRIFT refusal. The observation is a
     *  full OstrakonID carrying variant 0x02 (as in the Go and C runners). */
    static String hlc(Rec r) throws HarnessError {
        long lOld = r.integer("start.l_old");
        long cOld = r.integer("start.c_old");
        long pt = r.integer("physical_time_ms");
        OstrakonId peer = null;
        if (r.has("observe") && r.raw("observe").equals("null")) {
            peer = null;
        } else if (r.has("observe.l_msg") || r.has("observe.c_msg")) {
            long lMsg = r.integer("observe.l_msg");
            long cMsg = r.integer("observe.c_msg");
            byte[] b = new byte[OstrakonId.SIZE_BYTES];
            for (int i = 0; i < 6; i++) b[i] = (byte) (lMsg >>> (40 - 8 * i));
            b[6] = 0x02;
            b[7] = (byte) (cMsg >>> 8);
            b[8] = (byte) cMsg;
            peer = new OstrakonId(b);
        } else {
            throw new HarnessError("no observe (null or {l_msg, c_msg})");
        }
        HLCGenerator g = new HLCGenerator();
        setHlcState(g, lOld, (int) cOld);
        setHlcNowMs(pt);
        try {
            OstrakonId out = peer == null ? g.next() : g.nextObserving(peer);
            return okHex(out.toBytes());
        } finally {
            setHlcNowMs(Long.MIN_VALUE);
        }
    }

    // ---- OstrakonHash ----

    static OstrakonHash encodeInputHash(Rec r) throws HarnessError {
        byte[] raw = r.hex("input_hex");
        if (raw.length != OstrakonHash.SIZE_BYTES) {
            throw new HarnessError("input is " + raw.length + " bytes, the encoder takes 73");
        }
        return new OstrakonHash(raw);
    }

    static String hashDecode(Rec r) throws HarnessError {
        OstrakonHash p = new OstrakonHash(r.hex("input_hex"));
        return "ok " + (p.variant() & 0xFF) + " " + p.timestampMs() + " " + p.counter()
            + " " + HEX.formatHex(p.tail());
    }

    static String hashText(String s, boolean crockford) {
        OstrakonHash p = crockford ? OstrakonHashCodec.decodeCrockford(s) : OstrakonHashCodec.decodeBase64Url(s);
        return okHex(p.toBytes());
    }

    static String hashValidateInvalid(Rec r) throws HarnessError {
        String kind = r.str("input_kind");
        switch (kind) {
            case "binary_hex":
                new OstrakonHash(r.hex("input_hex"));
                return "ok accepted";
            case "b64":
            case "crockford":
                return hashText(r.str("input_str"), kind.equals("crockford"));
            default:
                throw new HarnessError("unknown input_kind " + kind);
        }
    }

    /** The Java API cannot hold a wrong-variant or wrong-length value (the
     *  constructor rejects it), so verify on such bytes is false, the Python
     *  reference's answer for the THASH-00011 wrong_variant_* records. Only an
     *  OstrakonHashError counts: anything else is reported as UNMAPPED. */
    static String hashVerify(Rec r) throws HarnessError {
        byte[] raw = r.hex("input_hex");
        byte[] content = r.hex("content_hex");
        OstrakonHash p;
        try {
            p = new OstrakonHash(raw);
        } catch (OstrakonHash.OstrakonHashError e) {
            return "ok false";
        }
        return okBool(p.verify(content));
    }

    static String report(Rec r) {
        if (r.name.equals("doc")) return "unsupported doc pseudo-record";
        if (r.op.equals("-")) return "unsupported no op field";
        try {
            switch (r.op) {
                case "decode": return decode(r);
                case "encode_b64": return "ok " + Codec.encodeBase64Url(encodeInputId(r));
                case "decode_b64": return idText(r.str("input_str"), false);
                case "encode_crockford": return "ok " + Codec.encodeCrockford(encodeInputId(r));
                case "decode_crockford": return idText(r.str("input_str"), true);
                case "validate_invalid": return validateInvalid(r);
                case "hlc_overflow": return hlc(r);
                case "validate_min_timestamp": return okBool(encodeInputId(r).validateMinTimestamp());
                case "tessera_hash_hash_only": return okHex(OstrakonHash.hashOnly(r.hex("input_hex")));
                case "tessera_hash_decode": return hashDecode(r);
                case "tessera_hash_encode_b64": return "ok " + OstrakonHashCodec.encodeBase64Url(encodeInputHash(r));
                case "tessera_hash_decode_b64": return hashText(r.str("input_str"), false);
                case "tessera_hash_encode_crockford": return "ok " + OstrakonHashCodec.encodeCrockford(encodeInputHash(r));
                case "tessera_hash_decode_crockford": return hashText(r.str("input_str"), true);
                case "tessera_hash_validate_invalid": return hashValidateInvalid(r);
                case "tessera_hash_verify": return hashVerify(r);
                default: return "unsupported unknown op " + r.op;
            }
        } catch (HarnessError e) {
            return "err HARNESS " + flat(e.getMessage());
        } catch (HLCGenerator.HLCDriftError e) {
            return "err HLC_DRIFT";
        } catch (OstrakonId.InvalidEncodingError | OstrakonHash.InvalidEncodingError e) {
            return "err INVALID_ENCODING";
        } catch (OstrakonId.UnknownVariantError | OstrakonHash.UnknownVariantError e) {
            return "err UNKNOWN_VARIANT";
        } catch (RuntimeException e) {
            return "err UNMAPPED " + e.getClass().getName() + ": " + flat(String.valueOf(e.getMessage()));
        }
    }

    static String flat(String s) { return s.replace('\n', ' ').replace('\r', ' '); }

    public static void main(String[] args) throws IOException {
        if (args.length != 1) {
            System.err.println("usage: judge.py feed X.json | ConformanceRunner - | judge.py records X.json");
            System.exit(2);
        }
        BufferedReader in = args[0].equals("-")
            ? new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII))
            : Files.newBufferedReader(Paths.get(args[0]), StandardCharsets.US_ASCII);
        PrintStream out = new PrintStream(System.out, false, StandardCharsets.UTF_8);
        String line;
        while ((line = in.readLine()) != null) {
            if (line.isBlank()) continue;
            Rec r;
            try {
                r = new Rec(line);
            } catch (IOException e) {
                System.err.println("ConformanceRunner: " + e.getMessage());
                out.flush();
                System.exit(2);
                return;
            }
            out.println(r.name + " " + report(r));
        }
        out.flush();
        System.exit(0);
    }
}
