// SPDX-License-Identifier: Apache-2.0

package com.ostrakon.id;

import java.util.Arrays;

/**
 * Immutable OstrakonID value. Holds the 41-byte wire form. Use {@link StandardGenerator}
 * or {@link HLCGenerator} to produce instances; use {@link Codec} for encode/decode.
 *
 * <p>Layout (matches the spec):
 * <pre>
 *   offsets 0..5  : 48-bit big-endian millisecond timestamp
 *   offset  6     : variant byte (0x01 = Standard, 0x02 = HLC)
 *   offsets 7..8  : 16-bit big-endian counter
 *   offsets 9..40 : 256-bit random tail
 * </pre>
 */
public final class OstrakonId implements Comparable<OstrakonId> {
    public static final int SIZE_BYTES = 41;
    public static final byte VARIANT_STANDARD = 0x01;
    public static final byte VARIANT_HLC = 0x02;

    /** Project epoch — optional, non-normative defensive bound. The standard
     *  constructor accepts all timestamps; validateMinTimestamp() returns
     *  true only for OstrakonIDs at or after this. */
    public static final long MIN_TIMESTAMP_MS = 1_700_000_000_000L;

    /**
     * Largest timestamp the 48-bit field holds. {@link StandardGenerator}
     * throws {@link StandardGenerator.ClockRangeError} for a clock reading
     * above it (TESS-00054, TID-00034).
     */
    public static final long MAX_TIMESTAMP_MS = (1L << 48) - 1;

    /** Non-normative defensive check: timestampMs() &gt;= MIN_TIMESTAMP_MS. */
    public boolean validateMinTimestamp() {
        return timestampMs() >= MIN_TIMESTAMP_MS;
    }

    private final byte[] bytes; // length 41, defensively copied at construction

    public OstrakonId(byte[] bytes) {
        if (bytes == null || bytes.length != SIZE_BYTES) {
            throw new InvalidEncodingError("OstrakonID must be exactly 41 bytes");
        }
        // Copy first, then validate the copy: a caller mutating its array
        // concurrently cannot slip an unvalidated variant byte past the check.
        byte[] copy = Arrays.copyOf(bytes, SIZE_BYTES);
        byte v = copy[6];
        if (v != VARIANT_STANDARD && v != VARIANT_HLC) {
            throw new UnknownVariantError("unknown variant byte 0x" + String.format("%02X", v & 0xFF));
        }
        this.bytes = copy;
    }

    /** Returns a defensive copy of the 41 wire bytes. */
    public byte[] toBytes() {
        return Arrays.copyOf(bytes, SIZE_BYTES);
    }

    /**
     * Internal accessor used by the codec to avoid a copy. Package-private
     * (TID-00033): a public accessor returning the internal array let callers
     * rewrite the variant byte after validation. Length 41, never mutate.
     */
    byte[] bytesNoCopy() {
        return bytes;
    }

    /** Milliseconds since the Unix epoch, decoded from the 48-bit big-endian timestamp. */
    public long timestampMs() {
        return  ((long)(bytes[0] & 0xFF) << 40)
              | ((long)(bytes[1] & 0xFF) << 32)
              | ((long)(bytes[2] & 0xFF) << 24)
              | ((long)(bytes[3] & 0xFF) << 16)
              | ((long)(bytes[4] & 0xFF) << 8)
              |  (long)(bytes[5] & 0xFF);
    }

    /** 0x01 (Standard) or 0x02 (HLC). */
    public byte variant() {
        return bytes[6];
    }

    /** 16-bit unsigned counter. */
    public int counter() {
        return ((bytes[7] & 0xFF) << 8) | (bytes[8] & 0xFF);
    }

    @Override
    public int compareTo(OstrakonId other) {
        // Lexicographic byte comparison — preserves time ordering by construction.
        return Arrays.compareUnsigned(this.bytes, other.bytes);
    }

    @Override
    public boolean equals(Object o) {
        return (o instanceof OstrakonId p) && Arrays.equals(this.bytes, p.bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }

    @Override
    public String toString() {
        return Codec.encodeBase64Url(this);
    }

    // ---- Errors (TID-00033) -------------------------------------------------
    //
    // Mirrors the Python reference's taxonomy (OstrakonIDError, InvalidEncoding,
    // UnknownVariant). The base extends IllegalArgumentException so existing
    // {@code catch (IllegalArgumentException e)} callers keep working.
    // HLCGenerator.HLCDriftError is not part of this hierarchy: it extends
    // RuntimeException, so a drift rejection is never mistaken for a bad
    // argument.

    /** Base class of every OstrakonID decode / validation failure. */
    public static class OstrakonIdError extends IllegalArgumentException {
        public OstrakonIdError(String msg) { super(msg); }
    }

    /**
     * Malformed input: wrong length, a character outside the alphabet,
     * non-ASCII input, or non-zero pad bits.
     */
    public static final class InvalidEncodingError extends OstrakonIdError {
        public InvalidEncodingError(String msg) { super(msg); }
    }

    /**
     * Well-formed input whose variant byte is not 0x01 or 0x02 (including the
     * other projects' bytes 0x03, 0x04, 0x05 and the reserved 0x00 / 0xFF).
     */
    public static final class UnknownVariantError extends OstrakonIdError {
        public UnknownVariantError(String msg) { super(msg); }
    }
}
