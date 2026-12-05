/* SPDX-License-Identifier: Apache-2.0 */

/*
 * ostrakon_id_ext.c — CPython C extension module for OstrakonID.
 *
 * Wraps the C reference implementation (../c/ostrakon_id.c) and exposes a clean
 * Python-level API. Built against the full, version-specific CPython API, not
 * the limited stable ABI: setup.py defines no Py_LIMITED_API, so the .so is
 * rebuilt for each CPython minor version. The module also carries the
 * OstrakonHash bindings (the ostrakon_hash_* functions, compiled from
 * ../../ostrakon-hash/c/ostrakon_hash.c and ../../common/c/keccak.c).
 *
 * Functions:
 *   ostrakon_id.new()                 -> bytes (41-byte Standard OstrakonID, process-wide locked generator)
 *   ostrakon_id.new_hlc(observe=None) -> bytes (41-byte HLC OstrakonID, process-wide locked generator;
 *                                        observe is a 9-byte peer prefix whose byte 6 MUST be 0x02,
 *                                        else UnknownVariantError — TID-00032 — or None)
 *   ostrakon_id.encode_b64(b)         -> str  (55-char Base64URL)
 *   ostrakon_id.encode_b32(b)         -> str  (66-char Crockford Base32)
 *   ostrakon_id.decode_b64(s)         -> bytes (rejects unknown variant bytes)
 *   ostrakon_id.decode_b32(s)         -> bytes (rejects unknown variant bytes)
 *   ostrakon_id.timestamp_ms(b)       -> int
 *   ostrakon_id.variant(b)            -> int
 *   ostrakon_id.counter(b)            -> int
 *   ostrakon_id.validate(b)           -> None (raises UnknownVariantError on non-0x01/0x02 variant)
 *
 * Exceptions (TID-00020): OstrakonIdError (base), RngError,
 * InvalidEncodingError, UnknownVariantError, HLCDriftError.
 *
 * Module attributes:
 *   ostrakon_id.SIZE_BYTES            41
 *   ostrakon_id.VARIANT_STANDARD      0x01
 *   ostrakon_id.VARIANT_HLC           0x02
 *   ostrakon_id.ENCODED_LEN_B64       55
 *   ostrakon_id.ENCODED_LEN_B32       66
 *   ostrakon_id.HLC_MAX_DRIFT_MS      60000
 */
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include "ostrakon_id.h"
#include "ostrakon_hash.h"

/* Module-level singleton generators (for the convenience API). They are
 * PROCESS-WIDE (one per interpreter process, shared by every thread), and
 * each is locked (TID-00032, generators-concurrency-4): it used to rely on
 * the GIL alone, which a free-threaded build does not provide.
 *   g_std  — Standard generator; serialized by g_std_lock below (the C
 *            Standard generator itself is not internally locked).
 *   g_hlc  — HLC generator; the C library locks every ostrakon_id_hlc_new()
 *            call internally (TID-00032), so no extra lock is needed here.
 *   g_ostrakon_hash — OstrakonHash generator; serialized by g_hash_lock.
 * The critical sections never release the GIL or call back into Python, so
 * the locks cannot deadlock against the GIL on a default build.
 */
#include <pthread.h>
static ostrakon_id_std_generator_t g_std;
static ostrakon_id_hlc_generator_t g_hlc;
static pthread_mutex_t g_std_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_hash_lock = PTHREAD_MUTEX_INITIALIZER;

/* Typed exception taxonomy (TID-00020), mirroring the C status enum and the
 * Python reference (ostrakon_id.py). OstrakonIdError stays the catch-all base;
 * RngError / InvalidEncodingError / UnknownVariantError / HLCDriftError are
 * subclasses, so existing `except OstrakonIdError` call sites keep working.
 *
 *   C status                       Python exception
 *   ----------------------------   ---------------------
 *   OSTRAKON_ID_E_RNG               RngError
 *   OSTRAKON_ID_E_INVALID_LEN       InvalidEncodingError
 *   OSTRAKON_ID_E_INVALID_CHAR      InvalidEncodingError
 *   OSTRAKON_ID_E_PADDING_BITS      InvalidEncodingError
 *   OSTRAKON_ID_E_UNKNOWN_VARIANT   UnknownVariantError
 *   OSTRAKON_ID_E_HLC_DRIFT         HLCDriftError
 *   OSTRAKON_ID_E_CLOCK_RANGE       OstrakonIdError (TID-00031; the
 *                                   conformance-only ext adds no new class)
 */
static PyObject *OstrakonIdError;
static PyObject *RngError;
static PyObject *InvalidEncodingError;
static PyObject *UnknownVariantError;
static PyObject *HLCDriftError;

/* Helpers ---------------------------------------------------------------- */
static int raise_status(ostrakon_id_status_t s, const char *prefix) {
    const char *msg;
    PyObject *exc;
    switch (s) {
        case OSTRAKON_ID_E_RNG:             msg = "CSPRNG failed";          exc = RngError;             break;
        case OSTRAKON_ID_E_INVALID_LEN:     msg = "invalid length";         exc = InvalidEncodingError; break;
        case OSTRAKON_ID_E_INVALID_CHAR:    msg = "invalid character";      exc = InvalidEncodingError; break;
        case OSTRAKON_ID_E_PADDING_BITS:    msg = "non-zero padding bits";  exc = InvalidEncodingError; break;
        case OSTRAKON_ID_E_UNKNOWN_VARIANT: msg = "unknown variant byte";   exc = UnknownVariantError;  break;
        case OSTRAKON_ID_E_HLC_DRIFT:       msg = "HLC drift exceeded";     exc = HLCDriftError;        break;
        case OSTRAKON_ID_E_CLOCK_RANGE:     msg = "clock reading outside the 48-bit timestamp range"; exc = OstrakonIdError; break;
        default:                           msg = "unknown error";          exc = OstrakonIdError;       break;
    }
    PyErr_Format(exc, "%s: %s", prefix, msg);
    return -1;
}

/* OstrakonHash statuses map onto the same typed classes (TESS-00068): the
 * conformance judge's closed enum, and the Python reference, distinguish an
 * encoding error from an unknown variant, so the ext must too. A wrong
 * length, a bad character and non-zero pad bits are InvalidEncodingError;
 * a variant other than 0x03 is UnknownVariantError; anything else stays the
 * OstrakonIdError base. */
static void raise_hash_status(ostrakon_hash_status_t s, const char *prefix) {
    const char *msg;
    PyObject *exc;
    switch (s) {
        case OSTRAKON_HASH_E_INVALID_LEN:  msg = "invalid length";        exc = InvalidEncodingError; break;
        case OSTRAKON_HASH_E_INVALID_CHAR: msg = "invalid character";     exc = InvalidEncodingError; break;
        case OSTRAKON_HASH_E_PADDING_BITS: msg = "non-zero padding bits"; exc = InvalidEncodingError; break;
        case OSTRAKON_HASH_E_UNKNOWN_VAR:  msg = "unknown variant byte";  exc = UnknownVariantError;  break;
        default:                           msg = "failed";                exc = OstrakonIdError;      break;
    }
    PyErr_Format(exc, "%s: %s", prefix, msg);
}

/* new() -> bytes --------------------------------------------------------- */
static PyObject *py_new(PyObject *self, PyObject *args) {
    (void)self; (void)args;
    uint8_t out[OSTRAKON_ID_SIZE_BYTES];
    (void)pthread_mutex_lock(&g_std_lock);
    ostrakon_id_status_t s = ostrakon_id_std_new(&g_std, out);
    (void)pthread_mutex_unlock(&g_std_lock);
    if (s != OSTRAKON_ID_OK) { raise_status(s, "ostrakon_id.new"); return NULL; }
    return PyBytes_FromStringAndSize((const char *)out, OSTRAKON_ID_SIZE_BYTES);
}

/* new_hlc(observe=None) -> bytes ----------------------------------------- */
static PyObject *py_new_hlc(PyObject *self, PyObject *args, PyObject *kwds) {
    (void)self;
    static char *kwlist[] = {"observe", NULL};
    PyObject *obs = Py_None;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "|O", kwlist, &obs)) return NULL;

    const uint8_t *peer9 = NULL;
    Py_buffer buf;
    int got_buf = 0;
    if (obs != Py_None) {
        if (PyObject_GetBuffer(obs, &buf, PyBUF_SIMPLE) != 0) return NULL;
        got_buf = 1;
        if (buf.len != 9) {
            PyBuffer_Release(&buf);
            PyErr_SetString(InvalidEncodingError, "observe must be a 9-byte buffer");
            return NULL;
        }
        peer9 = (const uint8_t *)buf.buf;
    }

    uint8_t out[OSTRAKON_ID_SIZE_BYTES];
    ostrakon_id_status_t s = ostrakon_id_hlc_new(&g_hlc, peer9, out);
    if (got_buf) PyBuffer_Release(&buf);
    if (s != OSTRAKON_ID_OK) { raise_status(s, "ostrakon_id.new_hlc"); return NULL; }
    return PyBytes_FromStringAndSize((const char *)out, OSTRAKON_ID_SIZE_BYTES);
}

/* encode_b64(b) -> str --------------------------------------------------- */
static PyObject *py_encode_b64(PyObject *self, PyObject *arg) {
    (void)self;
    Py_buffer buf;
    if (PyObject_GetBuffer(arg, &buf, PyBUF_SIMPLE) != 0) return NULL;
    if (buf.len != OSTRAKON_ID_SIZE_BYTES) {
        PyBuffer_Release(&buf);
        PyErr_SetString(InvalidEncodingError, "OstrakonID bytes must be 41 bytes");
        return NULL;
    }
    char out[OSTRAKON_ID_ENCODED_LEN_B64];
    ostrakon_id_encode_b64url((const uint8_t *)buf.buf, out);
    PyBuffer_Release(&buf);
    return PyUnicode_FromStringAndSize(out, OSTRAKON_ID_ENCODED_LEN_B64);
}

/* decode_b64(s) -> bytes ------------------------------------------------- */
static PyObject *py_decode_b64(PyObject *self, PyObject *arg) {
    (void)self;
    Py_ssize_t n;
    const char *s = PyUnicode_AsUTF8AndSize(arg, &n);
    if (s == NULL) return NULL;
    if (n != OSTRAKON_ID_ENCODED_LEN_B64) {
        PyErr_Format(InvalidEncodingError, "Base64URL OstrakonID must be %d chars, got %zd",
                     OSTRAKON_ID_ENCODED_LEN_B64, n);
        return NULL;
    }
    uint8_t out[OSTRAKON_ID_SIZE_BYTES];
    ostrakon_id_status_t st = ostrakon_id_decode_b64url(s, out);
    if (st != OSTRAKON_ID_OK) { raise_status(st, "ostrakon_id.decode_b64"); return NULL; }
    return PyBytes_FromStringAndSize((const char *)out, OSTRAKON_ID_SIZE_BYTES);
}

/* encode_b32(b) -> str --------------------------------------------------- */
static PyObject *py_encode_b32(PyObject *self, PyObject *arg) {
    (void)self;
    Py_buffer buf;
    if (PyObject_GetBuffer(arg, &buf, PyBUF_SIMPLE) != 0) return NULL;
    if (buf.len != OSTRAKON_ID_SIZE_BYTES) {
        PyBuffer_Release(&buf);
        PyErr_SetString(InvalidEncodingError, "OstrakonID bytes must be 41 bytes");
        return NULL;
    }
    char out[OSTRAKON_ID_ENCODED_LEN_B32];
    ostrakon_id_encode_crockford((const uint8_t *)buf.buf, out);
    PyBuffer_Release(&buf);
    return PyUnicode_FromStringAndSize(out, OSTRAKON_ID_ENCODED_LEN_B32);
}

/* decode_b32(s) -> bytes ------------------------------------------------- */
static PyObject *py_decode_b32(PyObject *self, PyObject *arg) {
    (void)self;
    Py_ssize_t n;
    const char *s = PyUnicode_AsUTF8AndSize(arg, &n);
    if (s == NULL) return NULL;
    if (n != OSTRAKON_ID_ENCODED_LEN_B32) {
        PyErr_Format(InvalidEncodingError, "Crockford OstrakonID must be %d chars, got %zd",
                     OSTRAKON_ID_ENCODED_LEN_B32, n);
        return NULL;
    }
    uint8_t out[OSTRAKON_ID_SIZE_BYTES];
    ostrakon_id_status_t st = ostrakon_id_decode_crockford(s, out);
    if (st != OSTRAKON_ID_OK) { raise_status(st, "ostrakon_id.decode_b32"); return NULL; }
    return PyBytes_FromStringAndSize((const char *)out, OSTRAKON_ID_SIZE_BYTES);
}

/* Field accessors -------------------------------------------------------- */
static int get_ostrakon_id_bytes(PyObject *arg, Py_buffer *buf) {
    if (PyObject_GetBuffer(arg, buf, PyBUF_SIMPLE) != 0) return -1;
    if (buf->len != OSTRAKON_ID_SIZE_BYTES) {
        PyBuffer_Release(buf);
        PyErr_SetString(InvalidEncodingError, "OstrakonID bytes must be 41 bytes");
        return -1;
    }
    return 0;
}
static PyObject *py_timestamp_ms(PyObject *self, PyObject *arg) {
    (void)self;
    Py_buffer buf;
    if (get_ostrakon_id_bytes(arg, &buf) < 0) return NULL;
    uint64_t ts = ostrakon_id_timestamp_ms((const uint8_t *)buf.buf);
    PyBuffer_Release(&buf);
    return PyLong_FromUnsignedLongLong((unsigned long long)ts);
}
static PyObject *py_variant(PyObject *self, PyObject *arg) {
    (void)self;
    Py_buffer buf;
    if (get_ostrakon_id_bytes(arg, &buf) < 0) return NULL;
    uint8_t v = ostrakon_id_variant((const uint8_t *)buf.buf);
    PyBuffer_Release(&buf);
    return PyLong_FromLong(v);
}
static PyObject *py_counter(PyObject *self, PyObject *arg) {
    (void)self;
    Py_buffer buf;
    if (get_ostrakon_id_bytes(arg, &buf) < 0) return NULL;
    uint16_t c = ostrakon_id_counter((const uint8_t *)buf.buf);
    PyBuffer_Release(&buf);
    return PyLong_FromLong(c);
}

/* validate(b) -> None or raises (TID-00020, TP-027) ----------------------
 * Binds the C reference's ostrakon_id_validate(): rejects any variant byte
 * that is not 0x01 (Standard) or 0x02 (HLC) with UnknownVariantError. */
static PyObject *py_validate(PyObject *self, PyObject *arg) {
    (void)self;
    Py_buffer buf;
    if (get_ostrakon_id_bytes(arg, &buf) < 0) return NULL;
    ostrakon_id_status_t st = ostrakon_id_validate((const uint8_t *)buf.buf);
    PyBuffer_Release(&buf);
    if (st != OSTRAKON_ID_OK) { raise_status(st, "ostrakon_id.validate"); return NULL; }
    Py_RETURN_NONE;
}

static PyObject *py_validate_min_timestamp(PyObject *self, PyObject *arg) {
    (void)self;
    Py_buffer buf;
    if (get_ostrakon_id_bytes(arg, &buf) < 0) return NULL;
    int ok = ostrakon_id_validate_min_timestamp((const uint8_t *)buf.buf);
    PyBuffer_Release(&buf);
    if (ok) Py_RETURN_TRUE;
    Py_RETURN_FALSE;
}

/* ---------- OstrakonHash bindings ---------- */

static ostrakon_hash_generator_t g_ostrakon_hash;

/* ostrakon_hash_hash_only(content) -> bytes (64-byte tail) */
static PyObject *py_ostrakon_hash_hash_only(PyObject *self, PyObject *arg) {
    (void)self;
    Py_buffer buf;
    if (PyObject_GetBuffer(arg, &buf, PyBUF_SIMPLE) < 0) return NULL;
    uint8_t tail[OSTRAKON_HASH_TAIL_BYTES];
    ostrakon_hash_hash_only((const uint8_t *)buf.buf, (size_t)buf.len, tail);
    PyBuffer_Release(&buf);
    return PyBytes_FromStringAndSize((const char *)tail, OSTRAKON_HASH_TAIL_BYTES);
}

/* Range-checked integer argument parsing (TID-00023).
 *
 * Parses `obj` as a Python int in [0, max] without any silent wrap. The
 * previous "K"/"I" PyArg_ParseTuple formats reduce their argument modulo
 * 2^64 / 2^32, so e.g. counter = 2^32 + 1 was accepted as 1 and a negative
 * timestamp became a huge unsigned value. Mirrors the Python reference
 * (ostrakon_hash.hash_at): non-int -> TypeError, out of range -> ValueError.
 * Returns 0 on success, -1 with an exception set on failure. */
static int parse_ranged_u64(PyObject *obj, unsigned long long max,
                            const char *name, unsigned long long *out) {
    if (!PyLong_Check(obj)) {
        PyErr_Format(PyExc_TypeError, "%s must be an int", name);
        return -1;
    }
    unsigned long long v = PyLong_AsUnsignedLongLong(obj);
    if (v == (unsigned long long)-1 && PyErr_Occurred()) {
        /* Negative or >= 2^64: report as a range error, not OverflowError,
         * so callers see the same class as the Python reference. */
        if (!PyErr_ExceptionMatches(PyExc_OverflowError)) return -1;
        PyErr_Clear();
        PyErr_Format(PyExc_ValueError, "%s out of range [0, %llu]", name, max);
        return -1;
    }
    if (v > max) {
        PyErr_Format(PyExc_ValueError, "%s out of range [0, %llu]", name, max);
        return -1;
    }
    *out = v;
    return 0;
}

/* ostrakon_hash_hash_at(content, timestamp_ms, counter) -> bytes (73 bytes)
 *
 * TID-00023: timestamp_ms and counter are range-checked before the call
 * (no mod-2^64 / mod-2^32 wrap), and the C status is checked so an error
 * can never return the uninitialised `out` buffer (seed_hash-0). */
static PyObject *py_ostrakon_hash_hash_at(PyObject *self, PyObject *args) {
    (void)self;
    Py_buffer buf;
    PyObject *ts_obj;
    PyObject *counter_obj;
    unsigned long long ts;
    unsigned long long counter;
    if (!PyArg_ParseTuple(args, "y*OO", &buf, &ts_obj, &counter_obj)) return NULL;
    if (parse_ranged_u64(ts_obj, OSTRAKON_HASH_MAX_TIMESTAMP_MS, "timestamp_ms", &ts) < 0 ||
        parse_ranged_u64(counter_obj, 0xFFFFULL, "counter", &counter) < 0) {
        PyBuffer_Release(&buf);
        return NULL;
    }
    uint8_t out[OSTRAKON_HASH_SIZE_BYTES];
    ostrakon_hash_status_t st = ostrakon_hash_hash_at((const uint8_t *)buf.buf, (size_t)buf.len,
                                                    (uint64_t)ts, (uint16_t)counter, out);
    PyBuffer_Release(&buf);
    if (st != OSTRAKON_HASH_OK) {
        /* Unreachable after the range checks above; kept so a future status
         * can never hand back uninitialised stack bytes. */
        if (st == OSTRAKON_HASH_E_RANGE) {
            PyErr_SetString(PyExc_ValueError, "timestamp_ms out of range");
        } else {
            PyErr_SetString(OstrakonIdError, "ostrakon_hash_hash_at failed");
        }
        return NULL;
    }
    return PyBytes_FromStringAndSize((const char *)out, OSTRAKON_HASH_SIZE_BYTES);
}

/* ostrakon_hash_new(content) -> bytes (73 bytes, uses module-level generator) */
static PyObject *py_ostrakon_hash_new(PyObject *self, PyObject *arg) {
    (void)self;
    Py_buffer buf;
    if (PyObject_GetBuffer(arg, &buf, PyBUF_SIMPLE) < 0) return NULL;
    uint8_t out[OSTRAKON_HASH_SIZE_BYTES];
    (void)pthread_mutex_lock(&g_hash_lock);
    ostrakon_hash_status_t st = ostrakon_hash_new(&g_ostrakon_hash, (const uint8_t *)buf.buf,
                                                (size_t)buf.len, out);
    (void)pthread_mutex_unlock(&g_hash_lock);
    PyBuffer_Release(&buf);
    if (st != OSTRAKON_HASH_OK) {
        PyErr_SetString(OstrakonIdError, "ostrakon_hash_new failed");
        return NULL;
    }
    return PyBytes_FromStringAndSize((const char *)out, OSTRAKON_HASH_SIZE_BYTES);
}

/* ostrakon_hash_encode_b64(b) -> str (98 chars) */
static PyObject *py_ostrakon_hash_encode_b64(PyObject *self, PyObject *arg) {
    (void)self;
    Py_buffer buf;
    if (PyObject_GetBuffer(arg, &buf, PyBUF_SIMPLE) < 0) return NULL;
    if (buf.len != OSTRAKON_HASH_SIZE_BYTES) {
        PyBuffer_Release(&buf);
        PyErr_SetString(InvalidEncodingError, "OstrakonHash must be 73 bytes");
        return NULL;
    }
    char out[OSTRAKON_HASH_ENCODED_LEN_B64];
    ostrakon_hash_encode_b64url((const uint8_t *)buf.buf, out);
    PyBuffer_Release(&buf);
    return PyUnicode_DecodeASCII(out, OSTRAKON_HASH_ENCODED_LEN_B64, NULL);
}

/* ostrakon_hash_decode_b64(s) -> bytes (73 bytes) */
static PyObject *py_ostrakon_hash_decode_b64(PyObject *self, PyObject *arg) {
    (void)self;
    if (!PyUnicode_Check(arg)) { PyErr_SetString(PyExc_TypeError, "expected str"); return NULL; }
    Py_ssize_t len;
    const char *s = PyUnicode_AsUTF8AndSize(arg, &len);
    if (!s) return NULL;
    if (len != OSTRAKON_HASH_ENCODED_LEN_B64) {
        PyErr_SetString(InvalidEncodingError, "Base64URL OstrakonHash must be 98 chars");
        return NULL;
    }
    uint8_t out[OSTRAKON_HASH_SIZE_BYTES];
    ostrakon_hash_status_t st = ostrakon_hash_decode_b64url(s, out);
    if (st != OSTRAKON_HASH_OK) {
        raise_hash_status(st, "ostrakon_hash_decode_b64");
        return NULL;
    }
    return PyBytes_FromStringAndSize((const char *)out, OSTRAKON_HASH_SIZE_BYTES);
}

/* ostrakon_hash_encode_b32(b) -> str (117 chars) */
static PyObject *py_ostrakon_hash_encode_b32(PyObject *self, PyObject *arg) {
    (void)self;
    Py_buffer buf;
    if (PyObject_GetBuffer(arg, &buf, PyBUF_SIMPLE) < 0) return NULL;
    if (buf.len != OSTRAKON_HASH_SIZE_BYTES) {
        PyBuffer_Release(&buf);
        PyErr_SetString(InvalidEncodingError, "OstrakonHash must be 73 bytes");
        return NULL;
    }
    char out[OSTRAKON_HASH_ENCODED_LEN_B32];
    ostrakon_hash_encode_crockford((const uint8_t *)buf.buf, out);
    PyBuffer_Release(&buf);
    return PyUnicode_DecodeASCII(out, OSTRAKON_HASH_ENCODED_LEN_B32, NULL);
}

/* ostrakon_hash_decode_b32(s) -> bytes (73 bytes) */
static PyObject *py_ostrakon_hash_decode_b32(PyObject *self, PyObject *arg) {
    (void)self;
    if (!PyUnicode_Check(arg)) { PyErr_SetString(PyExc_TypeError, "expected str"); return NULL; }
    Py_ssize_t len;
    const char *s = PyUnicode_AsUTF8AndSize(arg, &len);
    if (!s) return NULL;
    if (len != OSTRAKON_HASH_ENCODED_LEN_B32) {
        PyErr_SetString(InvalidEncodingError, "Crockford OstrakonHash must be 117 chars");
        return NULL;
    }
    uint8_t out[OSTRAKON_HASH_SIZE_BYTES];
    ostrakon_hash_status_t st = ostrakon_hash_decode_crockford(s, out);
    if (st != OSTRAKON_HASH_OK) {
        raise_hash_status(st, "ostrakon_hash_decode_b32");
        return NULL;
    }
    return PyBytes_FromStringAndSize((const char *)out, OSTRAKON_HASH_SIZE_BYTES);
}

/* ostrakon_hash_verify(raw, content) -> bool */
static PyObject *py_ostrakon_hash_verify(PyObject *self, PyObject *args) {
    (void)self;
    Py_buffer raw_buf, content_buf;
    if (!PyArg_ParseTuple(args, "y*y*", &raw_buf, &content_buf)) return NULL;
    int ok = 0;
    if (raw_buf.len == OSTRAKON_HASH_SIZE_BYTES) {
        ok = ostrakon_hash_verify((const uint8_t *)raw_buf.buf,
                                 (const uint8_t *)content_buf.buf,
                                 (size_t)content_buf.len);
    }
    PyBuffer_Release(&raw_buf);
    PyBuffer_Release(&content_buf);
    if (ok) Py_RETURN_TRUE;
    Py_RETURN_FALSE;
}

/* ostrakon_hash_validate(b) -> None or raises */
static PyObject *py_ostrakon_hash_validate(PyObject *self, PyObject *arg) {
    (void)self;
    Py_buffer buf;
    if (PyObject_GetBuffer(arg, &buf, PyBUF_SIMPLE) < 0) return NULL;
    ostrakon_hash_status_t st = (buf.len == OSTRAKON_HASH_SIZE_BYTES)
        ? ostrakon_hash_validate((const uint8_t *)buf.buf)
        : OSTRAKON_HASH_E_INVALID_LEN;
    PyBuffer_Release(&buf);
    if (st != OSTRAKON_HASH_OK) {
        raise_hash_status(st, "ostrakon_hash_validate");
        return NULL;
    }
    Py_RETURN_NONE;
}

/* Method table ----------------------------------------------------------- */
static PyMethodDef Methods[] = {
    {"new",          py_new,                              METH_NOARGS,  "Generate a Standard OstrakonID (41 bytes)."},
    {"new_hlc",      (PyCFunction)py_new_hlc,             METH_VARARGS | METH_KEYWORDS,
        "Generate an HLC OstrakonID. Optional 'observe=' is a 9-byte peer clock prefix."},
    {"encode_b64",   py_encode_b64,                       METH_O,       "Encode 41 bytes -> 55-char Base64URL."},
    {"decode_b64",   py_decode_b64,                       METH_O,       "Decode 55-char Base64URL -> 41 bytes."},
    {"encode_b32",   py_encode_b32,                       METH_O,       "Encode 41 bytes -> 66-char Crockford Base32."},
    {"decode_b32",   py_decode_b32,                       METH_O,       "Decode 66-char Crockford Base32 -> 41 bytes."},
    {"timestamp_ms", py_timestamp_ms,                     METH_O,       "Extract 48-bit timestamp (ms) from an OstrakonID."},
    {"variant",      py_variant,                          METH_O,       "Extract variant byte (0x01 or 0x02)."},
    {"counter",      py_counter,                          METH_O,       "Extract 16-bit counter."},
    {"validate",     py_validate,                         METH_O,       "Validate a 41-byte OstrakonID: raises UnknownVariantError unless the variant byte is 0x01 or 0x02."},
    {"validate_min_timestamp", py_validate_min_timestamp, METH_O,       "Non-normative defensive helper: returns True iff timestamp_ms >= MIN_TIMESTAMP_MS."},
    /* OstrakonHash */
    {"ostrakon_hash_hash_only",    py_ostrakon_hash_hash_only,    METH_O,       "SHAKE-256(content) truncated to 64 bytes."},
    {"ostrakon_hash_hash_at",      py_ostrakon_hash_hash_at,      METH_VARARGS, "ostrakon_hash_hash_at(content, timestamp_ms, counter) -> 73 bytes."},
    {"ostrakon_hash_new",          py_ostrakon_hash_new,          METH_O,       "Generate an OstrakonHash using the module-level generator (73 bytes)."},
    {"ostrakon_hash_encode_b64",   py_ostrakon_hash_encode_b64,   METH_O,       "Encode 73 bytes -> 98-char Base64URL."},
    {"ostrakon_hash_decode_b64",   py_ostrakon_hash_decode_b64,   METH_O,       "Decode 98-char Base64URL -> 73 bytes."},
    {"ostrakon_hash_encode_b32",   py_ostrakon_hash_encode_b32,   METH_O,       "Encode 73 bytes -> 117-char Crockford Base32."},
    {"ostrakon_hash_decode_b32",   py_ostrakon_hash_decode_b32,   METH_O,       "Decode 117-char Crockford Base32 -> 73 bytes."},
    {"ostrakon_hash_verify",       py_ostrakon_hash_verify,       METH_VARARGS, "ostrakon_hash_verify(raw, content) -> bool (constant-time tail compare)."},
    {"ostrakon_hash_validate",     py_ostrakon_hash_validate,     METH_O,       "Validate a 73-byte OstrakonHash buffer's length and variant."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef moduledef = {
    PyModuleDef_HEAD_INIT, "ostrakon_id_ext", NULL, -1, Methods
};

PyMODINIT_FUNC PyInit_ostrakon_id_ext(void) {
    ostrakon_id_std_init(&g_std);
    ostrakon_id_hlc_init(&g_hlc);
    ostrakon_hash_init(&g_ostrakon_hash);
    PyObject *m = PyModule_Create(&moduledef);
    if (!m) return NULL;
    OstrakonIdError = PyErr_NewException("ostrakon_id_ext.OstrakonIdError", NULL, NULL);
    Py_INCREF(OstrakonIdError);
    if (PyModule_AddObject(m, "OstrakonIdError", OstrakonIdError) < 0) {
        Py_DECREF(OstrakonIdError); Py_DECREF(m); return NULL;
    }
    /* Typed subclasses (TID-00020). Each is-a OstrakonIdError. */
    RngError = PyErr_NewException("ostrakon_id_ext.RngError", OstrakonIdError, NULL);
    Py_INCREF(RngError);
    if (PyModule_AddObject(m, "RngError", RngError) < 0) {
        Py_DECREF(RngError); Py_DECREF(m); return NULL;
    }
    InvalidEncodingError = PyErr_NewException("ostrakon_id_ext.InvalidEncodingError", OstrakonIdError, NULL);
    Py_INCREF(InvalidEncodingError);
    if (PyModule_AddObject(m, "InvalidEncodingError", InvalidEncodingError) < 0) {
        Py_DECREF(InvalidEncodingError); Py_DECREF(m); return NULL;
    }
    UnknownVariantError = PyErr_NewException("ostrakon_id_ext.UnknownVariantError", OstrakonIdError, NULL);
    Py_INCREF(UnknownVariantError);
    if (PyModule_AddObject(m, "UnknownVariantError", UnknownVariantError) < 0) {
        Py_DECREF(UnknownVariantError); Py_DECREF(m); return NULL;
    }
    HLCDriftError = PyErr_NewException("ostrakon_id_ext.HLCDriftError", OstrakonIdError, NULL);
    Py_INCREF(HLCDriftError);
    if (PyModule_AddObject(m, "HLCDriftError", HLCDriftError) < 0) {
        Py_DECREF(HLCDriftError); Py_DECREF(m); return NULL;
    }
    PyModule_AddIntConstant(m, "SIZE_BYTES",       OSTRAKON_ID_SIZE_BYTES);
    PyModule_AddIntConstant(m, "VARIANT_STANDARD", OSTRAKON_ID_VARIANT_STANDARD);
    PyModule_AddIntConstant(m, "VARIANT_HLC",      OSTRAKON_ID_VARIANT_HLC);
    PyModule_AddIntConstant(m, "ENCODED_LEN_B64",  OSTRAKON_ID_ENCODED_LEN_B64);
    PyModule_AddIntConstant(m, "ENCODED_LEN_B32",  OSTRAKON_ID_ENCODED_LEN_B32);
    /* Spec sec03 MUST: expose the drift bound (TID-00032, seed_id-9). */
    PyModule_AddIntConstant(m, "HLC_MAX_DRIFT_MS", OSTRAKON_ID_HLC_MAX_DRIFT_MS);
    PyModule_AddIntConstant(m, "OSTRAKON_HASH_SIZE_BYTES",     OSTRAKON_HASH_SIZE_BYTES);
    PyModule_AddIntConstant(m, "OSTRAKON_HASH_VARIANT",        OSTRAKON_HASH_VARIANT);
    PyModule_AddIntConstant(m, "OSTRAKON_HASH_ENCODED_LEN_B64",OSTRAKON_HASH_ENCODED_LEN_B64);
    PyModule_AddIntConstant(m, "OSTRAKON_HASH_ENCODED_LEN_B32",OSTRAKON_HASH_ENCODED_LEN_B32);
    {
        PyObject *min_ts = PyLong_FromUnsignedLongLong((unsigned long long)OSTRAKON_ID_MIN_TIMESTAMP_MS);
        if (min_ts) {
            PyModule_AddObject(m, "MIN_TIMESTAMP_MS", min_ts);
        }
    }
    return m;
}
