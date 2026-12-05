/* SPDX-License-Identifier: Apache-2.0 */

/*
 * ostrakon_seal_ext.c — CPython extension binding for the OstrakonSeal C reference.
 *
 * Mirrors the API surface of ostrakon-seal/python/ostrakon_seal.py but routes
 * every call into the C reference (../c/ostrakon_seal.c +
 * ../../common/c/hkdf_sha3.c) for an order-of-magnitude speedup over the
 * pure-Python kyber-py path.
 *
 * Functions exposed:
 *   generate_keypair(suite=0x01) -> (sk_bytes, pk_bytes)
 *   generate_keypair_hybrid() -> (sk_bytes, pk_bytes)            # suite 0x06
 *   generate_keypair_hybrid_from_seed(seed96) -> (sk_bytes, pk_bytes)
 *   encrypt(pt, pk_bytes, suite=0x01, ad=b"", ts_ms=None, counter=0) -> envelope
 *   decrypt(envelope, sk_bytes, expected_ad=b"", legacy_expanded=False,
 *           suite=None) -> plaintext
 *   peek_header(envelope) -> dict
 *   peek_ad(envelope) -> bytes   (UNAUTHENTICATED until decrypt; TSEAL-00047)
 *   validate(envelope) -> bool
 *   validate_min_timestamp(envelope, min_ms) -> bool
 *
 * There is no clock hook (TESS-00062): pass ts_ms to encrypt() for a fixed
 * timestamp. The module is built with -fvisibility=hidden, so PyInit_* is
 * its only exported symbol.
 *
 * Sizes match ostrakon_seal.h. Errors raise OstrakonSealError (sub-classed per
 * status code: UnknownVariant, UnknownSuite, InvalidLength, DecryptionError,
 * BadKey).
 *
 * Raw key bytes carry no suite tag in this binding. decrypt(suite=...) names
 * the key's suite and gets the Python reference's BadKey on a mismatch;
 * without it the key adopts the envelope header's suite (TSEAL-00036) — see
 * py_decrypt. Keygen, encrypt and decrypt release the GIL when every input
 * buffer is read-only (TSEAL-00084).
 *
 * Hybrid suite 0x06 (TSEAL-00034): the same encrypt()/decrypt() entry points
 * route to the C library's ostrakon_seal_*_hybrid functions when the recipient
 * key (encrypt) or the envelope header (decrypt) is the 1600-byte hybrid pk /
 * 0x06 header. The 0x06 KEM_CT on the wire is 1600 B (ml_kem_ct 1568 ||
 * x25519_eph_pk 32). Hybrid private keys are 3200 B, hybrid public keys 1600 B;
 * suite is inferred from key length on encrypt and from the header on decrypt.
 */
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include "ostrakon_seal.h"

#include <openssl/crypto.h>

static PyObject *OstrakonSealError;
static PyObject *UnknownVariantError;
static PyObject *UnknownSuiteError;
static PyObject *InvalidLengthError;
static PyObject *DecryptionError;
static PyObject *BadKeyError;

static int raise_status(int rc, const char *where) {
    PyObject *exc = OstrakonSealError;
    const char *msg = "unexpected status";
    switch (rc) {
        case OSTRAKON_SEAL_OK:                 return 0;
        case OSTRAKON_SEAL_E_INVALID_LEN:      exc = InvalidLengthError; msg = "invalid length"; break;
        case OSTRAKON_SEAL_E_UNKNOWN_VARIANT:  exc = UnknownVariantError; msg = "unknown variant byte"; break;
        case OSTRAKON_SEAL_E_UNKNOWN_SUITE:    exc = UnknownSuiteError; msg = "unknown suite byte"; break;
        case OSTRAKON_SEAL_E_DECRYPT_FAILED:   exc = DecryptionError; msg = "envelope failed authentication"; break;
        case OSTRAKON_SEAL_E_RNG:              msg = "CSPRNG failure"; break;
        case OSTRAKON_SEAL_E_BUF_TOO_SMALL:    msg = "output buffer too small"; break;
        /* BAD_KEY covers a malformed key (wrong length, coefficient >= q,
         * low-order X25519 half) as well as a suite/key mismatch
         * (seal-kem-input-validation-6). */
        case OSTRAKON_SEAL_E_BAD_KEY:          exc = BadKeyError; msg = "bad key"; break;
        case OSTRAKON_SEAL_E_INTERNAL:         msg = "internal error"; break;
        case OSTRAKON_SEAL_E_CLOCK_RANGE:      msg = "clock reading outside the 48-bit timestamp range"; break;
        default:                               break;
    }
    PyErr_Format(exc, "%s: %s (rc=%d)", where, msg, rc);
    return -1;
}

/* ---------------------------------------------------------------------------
 * Argument handling (TSEAL-00084, seal-c-family-9): match the Python
 * reference. An unallocated suite is UnknownSuite (not OverflowError), a
 * counter outside 0..0xFFFF or a timestamp outside 0..2^48-1 is
 * InvalidLength (ostrakon_seal.py _pack_header), never a silent wrap.
 * ------------------------------------------------------------------------- */

static int suite_allocated(long v) {
    return v == OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM
        || v == OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA
        || v == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
}

/* PyArg "O&" converter: an allocated v1 suite byte into a uint8_t. */
static int convert_suite(PyObject *obj, void *out) {
    if (!PyLong_Check(obj)) {
        PyErr_SetString(PyExc_TypeError, "suite must be an int");
        return 0;
    }
    int overflow = 0;
    long v = PyLong_AsLongAndOverflow(obj, &overflow);
    if (v == -1 && PyErr_Occurred()) return 0;
    if (overflow || !suite_allocated(v)) {
        PyErr_SetString(UnknownSuiteError, "suite is not allocated (v1: 0x01, 0x02, 0x06)");
        return 0;
    }
    *(uint8_t *) out = (uint8_t) v;
    return 1;
}

/* An int in [0, max]; anything else in range terms is InvalidLength. */
static int int_in_range(PyObject *obj, unsigned long long max, const char *what,
                        unsigned long long *out) {
    if (!PyLong_Check(obj)) {
        PyErr_Format(PyExc_TypeError, "%s must be an int", what);
        return -1;
    }
    int overflow = 0;
    long long v = PyLong_AsLongLongAndOverflow(obj, &overflow);
    if (v == -1 && PyErr_Occurred()) return -1;
    if (overflow || v < 0 || (unsigned long long) v > max) {
        PyErr_Format(InvalidLengthError, "%s must be in 0..%llu", what, max);
        return -1;
    }
    *out = (unsigned long long) v;
    return 0;
}

/* ---------------------------------------------------------------------------
 * GIL (TSEAL-00084, seal-c-family-9). Keygen, encrypt and decrypt run with
 * the GIL released, so other Python threads keep running during the KEM and
 * AEAD work. The C library keeps no shared mutable state on these paths
 * (the clock override exists only in test-seam builds).
 *
 * The GIL is released only when every input buffer is exported by an exact
 * `bytes` object (PyBytes_CheckExact on Py_buffer.obj), which is immutable.
 * Py_buffer.readonly is NOT enough: a read-only memoryview over a bytearray
 * (memoryview(ba).toreadonly()) has readonly=1, yet any Python thread can
 * still change the bytearray in place while the C library runs (the export
 * only blocks resizing). Every other exporter (bytearray, mmap, memoryview
 * of any kind, bytes subclasses, other buffer objects) keeps the GIL for the
 * whole call, so no Python thread can change the bytes while the C library
 * reads them more than once (the AD and the envelope regions are each read
 * by both the AEAD and the commitment). Native threads that write the
 * memory without the GIL are outside what any binding can prevent. The
 * Python reference gets the same guarantee by copying with bytes(); this
 * binding avoids the copy, which for a 4 GiB input would double the memory.
 * ------------------------------------------------------------------------- */

static PyThreadState *release_gil_if(int ok) {
    return ok ? PyEval_SaveThread() : NULL;
}

static void reacquire_gil(PyThreadState *ts) {
    if (ts) PyEval_RestoreThread(ts);
}

/* A Py_buffer that may be absent (optional argument not given). The test is
 * `obj`, not `buf`: a zero-length exporter may hand out buf == NULL and
 * must still be released (seal-c-family-9). */
static int buf_given(const Py_buffer *b) { return b->obj != NULL; }

static void release_opt(Py_buffer *b) {
    if (buf_given(b)) PyBuffer_Release(b);
}

/* True when the buffer is absent or exported by an exact, immutable `bytes`
 * object: only then may the call run without the GIL (see "GIL" above). */
static int buf_immutable(const Py_buffer *b) {
    return !buf_given(b) || PyBytes_CheckExact(b->obj);
}

/* ---------------------------------------------------------------------------
 * Keys (TSEAL-00056): the seed is the only private-key form this binding
 * hands out or accepts by default. sk_bytes everywhere below is the 64-byte
 * FIPS 203 seed (d || z) for suites 0x01/0x02, or the 96-byte hybrid seed
 * (d || z || X25519 scalar) for suite 0x06. The expanded key exists only
 * inside the C structs for the duration of one call.
 * ------------------------------------------------------------------------- */

static size_t seed_len_for(uint8_t suite) {
    return suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM
        ? (size_t) OSTRAKON_SEAL_HYBRID_SEED_BYTES
        : (size_t) OSTRAKON_SEAL_MLKEM1024_SEED_BYTES;
}

/* Derive the public key from `seed` under `suite` into `pk` (room for
 * OSTRAKON_SEAL_HYBRID_PK_BYTES), setting *pk_len. Pure C: callable without
 * the GIL. The expanded private key is wiped before returning. */
static int pk_from_seed(uint8_t suite, const uint8_t *seed, size_t seed_len,
                        uint8_t *pk, size_t *pk_len) {
    int rc;
    if (suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM) {
        ostrakon_seal_priv_hybrid_t priv = {0};
        ostrakon_seal_pub_hybrid_t  pub = {0};
        rc = ostrakon_seal_keypair_hybrid_from_seed(seed, seed_len, &priv, &pub);
        ostrakon_seal_zeroize_priv_hybrid(&priv);
        if (rc == OSTRAKON_SEAL_OK) {
            memcpy(pk, pub.pk, OSTRAKON_SEAL_HYBRID_PK_BYTES);
            *pk_len = OSTRAKON_SEAL_HYBRID_PK_BYTES;
        }
    } else {
        ostrakon_seal_priv_t priv = {0};
        ostrakon_seal_pub_t  pub = {0};
        rc = ostrakon_seal_keypair_from_seed(suite, seed, seed_len, &priv, &pub);
        ostrakon_seal_zeroize_priv(&priv);
        if (rc == OSTRAKON_SEAL_OK) {
            memcpy(pk, pub.pk, OSTRAKON_SEAL_MLKEM1024_PK_BYTES);
            *pk_len = OSTRAKON_SEAL_MLKEM1024_PK_BYTES;
        }
    }
    return rc;
}

/* Build the (seed, pk) tuple. Every path drops its own references: the
 * tuple holds the only ones (seal-c-family-1, pinned by the refcount test). */
static PyObject *pair_tuple(const uint8_t *seed, size_t seed_len,
                            const uint8_t *pk, size_t pk_len) {
    PyObject *sk_obj = PyBytes_FromStringAndSize((const char *) seed, (Py_ssize_t) seed_len);
    if (!sk_obj) return NULL;
    PyObject *pk_obj = PyBytes_FromStringAndSize((const char *) pk, (Py_ssize_t) pk_len);
    if (!pk_obj) { Py_DECREF(sk_obj); return NULL; }
    PyObject *out = PyTuple_Pack(2, sk_obj, pk_obj);
    Py_DECREF(sk_obj);
    Py_DECREF(pk_obj);
    return out;
}

/* Derive pk from a caller's seed buffer under `suite` and return (seed, pk). */
static PyObject *pair_from_seed_buf(uint8_t suite, Py_buffer *seed_buf, const char *where) {
    uint8_t pk[OSTRAKON_SEAL_HYBRID_PK_BYTES];
    size_t pk_len = 0;
    PyThreadState *ts = release_gil_if(buf_immutable(seed_buf));
    int rc = pk_from_seed(suite, (const uint8_t *) seed_buf->buf, (size_t) seed_buf->len,
                          pk, &pk_len);
    reacquire_gil(ts);
    if (rc != OSTRAKON_SEAL_OK) { raise_status(rc, where); return NULL; }
    return pair_tuple((const uint8_t *) seed_buf->buf, (size_t) seed_buf->len, pk, pk_len);
}

/* Fresh seed from the CSPRNG, then the keypair it determines. */
static PyObject *fresh_pair(uint8_t suite, const char *where) {
    uint8_t seed[OSTRAKON_SEAL_HYBRID_SEED_BYTES];
    uint8_t pk[OSTRAKON_SEAL_HYBRID_PK_BYTES];
    size_t n = seed_len_for(suite);
    size_t pk_len = 0;
    PyThreadState *ts = release_gil_if(1);
    int rc = ostrakon_seal_generate_seed(suite, seed, n);
    if (rc == OSTRAKON_SEAL_OK) rc = pk_from_seed(suite, seed, n, pk, &pk_len);
    reacquire_gil(ts);
    PyObject *out = NULL;
    if (rc != OSTRAKON_SEAL_OK) raise_status(rc, where);
    else out = pair_tuple(seed, n, pk, pk_len);
    OPENSSL_cleanse(seed, sizeof(seed));
    return out;
}

/* generate_keypair(suite=0x01) -> (seed, pk_bytes) */
static PyObject *py_generate_keypair(PyObject *self, PyObject *args, PyObject *kwds) {
    (void)self;
    static char *kwlist[] = {"suite", NULL};
    uint8_t suite = OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "|O&", kwlist, convert_suite, &suite)) return NULL;
    return fresh_pair(suite, "generate_keypair");
}

/* generate_keypair_hybrid() -> (seed[96], pk_bytes[1600])  (suite 0x06)
 *
 * pk = ML-KEM-1024 pk (1568) || X25519 pk (32) = 1600 B. The seed comes from
 * the C library, i.e. OpenSSL RAND_priv_bytes (OpenSSL's private DRBG,
 * seeded and reseeded from the OS; TSEAL-00093). */
static PyObject *py_generate_keypair_hybrid(PyObject *self, PyObject *args) {
    (void)self; (void)args;
    return fresh_pair(OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM,
                      "generate_keypair_hybrid");
}

/* keypair_from_seed(seed, suite=0x01) -> (seed, pk_bytes)
 *
 * 64-byte seed for 0x01/0x02, 96-byte seed for 0x06. Any other length,
 * including an expanded 3168/3200-byte key, raises BadKey. */
static PyObject *py_keypair_from_seed(PyObject *self, PyObject *args, PyObject *kwds) {
    (void)self;
    static char *kwlist[] = {"seed", "suite", NULL};
    Py_buffer seed_buf;
    uint8_t suite = OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "y*|O&", kwlist,
                                     &seed_buf, convert_suite, &suite)) return NULL;
    PyObject *out = pair_from_seed_buf(suite, &seed_buf, "keypair_from_seed");
    PyBuffer_Release(&seed_buf);
    return out;
}

/* generate_keypair_hybrid_from_seed(seed) -> (seed[96], pk_bytes[1600])
 *
 * seed = ML-KEM-1024 seed (d || z, 64 B) || X25519 scalar (32 B) = 96 B,
 * matching the Python/Go/Rust ordering. */
static PyObject *py_generate_keypair_hybrid_from_seed(PyObject *self, PyObject *arg) {
    (void)self;
    Py_buffer seed_buf;
    if (PyObject_GetBuffer(arg, &seed_buf, PyBUF_SIMPLE) != 0) return NULL;
    PyObject *out = pair_from_seed_buf(OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM,
                                       &seed_buf, "generate_keypair_hybrid_from_seed");
    PyBuffer_Release(&seed_buf);
    return out;
}

/* encrypt(pt, pk_bytes, suite=0x01, ad=b"", ts_ms=None, counter=0) -> envelope
 *
 * Check order follows ostrakon_seal.py _encrypt: suite (UnknownSuite), key
 * (BadKey), plaintext/AD length, then timestamp/counter (InvalidLength). */
static PyObject *py_encrypt(PyObject *self, PyObject *args, PyObject *kwds) {
    (void)self;
    static char *kwlist[] = {
        "pt", "pk_bytes", "suite", "ad", "ts_ms", "counter", NULL
    };
    Py_buffer pt_buf;
    Py_buffer pk_buf;
    Py_buffer ad_buf = {0};
    uint8_t suite = OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM;
    PyObject *ts_obj = Py_None;
    PyObject *ctr_obj = NULL;
    PyObject *out_obj = NULL;

    if (!PyArg_ParseTupleAndKeywords(args, kwds, "y*y*|O&y*OO", kwlist,
                                     &pt_buf, &pk_buf, convert_suite, &suite,
                                     &ad_buf, &ts_obj, &ctr_obj)) {
        return NULL;
    }
    const int ad_given = buf_given(&ad_buf);
    const size_t ad_len = ad_given ? (size_t) ad_buf.len : 0;
    const uint8_t *ad = ad_given && ad_len > 0 ? (const uint8_t *) ad_buf.buf : NULL;

    /* Raw pk bytes carry no suite tag, so suite/key consistency is the key
     * length: a 1600-byte hybrid key under 0x01/0x02, or a 1568-byte key
     * under 0x06, is BadKey (the Python reference's pub.suite != suite). */
    int is_hybrid = (suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM);
    size_t want_pk = is_hybrid ? (size_t) OSTRAKON_SEAL_HYBRID_PK_BYTES
                               : (size_t) OSTRAKON_SEAL_MLKEM1024_PK_BYTES;
    if ((size_t) pk_buf.len != want_pk) {
        PyErr_Format(BadKeyError,
                     "encrypt: recipient public key is %zd bytes; suite 0x%02x needs %zu",
                     pk_buf.len, (unsigned) suite, want_pk);
        goto out;
    }

    size_t out_cap = is_hybrid
        ? ostrakon_seal_encrypt_hybrid_output_size((size_t) pt_buf.len, ad_len)
        : ostrakon_seal_encrypt_output_size((size_t) pt_buf.len, ad_len);
    /* TSEAL-00051: the size predicate returns 0 for a plaintext above 2^32,
     * an AD above 64 KiB, or a size that does not fit in size_t. Refuse
     * those (and anything a bytes object cannot hold) before allocating the
     * output or doing any KEM/AEAD work. */
    if (out_cap == 0 || out_cap > (size_t) PY_SSIZE_T_MAX) {
        PyErr_SetString(InvalidLengthError,
                        "invalid length (plaintext > 2^32 bytes or AD > 65536 bytes)");
        goto out;
    }

    uint64_t ts_ms = UINT64_MAX;   /* the C library reads the clock */
    if (ts_obj != Py_None) {
        unsigned long long v;
        if (int_in_range(ts_obj, (1ULL << 48) - 1, "ts_ms", &v) != 0) goto out;
        ts_ms = (uint64_t) v;
    }
    uint16_t counter = 0;
    if (ctr_obj != NULL) {
        unsigned long long v;
        if (int_in_range(ctr_obj, 0xFFFFULL, "counter", &v) != 0) goto out;
        counter = (uint16_t) v;
    }

    out_obj = PyBytes_FromStringAndSize(NULL, (Py_ssize_t) out_cap);
    if (!out_obj) goto out;
    uint8_t *out_ptr = (uint8_t *) PyBytes_AS_STRING(out_obj);
    size_t out_len = out_cap;
    int rc;
    PyThreadState *ts = release_gil_if(buf_immutable(&pt_buf) && buf_immutable(&pk_buf)
                                       && buf_immutable(&ad_buf));
    if (is_hybrid) {
        ostrakon_seal_pub_hybrid_t pub;
        pub.suite = OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
        memcpy(pub.pk, pk_buf.buf, OSTRAKON_SEAL_HYBRID_PK_BYTES);
        rc = ostrakon_seal_encrypt_hybrid(
            (const uint8_t *) pt_buf.buf, (size_t) pt_buf.len, &pub,
            ad, ad_len, ts_ms, counter, out_ptr, out_cap, &out_len);
    } else {
        ostrakon_seal_pub_t pub;
        pub.suite = suite;
        memcpy(pub.pk, pk_buf.buf, OSTRAKON_SEAL_MLKEM1024_PK_BYTES);
        rc = ostrakon_seal_encrypt(
            (const uint8_t *) pt_buf.buf, (size_t) pt_buf.len, &pub, suite,
            ad, ad_len, ts_ms, counter, out_ptr, out_cap, &out_len);
    }
    reacquire_gil(ts);
    if (rc != OSTRAKON_SEAL_OK) {
        Py_CLEAR(out_obj);
        raise_status(rc, "encrypt");
        goto out;
    }
    if ((size_t) PyBytes_GET_SIZE(out_obj) != out_len) {
        _PyBytes_Resize(&out_obj, (Py_ssize_t) out_len);   /* NULL on failure */
    }
out:
    PyBuffer_Release(&pt_buf);
    PyBuffer_Release(&pk_buf);
    release_opt(&ad_buf);
    return out_obj;
}

/* decrypt(envelope, sk_bytes, expected_ad=b"", legacy_expanded=False, suite=None)
 *     -> plaintext
 *
 * Check order follows ostrakon_seal.py decrypt: the header is parsed first
 * (UnknownVariant / UnknownSuite / InvalidLength, whatever the key), then
 * suite/key consistency (BadKey), then the key itself, then the envelope
 * body. Before TSEAL-00084 a 96-byte hybrid seed made every structurally
 * broken envelope report "sk must be 3168 bytes" (seal-kem-input-validation-6).
 *
 * Raw key bytes carry no suite tag. `suite` is the key's suite, as the
 * Python reference's PrivateKey carries it: when given, an envelope of any
 * other suite is BadKey before any KEM work (seal-interop-matrix-4). When
 * omitted, the key adopts the header's suite (TSEAL-00036); the hybrid and
 * non-hybrid seeds differ in length, so a 0x06 envelope with a 64-byte seed,
 * or a 0x01/0x02 envelope with a 96-byte seed, is still BadKey, but 0x01
 * and 0x02 cannot be told apart without `suite` (the same ML-KEM-1024 seed
 * is valid under both). */
static PyObject *py_decrypt(PyObject *self, PyObject *args, PyObject *kwds) {
    (void)self;
    static char *kwlist[] = {"envelope", "sk_bytes", "expected_ad", "legacy_expanded",
                             "suite", NULL};
    Py_buffer env_buf;
    Py_buffer sk_buf;
    Py_buffer ad_buf = {0};
    int legacy_expanded = 0;
    PyObject *suite_obj = Py_None;
    PyObject *out_obj = NULL;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "y*y*|y*pO", kwlist,
                                     &env_buf, &sk_buf, &ad_buf, &legacy_expanded,
                                     &suite_obj)) return NULL;
    const int ad_given = buf_given(&ad_buf);
    const size_t ad_len = ad_given ? (size_t) ad_buf.len : 0;
    const uint8_t *ad = ad_given && ad_len > 0 ? (const uint8_t *) ad_buf.buf : NULL;

    uint8_t key_suite = 0;
    int key_suite_given = suite_obj != Py_None;
    if (key_suite_given && !convert_suite(suite_obj, &key_suite)) goto out;

    /* 1. Header: structural errors first, independent of the key. */
    ostrakon_seal_header_t hdr = {0};
    int prc = ostrakon_seal_peek_header((const uint8_t *) env_buf.buf,
                                        (size_t) env_buf.len, &hdr);
    if (prc != OSTRAKON_SEAL_OK) { raise_status(prc, "decrypt"); goto out; }

    /* 2. Suite/key consistency: structural BadKey on the public suite byte. */
    if (key_suite_given && key_suite != hdr.suite) {
        PyErr_Format(BadKeyError,
                     "decrypt: private key suite 0x%02x != envelope header suite 0x%02x",
                     (unsigned) key_suite, (unsigned) hdr.suite);
        goto out;
    }
    const int is_hybrid = hdr.suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;

    /* TSEAL-00051: an envelope longer than any well-formed one (2^32-byte
     * plaintext plus maximum header/KEM_CT/AD/nonce/tag/commit) is refused
     * before the output buffer is allocated. The C library additionally
     * rejects any AEAD ciphertext above 2^32 bytes as INVALID_LEN. */
    if ((uint64_t) env_buf.len > OSTRAKON_SEAL_MAX_ENVELOPE_LEN) {
        PyErr_SetString(InvalidLengthError, "invalid length (envelope exceeds the v1 maximum)");
        goto out;
    }

    /* Output capacity: the envelope size bounds the plaintext. */
    size_t cap = (size_t) env_buf.len;
    out_obj = PyBytes_FromStringAndSize(NULL, (Py_ssize_t) cap);
    if (!out_obj) goto out;
    uint8_t *out_ptr = (uint8_t *) PyBytes_AS_STRING(out_obj);
    size_t out_len = cap;

    /* 3. Key, then 4. the C library's decrypt (which re-parses the header and
     * re-checks priv->suite against it). TSEAL-00056: sk_bytes is the seed;
     * an expanded key loads only with legacy_expanded=True. */
    ostrakon_seal_priv_t priv_nh = {0};
    ostrakon_seal_priv_hybrid_t priv_h = {0};
    const char *where = "decrypt";
    int rc;
    PyThreadState *ts = release_gil_if(buf_immutable(&env_buf) && buf_immutable(&sk_buf)
                                       && buf_immutable(&ad_buf));
    if (is_hybrid) {
        rc = legacy_expanded
            ? ostrakon_seal_priv_hybrid_from_expanded_legacy(
                  (const uint8_t *) sk_buf.buf, (size_t) sk_buf.len, &priv_h, NULL)
            : ostrakon_seal_keypair_hybrid_from_seed(
                  (const uint8_t *) sk_buf.buf, (size_t) sk_buf.len, &priv_h, NULL);
        if (rc == OSTRAKON_SEAL_OK) {
            rc = ostrakon_seal_decrypt_hybrid(
                (const uint8_t *) env_buf.buf, (size_t) env_buf.len, &priv_h,
                ad, ad_len, out_ptr, cap, &out_len);
        } else {
            where = legacy_expanded ? "decrypt (legacy expanded key)" : "decrypt (seed)";
        }
    } else {
        rc = legacy_expanded
            ? ostrakon_seal_priv_from_expanded_legacy(
                  hdr.suite, (const uint8_t *) sk_buf.buf, (size_t) sk_buf.len, &priv_nh, NULL)
            : ostrakon_seal_keypair_from_seed(
                  hdr.suite, (const uint8_t *) sk_buf.buf, (size_t) sk_buf.len, &priv_nh, NULL);
        if (rc == OSTRAKON_SEAL_OK) {
            rc = ostrakon_seal_decrypt(
                (const uint8_t *) env_buf.buf, (size_t) env_buf.len, &priv_nh,
                ad, ad_len, out_ptr, cap, &out_len);
        } else {
            where = legacy_expanded ? "decrypt (legacy expanded key)" : "decrypt (seed)";
        }
    }
    ostrakon_seal_zeroize_priv(&priv_nh);
    ostrakon_seal_zeroize_priv_hybrid(&priv_h);
    reacquire_gil(ts);
    if (rc != OSTRAKON_SEAL_OK) {
        Py_CLEAR(out_obj);
        raise_status(rc, where);
        goto out;
    }
    _PyBytes_Resize(&out_obj, (Py_ssize_t) out_len);   /* NULL on failure */
out:
    PyBuffer_Release(&env_buf);
    PyBuffer_Release(&sk_buf);
    release_opt(&ad_buf);
    return out_obj;
}

/* peek_header(envelope) -> dict */
static PyObject *py_peek_header(PyObject *self, PyObject *arg) {
    (void)self;
    Py_buffer env_buf;
    if (PyObject_GetBuffer(arg, &env_buf, PyBUF_SIMPLE) != 0) return NULL;
    ostrakon_seal_header_t h = {0};
    int rc = ostrakon_seal_peek_header((const uint8_t *) env_buf.buf, (size_t) env_buf.len, &h);
    PyBuffer_Release(&env_buf);
    if (rc != OSTRAKON_SEAL_OK) { raise_status(rc, "peek_header"); return NULL; }
    return Py_BuildValue("{s:K,s:i,s:i,s:i,s:i,s:I}",
        "timestamp_ms", (unsigned long long) h.timestamp_ms,
        "variant", (int) h.variant,
        "suite", (int) h.suite,
        "counter", (int) h.counter,
        "kem_ct_len", (int) h.kem_ct_len,
        "ad_len", (unsigned int) h.ad_len);
}

/* peek_ad(envelope) -> bytes
 *
 * Structural AD peek (TSEAL-00047): returns a copy of the cleartext-on-wire
 * associated-data bytes WITHOUT decrypting — the routing-before-decrypt
 * companion to peek_header(). Canonical use: OstrakonID-as-AD routing.
 *
 * WARNING: the returned bytes are UNAUTHENTICATED until decrypt() succeeds —
 * every byte is attacker-controlled. Routing/lookup only.
 *
 * Rejects exactly what ostrakon_seal_peek_ad() rejects: everything
 * peek_header rejects (unknown variant/suite, bad declared lengths) plus
 * InvalidLength when the declared AD region extends past the envelope
 * (truncated input). */
static PyObject *py_peek_ad(PyObject *self, PyObject *arg) {
    (void)self;
    Py_buffer env_buf;
    if (PyObject_GetBuffer(arg, &env_buf, PyBUF_SIMPLE) != 0) return NULL;
    const uint8_t *ad = NULL;
    uint32_t ad_len = 0;
    int rc = ostrakon_seal_peek_ad((const uint8_t *) env_buf.buf, (size_t) env_buf.len,
                             &ad, &ad_len);
    if (rc != OSTRAKON_SEAL_OK) {
        PyBuffer_Release(&env_buf);
        raise_status(rc, "peek_ad");
        return NULL;
    }
    /* PyBytes copies, so the zero-copy C pointer never outlives env_buf. */
    PyObject *out = PyBytes_FromStringAndSize((const char *) ad, (Py_ssize_t) ad_len);
    PyBuffer_Release(&env_buf);
    return out;
}

/* validate(envelope) -> bool */
static PyObject *py_validate(PyObject *self, PyObject *arg) {
    (void)self;
    Py_buffer env_buf;
    if (PyObject_GetBuffer(arg, &env_buf, PyBUF_SIMPLE) != 0) return NULL;
    int ok = ostrakon_seal_validate((const uint8_t *) env_buf.buf, (size_t) env_buf.len);
    PyBuffer_Release(&env_buf);
    if (ok) Py_RETURN_TRUE;
    Py_RETURN_FALSE;
}

/* validate_min_timestamp(envelope, min_ms) -> bool */
static PyObject *py_validate_min_timestamp(PyObject *self, PyObject *args) {
    (void)self;
    Py_buffer env_buf;
    unsigned long long min_ms;
    if (!PyArg_ParseTuple(args, "y*K", &env_buf, &min_ms)) return NULL;
    int ok = ostrakon_seal_validate_min_timestamp((const uint8_t *) env_buf.buf, (size_t) env_buf.len, (uint64_t) min_ms);
    PyBuffer_Release(&env_buf);
    if (ok) Py_RETURN_TRUE;
    Py_RETURN_FALSE;
}

static PyMethodDef Methods[] = {
    {"generate_keypair", (PyCFunction) py_generate_keypair, METH_VARARGS | METH_KEYWORDS,
     "generate_keypair(suite=0x01) -> (seed, pk_bytes); seed is 64 B (96 B for 0x06)"},
    {"generate_keypair_hybrid", py_generate_keypair_hybrid, METH_NOARGS,
     "generate_keypair_hybrid() -> (seed[96], pk_bytes[1600])  (suite 0x06)"},
    {"keypair_from_seed", (PyCFunction) py_keypair_from_seed, METH_VARARGS | METH_KEYWORDS,
     "keypair_from_seed(seed, suite=0x01) -> (seed, pk_bytes); a non-seed raises BadKey"},
    {"generate_keypair_hybrid_from_seed", py_generate_keypair_hybrid_from_seed, METH_O,
     "generate_keypair_hybrid_from_seed(seed[96]) -> (seed[96], pk_bytes[1600])"},
    {"encrypt", (PyCFunction) py_encrypt, METH_VARARGS | METH_KEYWORDS,
     "encrypt(pt, pk_bytes, suite=0x01, ad=b\"\", ts_ms=None, counter=0) -> envelope"},
    {"decrypt", (PyCFunction) py_decrypt, METH_VARARGS | METH_KEYWORDS,
     "decrypt(envelope, sk_bytes, expected_ad=b\"\", legacy_expanded=False, suite=None) "
     "-> plaintext; sk_bytes is the seed unless legacy_expanded=True; suite is the "
     "key's suite (an envelope of another suite raises BadKey)"},
    {"peek_header", py_peek_header, METH_O,
     "peek_header(envelope) -> dict (structural; does NOT authenticate)"},
    {"peek_ad", py_peek_ad, METH_O,
     "peek_ad(envelope) -> bytes (structural; UNAUTHENTICATED until decrypt() "
     "succeeds — attacker-controlled; routing/lookup only)"},
    {"validate", py_validate, METH_O,
     "validate(envelope) -> bool (structural; does NOT authenticate)"},
    {"validate_min_timestamp", py_validate_min_timestamp, METH_VARARGS,
     "validate_min_timestamp(envelope, min_ms) -> bool"},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef ostrakon_seal_ext_module = {
    PyModuleDef_HEAD_INIT,
    "ostrakon_seal_ext",
    "CPython extension for OstrakonSeal v1 — wraps the C reference.",
    -1,
    Methods,
    NULL, NULL, NULL, NULL
};

PyMODINIT_FUNC PyInit_ostrakon_seal_ext(void) {
    PyObject *m = PyModule_Create(&ostrakon_seal_ext_module);
    if (!m) return NULL;

    OstrakonSealError = PyErr_NewException("ostrakon_seal_ext.OstrakonSealError", NULL, NULL);
    UnknownVariantError = PyErr_NewException("ostrakon_seal_ext.UnknownVariant", OstrakonSealError, NULL);
    UnknownSuiteError = PyErr_NewException("ostrakon_seal_ext.UnknownSuite", OstrakonSealError, NULL);
    InvalidLengthError = PyErr_NewException("ostrakon_seal_ext.InvalidLength", OstrakonSealError, NULL);
    DecryptionError = PyErr_NewException("ostrakon_seal_ext.DecryptionError", OstrakonSealError, NULL);
    BadKeyError = PyErr_NewException("ostrakon_seal_ext.BadKey", OstrakonSealError, NULL);
    Py_INCREF(OstrakonSealError);
    Py_INCREF(UnknownVariantError);
    Py_INCREF(UnknownSuiteError);
    Py_INCREF(InvalidLengthError);
    Py_INCREF(DecryptionError);
    Py_INCREF(BadKeyError);
    PyModule_AddObject(m, "OstrakonSealError", OstrakonSealError);
    PyModule_AddObject(m, "UnknownVariant", UnknownVariantError);
    PyModule_AddObject(m, "UnknownSuite", UnknownSuiteError);
    PyModule_AddObject(m, "InvalidLength", InvalidLengthError);
    PyModule_AddObject(m, "DecryptionError", DecryptionError);
    PyModule_AddObject(m, "BadKey", BadKeyError);

    PyModule_AddIntConstant(m, "VARIANT_OSTRAKON_SEAL", OSTRAKON_SEAL_VARIANT);
    PyModule_AddIntConstant(m, "SUITE_MLKEM1024_AESGCM", OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM);
    PyModule_AddIntConstant(m, "SUITE_MLKEM1024_CHACHA", OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA);
    PyModule_AddIntConstant(m, "SUITE_HYBRID_X25519_MLKEM1024_AESGCM",
                            OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM);
    PyModule_AddIntConstant(m, "HEADER_BYTES", OSTRAKON_SEAL_HEADER_BYTES);
    PyModule_AddIntConstant(m, "MLKEM1024_PK_BYTES", OSTRAKON_SEAL_MLKEM1024_PK_BYTES);
    PyModule_AddIntConstant(m, "MLKEM1024_SK_BYTES", OSTRAKON_SEAL_MLKEM1024_SK_BYTES);
    PyModule_AddIntConstant(m, "MLKEM1024_CT_BYTES", OSTRAKON_SEAL_MLKEM1024_CT_BYTES);
    PyModule_AddIntConstant(m, "HYBRID_PK_BYTES", OSTRAKON_SEAL_HYBRID_PK_BYTES);
    PyModule_AddIntConstant(m, "HYBRID_SK_BYTES", OSTRAKON_SEAL_HYBRID_SK_BYTES);
    PyModule_AddIntConstant(m, "HYBRID_CT_BYTES", OSTRAKON_SEAL_HYBRID_CT_BYTES);
    PyModule_AddIntConstant(m, "HYBRID_SEED_BYTES", OSTRAKON_SEAL_HYBRID_SEED_BYTES);
    PyModule_AddIntConstant(m, "MLKEM1024_SEED_BYTES", OSTRAKON_SEAL_MLKEM1024_SEED_BYTES);
    PyModule_AddIntConstant(m, "AEAD_NONCE_BYTES", OSTRAKON_SEAL_AEAD_NONCE_BYTES);
    PyModule_AddIntConstant(m, "AEAD_TAG_BYTES", OSTRAKON_SEAL_AEAD_TAG_BYTES);
    PyModule_AddIntConstant(m, "COMMIT_BYTES", OSTRAKON_SEAL_COMMIT_BYTES);
    /* TSEAL-00051: 2^32 does not fit a C long on every platform. */
    PyModule_AddObject(m, "MAX_PLAINTEXT",
                       PyLong_FromUnsignedLongLong(OSTRAKON_SEAL_MAX_PLAINTEXT));
    PyModule_AddObject(m, "MAX_ENVELOPE_LEN",
                       PyLong_FromUnsignedLongLong(OSTRAKON_SEAL_MAX_ENVELOPE_LEN));
    return m;
}
