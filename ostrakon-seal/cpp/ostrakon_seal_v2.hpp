// SPDX-License-Identifier: Apache-2.0

// ostrakon_seal_v2.hpp — C++ wrapper over the OstrakonSeal v2 DRAFT C API
// (../c/ostrakon_seal_v2.h), profile 0x01 (TSEAL-00107).
//
// DRAFT. Do not seal data you need to keep with this API. The wire format is
// ../SPEC-v2.md (draft-00 with the TSEAL-00065 / TSEAL-00072 / TSEAL-00102
// amendments); variant byte 0x06 is *draft* in ../../REGISTRY.md and may
// change until the V2.12 freeze. Authority order: SPEC-v2.md -> the Python
// reference (../python/ostrakon_seal_v2.py) -> the C v2 API -> THIS HEADER.
//
// Owner decision TSEAL-00093 (docs/decisions/2026-12-05-owner-decisions-v2-
// and-custody.md, consequence (b), item 2): "C++ wraps C for v2 as it does for
// v1." This header is a thin adapter and nothing more: every byte of every
// envelope, every check, every comparison and every random draw happens in
// the C library (OpenSSL 3.5+, RAND_priv_bytes for secret draws). It adds:
//
//   - RAII, move-only owners for every C object (recipients, identities,
//     signer keys, random-access readers);
//   - one exception class per C status (see "Errors"); DECRYPT_FAILED is the
//     single DecryptionError, never split;
//   - borrowed views (RecipientRef, IdentityRef, SignerPublicRef) that bind to
//     LVALUE owners only: ref(), c_ptr(), the implicit conversions and public_key() are
//     deleted on rvalues, because a view of a temporary would dangle once the
//     temporary is destroyed. Accessors on a moved-from owner or an empty view
//     throw InvalidArgument;
//   - std::function adapters for the C read / write / read-at / decapsulate
//     callbacks. A C++ exception never crosses the C boundary: each
//     trampoline (noexcept, a mangled C++ function) catches it, returns the C
//     failure code, and the wrapper rethrows it once the C call has returned
//     (decapsulator exceptions are the exception: they become CustodyError,
//     see Identity::from_decapsulator). Because the trampolines are noexcept
//     and catch everything, a thread cancelled (pthread_cancel, the C
//     library's forced unwind) while inside a callback terminates the process
//     instead of unwinding through the C library: do not cancel threads that
//     may be inside a callback;
//   - SecretBytes, a std::vector whose allocator wipes (OPENSSL_cleanse) every
//     buffer it releases, for the seeds this API hands out.
//
// Both profiles: 0x01 (ML-KEM-1024) and, since TSEAL-00114, 0x02
// (MLKEM1024-P384, draft-ietf-hpke-pq-05, draft until the D15 freeze gate).
// A profile 0x02 custodian identity takes two callables, the ML-KEM-1024
// DecapsulateFn and the P-384 ExchangeFn (Identity::from_decapsulator).
//
// Random-access opening (TSEAL-00104 in C): RandomAccessReader. It never
// verifies or reports a signer; a failed read spends the reader.
//
// Thread safety: as the C objects. Recipients, identities and signer keys are
// immutable and may be shared between threads; a RandomAccessReader is not
// safe for concurrent use. A decapsulator callable may be called from any
// thread that opens with its identity.
//
// Test hooks (root CLAUDE.md invariant 6, TESS-00062): test_set_epoch_now()
// exists only when the translation unit defines OSTRAKON_SEAL_TEST_SEAMS and
// links the C test-seams object (ostrakon_seal_v2_testseams.o).

#ifndef OSTRAKON_SEAL_V2_HPP
#define OSTRAKON_SEAL_V2_HPP

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <functional>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <openssl/crypto.h>   // OPENSSL_cleanse; libcrypto is linked through the C library

#include "ostrakon_seal_v2.h"   // carries its own extern "C" guard

namespace ostrakon_seal::v2 {

// ---------------------------------------------------------------------------
// Constants (SPEC-v2 sections 3, 4, 16)
// ---------------------------------------------------------------------------

inline constexpr std::uint8_t   kVariant                = OSTRAKON_SEAL_V2_VARIANT;
inline constexpr std::uint8_t   kProfileMLKEM1024       = OSTRAKON_SEAL_V2_PROFILE_MLKEM1024;
inline constexpr std::uint8_t   kProfileMLKEM1024P384   = OSTRAKON_SEAL_V2_PROFILE_MLKEM1024_P384;
inline constexpr std::uint16_t  kFlagSigned             = OSTRAKON_SEAL_V2_FLAG_SIGNED;
inline constexpr std::uint16_t  kFlagAnonymous          = OSTRAKON_SEAL_V2_FLAG_ANONYMOUS;
inline constexpr std::uint16_t  kFlagPadded             = OSTRAKON_SEAL_V2_FLAG_PADDED;
inline constexpr std::size_t    kFixedBytes             = OSTRAKON_SEAL_V2_FIXED_BYTES;
inline constexpr std::size_t    kTagBytes               = OSTRAKON_SEAL_V2_TAG_BYTES;
inline constexpr std::size_t    kHeaderMacBytes         = OSTRAKON_SEAL_V2_HEADER_MAC_BYTES;
inline constexpr std::size_t    kChunkBytes             = OSTRAKON_SEAL_V2_CHUNK_BYTES;
inline constexpr std::size_t    kMaxAdBytes             = OSTRAKON_SEAL_V2_MAX_AD_BYTES;
inline constexpr std::size_t    kMaxRecipients          = OSTRAKON_SEAL_V2_MAX_RECIPIENTS;
inline constexpr std::size_t    kKidBytes               = OSTRAKON_SEAL_V2_KEY_ID_BYTES;
inline constexpr std::size_t    kMaxTaggedCandidates    = OSTRAKON_SEAL_V2_MAX_TAGGED_CANDIDATES;
inline constexpr std::size_t    kP1PublicBytes          = OSTRAKON_SEAL_V2_P1_PUBLIC_KEY_BYTES;
inline constexpr std::size_t    kP1SeedBytes            = OSTRAKON_SEAL_V2_P1_SEED_BYTES;
inline constexpr std::size_t    kKemSharedSecretBytes   = OSTRAKON_SEAL_V2_KEM_SS_BYTES;
inline constexpr std::size_t    kP2PublicBytes          = OSTRAKON_SEAL_V2_P2_PUBLIC_KEY_BYTES;
inline constexpr std::size_t    kP2SeedBytes            = OSTRAKON_SEAL_V2_P2_SEED_BYTES;
inline constexpr std::size_t    kP384PointBytes         = OSTRAKON_SEAL_V2_P384_POINT_BYTES;
inline constexpr std::size_t    kP384SharedSecretBytes  = OSTRAKON_SEAL_V2_P384_SS_BYTES;
inline constexpr std::size_t    kMaxSeedBytes           = OSTRAKON_SEAL_V2_MAX_SEED_BYTES;
inline constexpr std::size_t    kMLDSA87SeedBytes       = OSTRAKON_SEAL_V2_MLDSA87_SEED_BYTES;
inline constexpr std::size_t    kMLDSA87PublicBytes     = OSTRAKON_SEAL_V2_MLDSA87_PK_BYTES;
inline constexpr std::size_t    kMLDSA87SigBytes        = OSTRAKON_SEAL_V2_MLDSA87_SIG_BYTES;
inline constexpr std::size_t    kTrailerMaxBytes        = OSTRAKON_SEAL_V2_TRAILER_MAX_BYTES;
inline constexpr std::size_t    kRandomAccessMaxRead    = OSTRAKON_SEAL_V2_RANDOM_ACCESS_MAX_READ;
inline constexpr std::uint64_t  kEpochPeriod            = OSTRAKON_SEAL_V2_EPOCH_PERIOD;
inline constexpr std::uint64_t  kEpochOverlap           = OSTRAKON_SEAL_V2_EPOCH_OVERLAP;
inline constexpr std::uint64_t  kEpochMaxLifetime       = OSTRAKON_SEAL_V2_EPOCH_MAX_LIFETIME;
inline constexpr std::size_t    kP1EpochBundleBytes     = OSTRAKON_SEAL_V2_P1_EPOCH_BUNDLE_BYTES;
inline constexpr std::size_t    kP2EpochBundleBytes     = OSTRAKON_SEAL_V2_P2_EPOCH_BUNDLE_BYTES;
// Sentinels: read the clock / message length not known up front.
inline constexpr std::uint64_t  kNow                    = OSTRAKON_SEAL_V2_NOW;
inline constexpr std::uint64_t  kLengthUnknown          = OSTRAKON_SEAL_V2_LENGTH_UNKNOWN;

using Kid = std::array<std::uint8_t, kKidBytes>;

// ---------------------------------------------------------------------------
// Errors (SPEC-v2 section 15, precedence InvalidFormat -> BadKey ->
// NoMatchingRecipient -> CustodyError -> DecryptionError -> SignerError)
// ---------------------------------------------------------------------------

class Error : public std::runtime_error {
public:
    explicit Error(int code, std::string what)
        : std::runtime_error(std::move(what)), code_(code) {}
    [[nodiscard]] int code() const noexcept { return code_; }
private:
    int code_;
};

class InvalidFormat : public Error {
public: using Error::Error;
};
// Key of the wrong profile / malformed / duplicate; bad epoch bundle; no
// identity of the envelope's profile. Structural, distinguishable by design.
class BadKey : public Error {
public: using Error::Error;
};
// Tagged envelope with no stanza tag matching any identity (public data only).
class NoMatchingRecipient : public Error {
public: using Error::Error;
};
// A custodian failed or returned a reply of the wrong length (32 bytes for
// ML-KEM-1024, 48 for the P-384 exchange). Retryable; never folded into
// DecryptionError.
class CustodyError : public Error {
public: using Error::Error;
};
// Every authentication failure (stanza, header MAC, AD, payload commitment,
// chunk tag, truncation, trailing data, padding): one class, one message,
// never naming the failing check.
class DecryptionError : public Error {
public:
    DecryptionError() : Error(OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "ostrakon_seal v2: envelope failed authentication") {}
};
// Signer trailer malformed / signature invalid / require_signer unmet, after
// the payload authenticated.
class SignerError : public Error {
public: using Error::Error;
};
// OSTRAKON_SEAL_V2_E_UNSUPPORTED: reserved; the C library no longer returns
// it (it was the profile 0x02 refusal before TSEAL-00114).
class Unsupported : public Error {
public: using Error::Error;
};
// A read / write / read-at callback reported a failure without throwing.
// (A callback that throws has its own exception rethrown instead.)
class IoError : public Error {
public: using Error::Error;
};
// A programming error the C layer refused (NULL pointer or similar).
class InvalidArgument : public Error {
public: using Error::Error;
};

namespace detail {

[[noreturn]] inline void throw_code(int rc, const char* where) {
    const std::string w = std::string("ostrakon_seal v2: ") + ostrakon_seal_v2_strerror(rc) + " at " + where;
    switch (rc) {
        case OSTRAKON_SEAL_V2_E_INVALID_FORMAT:        throw InvalidFormat(rc, w);
        case OSTRAKON_SEAL_V2_E_BAD_KEY:               throw BadKey(rc, w);
        case OSTRAKON_SEAL_V2_E_NO_MATCHING_RECIPIENT: throw NoMatchingRecipient(rc, w);
        case OSTRAKON_SEAL_V2_E_CUSTODY:               throw CustodyError(rc, w);
        case OSTRAKON_SEAL_V2_E_DECRYPT_FAILED:        throw DecryptionError();
        case OSTRAKON_SEAL_V2_E_SIGNER:                throw SignerError(rc, w);
        case OSTRAKON_SEAL_V2_E_UNSUPPORTED:           throw Unsupported(rc, w);
        case OSTRAKON_SEAL_V2_E_IO:                    throw IoError(rc, w);
        case OSTRAKON_SEAL_V2_E_INVALID_ARG:           throw InvalidArgument(rc, w);
        case OSTRAKON_SEAL_V2_E_RNG:                   throw Error(rc, w);
        default:                                       throw Error(rc, w);
    }
}

inline void check(int rc, const char* where) {
    if (rc != OSTRAKON_SEAL_V2_OK) throw_code(rc, where);
}

// Accessors on a moved-from owner / empty view: refuse instead of passing NULL.
template <class P>
inline const P* need(const P* p, const char* where) {
    if (!p) throw InvalidArgument(OSTRAKON_SEAL_V2_E_INVALID_ARG,
                                  std::string("ostrakon_seal v2: empty (moved-from) object at ") + where);
    return p;
}

// A C++ exception thrown by a callback, held until the C call returns. One
// slot per C call (or per reader); never shared between threads.
struct ExceptionSlot {
    std::exception_ptr ex;
    void rethrow_if_set() {
        if (ex) {
            std::exception_ptr e = std::move(ex);
            ex = nullptr;
            std::rethrow_exception(e);
        }
    }
};

// After a C call that ran callbacks: the callback's own exception first (it
// is why the C call failed), then the C status.
inline void check_with(int rc, ExceptionSlot& slot, const char* where) {
    if (rc != OSTRAKON_SEAL_V2_OK) {
        slot.rethrow_if_set();
        throw_code(rc, where);
    }
}

template <class T>
inline const std::uint8_t* ptr_or_null(std::span<const T> s) noexcept {
    return s.empty() ? nullptr : reinterpret_cast<const std::uint8_t*>(s.data());
}

// A C one-shot buffer (malloc'd by the C layer) copied out and released; the
// C release wipes it first.
struct CBuffer {
    std::uint8_t* p = nullptr;
    std::size_t n = 0;
    CBuffer() = default;
    CBuffer(const CBuffer&) = delete;
    CBuffer& operator=(const CBuffer&) = delete;
    ~CBuffer() { if (p) ostrakon_seal_v2_free_buffer(p, n); }
    [[nodiscard]] std::vector<std::uint8_t> take() const {
        return p ? std::vector<std::uint8_t>(p, p + n) : std::vector<std::uint8_t>{};
    }
};

} // namespace detail

// ---------------------------------------------------------------------------
// SecretBytes: a vector whose storage is wiped before it is released
// ---------------------------------------------------------------------------

template <class T>
struct CleansingAllocator {
    using value_type = T;
    CleansingAllocator() noexcept = default;
    template <class U> CleansingAllocator(const CleansingAllocator<U>&) noexcept {}
    T* allocate(std::size_t n) {
        if (n > std::numeric_limits<std::size_t>::max() / sizeof(T)) throw std::bad_array_new_length();
        return static_cast<T*>(::operator new(n * sizeof(T)));
    }
    void deallocate(T* p, std::size_t n) noexcept {
        if (p) OPENSSL_cleanse(p, n * sizeof(T));
        ::operator delete(p);
    }
    template <class U> bool operator==(const CleansingAllocator<U>&) const noexcept { return true; }
};

// Seeds (identity, signer, epoch) are returned as SecretBytes: every buffer it
// releases (destruction, reallocation) is wiped with OPENSSL_cleanse.
using SecretBytes = std::vector<std::uint8_t, CleansingAllocator<std::uint8_t>>;

// ---------------------------------------------------------------------------
// Callbacks
// ---------------------------------------------------------------------------

// Fill `buf` (any number of bytes up to its size) and return how many were
// written; 0 only at the end of the stream. Throw to abort.
using ReadFn = std::function<std::size_t(std::span<std::uint8_t> buf)>;
// Consume all of `data`. Throw to abort.
using WriteFn = std::function<void(std::span<const std::uint8_t> data)>;
// Fill `buf` from absolute offset `offset` of the envelope source; return the
// count (fewer than buf.size() only at the end of the source). Throw to fail
// the read (the reader is NOT spent). Must not call back into the reader.
using ReadAtFn = std::function<std::size_t(std::uint64_t offset, std::span<std::uint8_t> buf)>;
// The custodian (SPEC-v2 14): ML-KEM-1024 Decaps with implicit rejection,
// 1 568-byte ciphertext in, the 32-byte shared secret out. Anything else, or
// a throw, is CustodyError. The returned vector is wiped by the wrapper.
using DecapsulateFn = std::function<SecretBytes(std::span<const std::uint8_t> enc)>;
// The profile 0x02 P-384 key-agreement custodian (SPEC-v2 14, TSEAL-00114):
// ECDH with the recipient's P-384 private key, the peer's 97-byte SEC 1
// uncompressed point in (already validated by the opener, issue I2), the
// 48-byte x-coordinate out. Anything else, or a throw, is CustodyError.
using ExchangeFn = std::function<SecretBytes(std::span<const std::uint8_t> point)>;

namespace detail {

struct StreamCtx {
    const ReadFn* rd = nullptr;
    const WriteFn* wr = nullptr;
    ExceptionSlot slot;
};

struct ReadAtCtx {
    ReadAtFn fn;
    ExceptionSlot slot;
};

struct DecapCtx {
    DecapsulateFn fn;
    ExchangeFn exch;   // profile 0x02 only
};

// The trampolines are ordinary inline functions in ostrakon_seal::v2::detail:
// C++ language linkage, so their names are mangled and cannot collide with a
// C symbol, and one definition across translation units (no ODR issue from
// external inline functions naming internal-linkage ones). GCC, Clang and
// MSVC give C and C++ functions the same calling convention, which every C
// callback API used from C++ relies on.

inline int osv2cpp_tramp_stream_read(void* ctx, std::uint8_t* buf, std::size_t cap, std::size_t* got) noexcept {
    auto* s = static_cast<StreamCtx*>(ctx);
    *got = 0;
    try {
        std::size_t n = (*s->rd)(std::span<std::uint8_t>(buf, cap));
        if (n > cap) return 1;
        *got = n;
        return 0;
    } catch (...) {
        s->slot.ex = std::current_exception();
        return 1;
    }
}

inline int osv2cpp_tramp_stream_write(void* ctx, const std::uint8_t* buf, std::size_t len) noexcept {
    auto* s = static_cast<StreamCtx*>(ctx);
    try {
        (*s->wr)(std::span<const std::uint8_t>(buf, len));
        return 0;
    } catch (...) {
        s->slot.ex = std::current_exception();
        return 1;
    }
}

inline int osv2cpp_tramp_read_at(void* ctx, std::uint64_t off, std::uint8_t* buf, std::size_t len,
                                         std::size_t* got) noexcept {
    auto* s = static_cast<ReadAtCtx*>(ctx);
    *got = 0;
    try {
        std::size_t n = s->fn(off, std::span<std::uint8_t>(buf, len));
        if (n > len) return 1;
        *got = n;
        return 0;
    } catch (...) {
        s->slot.ex = std::current_exception();
        return 1;
    }
}

// A custodian failure is the custody class, so its exception is not
// rethrown: the C layer turns the non-zero return into E_CUSTODY.
inline int osv2cpp_tramp_decapsulate(void* ctx, const std::uint8_t* enc, std::size_t enc_len,
                                             std::uint8_t* ss, std::size_t ss_cap, std::size_t* ss_len) noexcept {
    auto* d = static_cast<DecapCtx*>(ctx);
    *ss_len = 0;
    try {
        SecretBytes reply = d->fn(std::span<const std::uint8_t>(enc, enc_len));
        if (reply.size() > ss_cap) return 1;
        if (!reply.empty()) std::memcpy(ss, reply.data(), reply.size());
        *ss_len = reply.size();
        return 0;
    } catch (...) {
        return 1;
    }
}

// The P-384 custodian; the same custody rule.
inline int osv2cpp_tramp_exchange(void* ctx, const std::uint8_t* point, std::size_t point_len,
                                  std::uint8_t* ss, std::size_t ss_cap, std::size_t* ss_len) noexcept {
    auto* d = static_cast<DecapCtx*>(ctx);
    *ss_len = 0;
    try {
        SecretBytes reply = d->exch(std::span<const std::uint8_t>(point, point_len));
        if (reply.size() > ss_cap) return 1;
        if (!reply.empty()) std::memcpy(ss, reply.data(), reply.size());
        *ss_len = reply.size();
        return 0;
    } catch (...) {
        return 1;
    }
}

} // namespace detail

// ---------------------------------------------------------------------------
// Keys (RAII, move-only) and borrowed views
// ---------------------------------------------------------------------------

// A borrowed recipient public key (an owned Recipient, or an identity's
// public key). Valid while its owner lives.
class RecipientRef {
public:
    RecipientRef() = default;
    explicit RecipientRef(const ostrakon_seal_v2_recipient* p) noexcept : p_(p) {}
    [[nodiscard]] const ostrakon_seal_v2_recipient* c_ptr() const noexcept { return p_; }
    [[nodiscard]] explicit operator bool() const noexcept { return p_ != nullptr; }
    [[nodiscard]] std::uint8_t profile() const {
        return ostrakon_seal_v2_recipient_profile(detail::need(p_, "RecipientRef::profile"));
    }
    [[nodiscard]] std::vector<std::uint8_t> to_bytes() const {
        std::size_t n = 0;
        const std::uint8_t* b = ostrakon_seal_v2_recipient_bytes(detail::need(p_, "RecipientRef::to_bytes"), &n);
        return std::vector<std::uint8_t>(b, b + n);
    }
    // kid(profile, pk), SPEC-v2 5.
    [[nodiscard]] Kid key_id() const {
        Kid k{};
        ostrakon_seal_v2_recipient_key_id(detail::need(p_, "RecipientRef::key_id"), k.data());
        return k;
    }
    // The bundle's IDENTITY_KID for a key from epoch_recipient(), else nullopt.
    [[nodiscard]] std::optional<Kid> epoch_identity_kid() const {
        Kid k{};
        if (!ostrakon_seal_v2_recipient_epoch_identity_kid(detail::need(p_, "RecipientRef::epoch_identity_kid"), k.data()))
            return std::nullopt;
        return k;
    }
private:
    const ostrakon_seal_v2_recipient* p_ = nullptr;
};

// A recipient public key (owned). Profile 0x01: the 1 568-byte ML-KEM-1024
// encapsulation key, FIPS 203 checked on import (BadKey).
class Recipient {
public:
    Recipient() = default;
    Recipient(const Recipient&) = delete;
    Recipient& operator=(const Recipient&) = delete;
    Recipient(Recipient&& o) noexcept : p_(std::exchange(o.p_, nullptr)) {}
    Recipient& operator=(Recipient&& o) noexcept {
        if (this != &o) { reset(); p_ = std::exchange(o.p_, nullptr); }
        return *this;
    }
    ~Recipient() { reset(); }

    static Recipient from_bytes(std::uint8_t profile, std::span<const std::uint8_t> pk) {
        Recipient r;
        detail::check(ostrakon_seal_v2_recipient_from_bytes(profile, detail::ptr_or_null(pk), pk.size(), &r.p_),
                      "Recipient::from_bytes");
        return r;
    }
    // Takes ownership of a C recipient (nullptr allowed).
    static Recipient adopt(ostrakon_seal_v2_recipient* p) noexcept { Recipient r; r.p_ = p; return r; }

    [[nodiscard]] explicit operator bool() const noexcept { return p_ != nullptr; }
    // Lvalues only: the pointer of a temporary dies with it.
    [[nodiscard]] const ostrakon_seal_v2_recipient* c_ptr() const& noexcept { return p_; }
    const ostrakon_seal_v2_recipient* c_ptr() const&& = delete;
    // Views of lvalues only: a view of a temporary would dangle.
    [[nodiscard]] RecipientRef ref() const& noexcept { return RecipientRef(p_); }
    RecipientRef ref() const&& = delete;
    operator RecipientRef() const& noexcept { return ref(); }   // NOLINT: implicit by design
    operator RecipientRef() const&& = delete;
    [[nodiscard]] std::uint8_t profile() const { return ref().profile(); }
    [[nodiscard]] std::vector<std::uint8_t> to_bytes() const { return ref().to_bytes(); }
    [[nodiscard]] Kid key_id() const { return ref().key_id(); }
    [[nodiscard]] std::optional<Kid> epoch_identity_kid() const { return ref().epoch_identity_kid(); }

private:
    void reset() noexcept { ostrakon_seal_v2_recipient_free(p_); p_ = nullptr; }
    ostrakon_seal_v2_recipient* p_ = nullptr;
};

class SignerPublicRef {
public:
    SignerPublicRef() = default;
    explicit SignerPublicRef(const ostrakon_seal_v2_signer_public* p) noexcept : p_(p) {}
    [[nodiscard]] const ostrakon_seal_v2_signer_public* c_ptr() const noexcept { return p_; }
    [[nodiscard]] explicit operator bool() const noexcept { return p_ != nullptr; }
    [[nodiscard]] std::vector<std::uint8_t> to_bytes() const {
        const std::uint8_t* b = ostrakon_seal_v2_signer_public_bytes(detail::need(p_, "SignerPublicRef::to_bytes"));
        return std::vector<std::uint8_t>(b, b + kMLDSA87PublicBytes);
    }
    // kid(0x81, pk).
    [[nodiscard]] Kid key_id() const {
        Kid k{};
        ostrakon_seal_v2_signer_public_key_id(detail::need(p_, "SignerPublicRef::key_id"), k.data());
        return k;
    }
private:
    const ostrakon_seal_v2_signer_public* p_ = nullptr;
};

// An ML-DSA-87 public key (owned), 2 592 bytes.
class SignerPublic {
public:
    SignerPublic() = default;
    SignerPublic(const SignerPublic&) = delete;
    SignerPublic& operator=(const SignerPublic&) = delete;
    SignerPublic(SignerPublic&& o) noexcept : p_(std::exchange(o.p_, nullptr)) {}
    SignerPublic& operator=(SignerPublic&& o) noexcept {
        if (this != &o) { reset(); p_ = std::exchange(o.p_, nullptr); }
        return *this;
    }
    ~SignerPublic() { reset(); }

    static SignerPublic from_bytes(std::span<const std::uint8_t> pk) {
        SignerPublic s;
        detail::check(ostrakon_seal_v2_signer_public_from_bytes(detail::ptr_or_null(pk), pk.size(), &s.p_),
                      "SignerPublic::from_bytes");
        return s;
    }
    [[nodiscard]] explicit operator bool() const noexcept { return p_ != nullptr; }
    // Lvalues only: the pointer of a temporary dies with it.
    [[nodiscard]] const ostrakon_seal_v2_signer_public* c_ptr() const& noexcept { return p_; }
    const ostrakon_seal_v2_signer_public* c_ptr() const&& = delete;
    // Views of lvalues only: a view of a temporary would dangle.
    [[nodiscard]] SignerPublicRef ref() const& noexcept { return SignerPublicRef(p_); }
    SignerPublicRef ref() const&& = delete;
    operator SignerPublicRef() const& noexcept { return ref(); }   // NOLINT: implicit by design
    operator SignerPublicRef() const&& = delete;
    [[nodiscard]] std::vector<std::uint8_t> to_bytes() const { return ref().to_bytes(); }
    [[nodiscard]] Kid key_id() const { return ref().key_id(); }

private:
    void reset() noexcept { ostrakon_seal_v2_signer_public_free(p_); p_ = nullptr; }
    ostrakon_seal_v2_signer_public* p_ = nullptr;
};

// An ML-DSA-87 signing key (owned; the C object wipes its seed on free).
class SignerKey {
public:
    SignerKey() = default;
    SignerKey(const SignerKey&) = delete;
    SignerKey& operator=(const SignerKey&) = delete;
    SignerKey(SignerKey&& o) noexcept : p_(std::exchange(o.p_, nullptr)) {}
    SignerKey& operator=(SignerKey&& o) noexcept {
        if (this != &o) { reset(); p_ = std::exchange(o.p_, nullptr); }
        return *this;
    }
    ~SignerKey() { reset(); }

    // The 32-byte FIPS 204 seed (any other length: BadKey).
    static SignerKey from_seed(std::span<const std::uint8_t> seed) {
        SignerKey k;
        detail::check(ostrakon_seal_v2_signer_key_from_seed(detail::ptr_or_null(seed), seed.size(), &k.p_),
                      "SignerKey::from_seed");
        return k;
    }
    // A fresh key; its seed comes from RAND_priv_bytes in the C library.
    static SignerKey generate() {
        SignerKey k;
        detail::check(ostrakon_seal_v2_signer_key_generate(&k.p_), "SignerKey::generate");
        return k;
    }
    [[nodiscard]] explicit operator bool() const noexcept { return p_ != nullptr; }
    // Lvalues only: the pointer of a temporary dies with it.
    [[nodiscard]] const ostrakon_seal_v2_signer_key* c_ptr() const& noexcept { return p_; }
    const ostrakon_seal_v2_signer_key* c_ptr() const&& = delete;
    [[nodiscard]] SecretBytes seed() const {
        SecretBytes s(kMLDSA87SeedBytes);
        detail::check(ostrakon_seal_v2_signer_key_seed(detail::need(p_, "SignerKey::seed"), s.data()),
                      "SignerKey::seed");
        return s;
    }
    // Borrowed; valid while this key lives (lvalues only).
    [[nodiscard]] SignerPublicRef public_key() const& {
        return SignerPublicRef(ostrakon_seal_v2_signer_key_public(detail::need(p_, "SignerKey::public_key")));
    }
    SignerPublicRef public_key() const&& = delete;

private:
    void reset() noexcept { ostrakon_seal_v2_signer_key_free(p_); p_ = nullptr; }
    ostrakon_seal_v2_signer_key* p_ = nullptr;
};

class IdentityRef {
public:
    IdentityRef() = default;
    explicit IdentityRef(const ostrakon_seal_v2_identity* p) noexcept : p_(p) {}
    [[nodiscard]] const ostrakon_seal_v2_identity* c_ptr() const noexcept { return p_; }
private:
    const ostrakon_seal_v2_identity* p_ = nullptr;
};

// What an opener supplies (owned): a seed identity, an epoch identity or a
// decapsulator (custodian) identity. The C object wipes its key on free.
class Identity {
public:
    Identity() = default;
    Identity(const Identity&) = delete;
    Identity& operator=(const Identity&) = delete;
    Identity(Identity&& o) noexcept : p_(std::exchange(o.p_, nullptr)), decap_(std::move(o.decap_)) {}
    Identity& operator=(Identity&& o) noexcept {
        if (this != &o) {
            reset();
            p_ = std::exchange(o.p_, nullptr);
            decap_ = std::move(o.decap_);
        }
        return *this;
    }
    ~Identity() { reset(); }

    // The seed, the only interchange form: 64 bytes (FIPS 203) for profile
    // 0x01, 32 bytes (draft-ietf-hpke-pq) for profile 0x02; an expanded key
    // or any other length is BadKey.
    static Identity from_seed(std::uint8_t profile, std::span<const std::uint8_t> seed) {
        Identity id;
        detail::check(ostrakon_seal_v2_identity_from_seed(profile, detail::ptr_or_null(seed), seed.size(), &id.p_),
                      "Identity::from_seed");
        return id;
    }
    // A fresh identity; the seed comes from RAND_priv_bytes.
    static Identity generate(std::uint8_t profile = kProfileMLKEM1024) {
        Identity id;
        detail::check(ostrakon_seal_v2_identity_generate(profile, &id.p_), "Identity::generate");
        return id;
    }
    // A custodian identity (SPEC-v2 14). The public key is TRUSTED INPUT: the
    // library cannot check that the custodian holds the matching private key
    // (run a one-time seal-then-open self-test). `decapsulate` is owned by the
    // identity. A throw from it, or a reply that is not 32 bytes, makes
    // opening fail with CustodyError (retryable); the custodian's own
    // exception is not propagated, because custody failure is its own class.
    static Identity from_decapsulator(RecipientRef public_key, DecapsulateFn decapsulate) {
        Identity id;
        id.decap_ = std::make_unique<detail::DecapCtx>(detail::DecapCtx{std::move(decapsulate), {}});
        if (!id.decap_->fn) id.decap_.reset();   // C: no callable is BadKey
        detail::check(ostrakon_seal_v2_identity_from_decapsulator(
                          public_key.c_ptr(), id.decap_ ? detail::osv2cpp_tramp_decapsulate : nullptr,
                          id.decap_.get(), &id.p_),
                      "Identity::from_decapsulator");
        return id;
    }
    // A profile 0x02 custodian identity (SPEC-v2 14, TSEAL-00114): the
    // ML-KEM-1024 half behind `decapsulate`, the P-384 half behind
    // `exchange`; the draft-ietf-hpke-pq combiner runs in the library. Per
    // candidate stanza `decapsulate` is called first, then `exchange`, and
    // neither for a stanza whose P-384 point is invalid (issue I2). A profile
    // 0x01 key, or an empty callable, is BadKey; so is the two-argument
    // overload above with a profile 0x02 key.
    static Identity from_decapsulator(RecipientRef public_key, DecapsulateFn decapsulate, ExchangeFn exchange) {
        Identity id;
        id.decap_ = std::make_unique<detail::DecapCtx>(detail::DecapCtx{std::move(decapsulate), std::move(exchange)});
        const bool d_ok = static_cast<bool>(id.decap_->fn), e_ok = static_cast<bool>(id.decap_->exch);
        detail::check(ostrakon_seal_v2_identity_from_decapsulator_p384(
                          public_key.c_ptr(), d_ok ? detail::osv2cpp_tramp_decapsulate : nullptr, id.decap_.get(),
                          e_ok ? detail::osv2cpp_tramp_exchange : nullptr, id.decap_.get(), &id.p_),
                      "Identity::from_decapsulator");
        return id;
    }
    // An epoch identity: the epoch seed bound to its bundle, verified against
    // `pinned` (signature, version, IDENTITY_KID; not the window). Its
    // recipient kid is the bundle's IDENTITY_KID. Any failure: BadKey.
    static Identity from_epoch_seed(std::span<const std::uint8_t> seed, std::span<const std::uint8_t> bundle,
                                    const std::vector<SignerPublicRef>& pinned) {
        std::vector<const ostrakon_seal_v2_signer_public*> pins;
        for (const auto& p : pinned) pins.push_back(p.c_ptr());
        Identity id;
        detail::check(ostrakon_seal_v2_identity_from_epoch_seed(detail::ptr_or_null(seed), seed.size(),
                                                                detail::ptr_or_null(bundle), bundle.size(),
                                                                pins.data(), pins.size(), &id.p_),
                      "Identity::from_epoch_seed");
        return id;
    }
    // A custodian identity over an epoch key (TSEAL-00102): the bundle is
    // verified as for from_epoch_seed and `public_key` must equal its EPOCH_PK.
    static Identity from_epoch_decapsulator(RecipientRef public_key, DecapsulateFn decapsulate,
                                            std::span<const std::uint8_t> bundle,
                                            const std::vector<SignerPublicRef>& pinned) {
        std::vector<const ostrakon_seal_v2_signer_public*> pins;
        for (const auto& p : pinned) pins.push_back(p.c_ptr());
        Identity id;
        id.decap_ = std::make_unique<detail::DecapCtx>(detail::DecapCtx{std::move(decapsulate), {}});
        if (!id.decap_->fn) id.decap_.reset();
        detail::check(ostrakon_seal_v2_identity_from_epoch_decapsulator(
                          public_key.c_ptr(), id.decap_ ? detail::osv2cpp_tramp_decapsulate : nullptr,
                          id.decap_.get(), detail::ptr_or_null(bundle), bundle.size(),
                          pins.data(), pins.size(), &id.p_),
                      "Identity::from_epoch_decapsulator");
        return id;
    }
    // The same over a profile 0x02 epoch key held by two custodians.
    static Identity from_epoch_decapsulator(RecipientRef public_key, DecapsulateFn decapsulate, ExchangeFn exchange,
                                            std::span<const std::uint8_t> bundle,
                                            const std::vector<SignerPublicRef>& pinned) {
        std::vector<const ostrakon_seal_v2_signer_public*> pins;
        for (const auto& p : pinned) pins.push_back(p.c_ptr());
        Identity id;
        id.decap_ = std::make_unique<detail::DecapCtx>(detail::DecapCtx{std::move(decapsulate), std::move(exchange)});
        const bool d_ok = static_cast<bool>(id.decap_->fn), e_ok = static_cast<bool>(id.decap_->exch);
        detail::check(ostrakon_seal_v2_identity_from_epoch_decapsulator_p384(
                          public_key.c_ptr(), d_ok ? detail::osv2cpp_tramp_decapsulate : nullptr, id.decap_.get(),
                          e_ok ? detail::osv2cpp_tramp_exchange : nullptr, id.decap_.get(),
                          detail::ptr_or_null(bundle), bundle.size(), pins.data(), pins.size(), &id.p_),
                      "Identity::from_epoch_decapsulator");
        return id;
    }
    // Takes ownership of a C identity (not a decapsulator one: its callback
    // context would not be owned).
    static Identity adopt(ostrakon_seal_v2_identity* p) noexcept { Identity id; id.p_ = p; return id; }

    [[nodiscard]] explicit operator bool() const noexcept { return p_ != nullptr; }
    // Lvalues only: the pointer of a temporary dies with it.
    [[nodiscard]] const ostrakon_seal_v2_identity* c_ptr() const& noexcept { return p_; }
    const ostrakon_seal_v2_identity* c_ptr() const&& = delete;
    // Views of lvalues only: a view of a temporary would dangle.
    [[nodiscard]] IdentityRef ref() const& noexcept { return IdentityRef(p_); }
    IdentityRef ref() const&& = delete;
    operator IdentityRef() const& noexcept { return ref(); }   // NOLINT: implicit by design
    operator IdentityRef() const&& = delete;
    [[nodiscard]] std::uint8_t profile() const {
        return ostrakon_seal_v2_identity_profile(detail::need(p_, "Identity::profile"));
    }
    // Borrowed; valid while this identity lives (lvalues only).
    [[nodiscard]] RecipientRef public_key() const& {
        return RecipientRef(ostrakon_seal_v2_identity_public_key(detail::need(p_, "Identity::public_key")));
    }
    RecipientRef public_key() const&& = delete;
    // The seed (64 bytes for profile 0x01, 32 for profile 0x02); BadKey for a
    // decapsulator identity.
    [[nodiscard]] SecretBytes seed() const {
        const ostrakon_seal_v2_identity* p = detail::need(p_, "Identity::seed");
        SecretBytes s(kMaxSeedBytes);
        detail::check(ostrakon_seal_v2_identity_seed(p, s.data()), "Identity::seed");
        s.resize(ostrakon_seal_v2_identity_seed_length(p));   // shrinking keeps the buffer; it is wiped on release
        return s;
    }
    // The kid this identity is checked under in a signer trailer (the
    // bundle's IDENTITY_KID for an epoch identity). An archive record stores it.
    [[nodiscard]] Kid recipient_kid() const {
        Kid k{};
        ostrakon_seal_v2_identity_recipient_kid(detail::need(p_, "Identity::recipient_kid"), k.data());
        return k;
    }
    [[nodiscard]] bool is_epoch() const {
        return ostrakon_seal_v2_identity_is_epoch(detail::need(p_, "Identity::is_epoch")) != 0;
    }

private:
    void reset() noexcept {
        ostrakon_seal_v2_identity_free(p_);   // before its callback context
        p_ = nullptr;
        decap_.reset();
    }
    ostrakon_seal_v2_identity* p_ = nullptr;
    std::unique_ptr<detail::DecapCtx> decap_;
};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

inline std::uint64_t padme(std::uint64_t length) noexcept { return ostrakon_seal_v2_padme(length); }

// SPEC-v2 4.6; 0 for an unsupported profile or on overflow.
inline std::uint64_t envelope_size(std::uint8_t profile, std::size_t nrecip, std::size_t ad_len,
                                   std::uint64_t payload_plaintext_len) noexcept {
    return ostrakon_seal_v2_envelope_size(profile, nrecip, ad_len, payload_plaintext_len);
}

// ---------------------------------------------------------------------------
// Sealing (section 10)
// ---------------------------------------------------------------------------

struct SealOptions {
    std::uint64_t ts_ms = kNow;                 // kNow: wall clock; 0 hides the time; < 2^48
    bool pad = false;                           // FLAGS.PADDED
    bool anonymous = false;                     // FLAGS.ANONYMOUS (every tag zero)
    // seal_stream only: the message length, or kLengthUnknown. (The buffer
    // seal() always passes its message length.)
    std::uint64_t length = kLengthUnknown;
    const SignerKey* signer = nullptr;          // nullptr: unsigned
    // Trailer recipient kids (48 bytes each; sorted by the library). nullopt:
    // the recipients' kids (an epoch recipient's IDENTITY_KID). A kid of any
    // other length is InvalidFormat.
    std::optional<std::vector<std::vector<std::uint8_t>>> signer_recipient_kids;
};

namespace detail {

struct SealArgs {
    ostrakon_seal_v2_seal_options o{};
    std::vector<std::uint8_t> kids;
    std::vector<const ostrakon_seal_v2_recipient*> rs;
};

inline void seal_args(const std::vector<RecipientRef>& recipients, const SealOptions& opts, SealArgs& a) {
    ostrakon_seal_v2_seal_options_init(&a.o);
    a.o.ts_ms = opts.ts_ms;
    a.o.pad = opts.pad ? 1 : 0;
    a.o.anonymous = opts.anonymous ? 1 : 0;
    a.o.length = opts.length;
    // A moved-from SignerKey would pass NULL, and C would seal UNSIGNED: refuse.
    if (opts.signer && !*opts.signer)
        throw InvalidArgument(OSTRAKON_SEAL_V2_E_INVALID_ARG,
                              "ostrakon_seal v2: SealOptions::signer is an empty (moved-from) SignerKey");
    a.o.signer = opts.signer ? opts.signer->c_ptr() : nullptr;
    if (opts.signer_recipient_kids) {
        for (const auto& k : *opts.signer_recipient_kids) {
            if (k.size() != kKidBytes)
                throw InvalidFormat(OSTRAKON_SEAL_V2_E_INVALID_FORMAT,
                                    "ostrakon_seal v2: a signer recipient kid must be 48 bytes");
            a.kids.insert(a.kids.end(), k.begin(), k.end());
        }
        // Non-NULL even for an empty list: an explicit empty list is not "derive".
        static const std::uint8_t empty_kids[1] = {0};
        a.o.signer_recipient_kids = a.kids.empty() ? empty_kids : a.kids.data();
        a.o.signer_recipient_kids_len = a.kids.size();
    }
    a.rs.reserve(recipients.size());
    for (const auto& r : recipients) a.rs.push_back(r.c_ptr());
}

} // namespace detail

// Seal `msg` to `recipients` (one shot, in memory).
inline std::vector<std::uint8_t> seal(std::span<const std::uint8_t> msg,
                                      const std::vector<RecipientRef>& recipients,
                                      std::span<const std::uint8_t> ad = {},
                                      const SealOptions& opts = {},
                                      std::uint8_t profile = kProfileMLKEM1024) {
    detail::SealArgs a;
    detail::seal_args(recipients, opts, a);
    detail::CBuffer out;
    detail::check(ostrakon_seal_v2_seal(detail::ptr_or_null(msg), msg.size(), a.rs.data(), a.rs.size(),
                                        detail::ptr_or_null(ad), ad.size(), profile, &a.o, &out.p, &out.n),
                  "seal");
    return out.take();
}

// Seal the message read from `rd`, writing the envelope to `wr`, in constant
// memory. A source that disagrees with a declared `opts.length` aborts with
// InvalidFormat after a partial, unopenable envelope was written.
inline void seal_stream(const ReadFn& rd, const WriteFn& wr,
                        const std::vector<RecipientRef>& recipients,
                        std::span<const std::uint8_t> ad = {},
                        const SealOptions& opts = {},
                        std::uint8_t profile = kProfileMLKEM1024) {
    detail::SealArgs a;
    detail::seal_args(recipients, opts, a);
    detail::StreamCtx s{&rd, &wr, {}};
    int rc = ostrakon_seal_v2_seal_stream(detail::osv2cpp_tramp_stream_read, &s, detail::osv2cpp_tramp_stream_write, &s,
                                          a.rs.data(), a.rs.size(), detail::ptr_or_null(ad), ad.size(), profile, &a.o);
    detail::check_with(rc, s.slot, "seal_stream");
}

// ---------------------------------------------------------------------------
// Opening (section 11)
// ---------------------------------------------------------------------------

struct OpenOptions {
    std::vector<SignerPublicRef> trusted_signers;
    bool require_signer = false;
    // Archive-key path only: the recipient kid from the opener's OWN archive
    // record. TRUSTED INPUT; never from anything received with the envelope.
    // Must be 48 bytes, with exactly one identity, never with an epoch
    // identity (InvalidFormat otherwise).
    std::optional<std::vector<std::uint8_t>> recipient_kid;
    // Anonymous bound (SPEC-v2 6.3): nullopt = the default 1 024; n >= 1
    // refuses NRECIP > n; 0 refuses every anonymous envelope.
    std::optional<std::size_t> max_anonymous_stanzas;
};

enum class SignerStatus {
    Unsigned = OSTRAKON_SEAL_V2_UNSIGNED,
    Verified = OSTRAKON_SEAL_V2_SIGNER_VERIFIED,       // signed, verified by signer_kid
    Unverified = OSTRAKON_SEAL_V2_SIGNER_UNVERIFIED,   // signed by signer_kid, NOT trusted
};

struct OpenResult {
    std::uint8_t profile = 0;
    std::uint16_t flags = 0;
    std::uint64_t ts_ms = 0;                 // sender's clock as written; never a trusted time
    std::uint16_t nrecip = 0;
    Kid recipient_kid{};
    std::uint64_t message_length = 0;
    SignerStatus signer = SignerStatus::Unsigned;
    std::optional<Kid> signer_kid;           // nullopt when unsigned
};

struct Opened {
    std::vector<std::uint8_t> message;
    OpenResult result;
};

namespace detail {

struct OpenArgs {
    ostrakon_seal_v2_open_options o{};
    std::vector<const ostrakon_seal_v2_signer_public*> trusted;
    std::vector<const ostrakon_seal_v2_identity*> ids;
    std::size_t anon = 0;
};

inline void open_args(const std::vector<IdentityRef>& identities, const OpenOptions& opts, OpenArgs& a) {
    ostrakon_seal_v2_open_options_init(&a.o);
    for (const auto& s : opts.trusted_signers) a.trusted.push_back(s.c_ptr());
    a.o.trusted_signers = a.trusted.data();
    a.o.n_trusted_signers = a.trusted.size();
    a.o.require_signer = opts.require_signer ? 1 : 0;
    if (opts.recipient_kid) {
        static const std::uint8_t empty_kid[1] = {0};
        a.o.recipient_kid = opts.recipient_kid->empty() ? empty_kid : opts.recipient_kid->data();
        a.o.recipient_kid_len = opts.recipient_kid->size();
    }
    if (opts.max_anonymous_stanzas) {
        a.anon = *opts.max_anonymous_stanzas;
        a.o.max_anonymous_stanzas = &a.anon;
    }
    a.ids.reserve(identities.size());
    for (const auto& id : identities) a.ids.push_back(id.c_ptr());
}

inline OpenResult to_result(const ostrakon_seal_v2_open_result& r) {
    OpenResult o;
    o.profile = r.profile;
    o.flags = r.flags;
    o.ts_ms = r.ts_ms;
    o.nrecip = r.nrecip;
    std::memcpy(o.recipient_kid.data(), r.recipient_kid, kKidBytes);
    o.message_length = r.message_length;
    o.signer = static_cast<SignerStatus>(r.signer);
    if (r.signer != OSTRAKON_SEAL_V2_UNSIGNED) {
        Kid k{};
        std::memcpy(k.data(), r.signer_kid, kKidBytes);
        o.signer_kid = k;
    }
    return o;
}

} // namespace detail

// Open an envelope in memory. Returns nothing on failure: no plaintext is
// released unless every check passed (and the signature, if signed).
inline Opened open(std::span<const std::uint8_t> envelope,
                   const std::vector<IdentityRef>& identities,
                   std::span<const std::uint8_t> expected_ad = {},
                   const OpenOptions& opts = {}) {
    detail::OpenArgs a;
    detail::open_args(identities, opts, a);
    detail::CBuffer msg;
    ostrakon_seal_v2_open_result res{};
    detail::check(ostrakon_seal_v2_open(detail::ptr_or_null(envelope), envelope.size(), a.ids.data(), a.ids.size(),
                                        detail::ptr_or_null(expected_ad), expected_ad.size(), &a.o,
                                        &msg.p, &msg.n, &res),
                  "open");
    return Opened{msg.take(), detail::to_result(res)};
}

// Open an envelope read from `rd`, streaming the message to `wr`.
//
// WARNING (SPEC-v2 11, "Release of plaintext"): message bytes reach `wr` as
// soon as their chunk's tag verified. A later failure throws and INVALIDATES
// everything already written: the caller must discard it. With FLAGS.SIGNED
// the last 53 829 message bytes are held back until the signature verified.
inline OpenResult open_stream(const ReadFn& rd, const WriteFn& wr,
                              const std::vector<IdentityRef>& identities,
                              std::span<const std::uint8_t> expected_ad = {},
                              const OpenOptions& opts = {}) {
    detail::OpenArgs a;
    detail::open_args(identities, opts, a);
    detail::StreamCtx s{&rd, &wr, {}};
    ostrakon_seal_v2_open_result res{};
    int rc = ostrakon_seal_v2_open_stream(detail::osv2cpp_tramp_stream_read, &s, detail::osv2cpp_tramp_stream_write, &s,
                                          a.ids.data(), a.ids.size(), detail::ptr_or_null(expected_ad),
                                          expected_ad.size(), &a.o, &res);
    detail::check_with(rc, s.slot, "open_stream");
    return detail::to_result(res);
}

// ---------------------------------------------------------------------------
// Random-access opening (section 11 "Random access", TSEAL-00104)
// ---------------------------------------------------------------------------

struct RandomAccessInfo {
    std::uint8_t profile = 0;
    std::uint16_t flags = 0;
    std::uint64_t ts_ms = 0;                 // never a trusted time
    std::uint16_t nrecip = 0;
    // The kid of the identity that opened the stanza. UNCHECKED: no recipient
    // binding is verified.
    Kid recipient_kid{};
    std::uint64_t message_length = 0;        // padding prefix and trailer excluded
    bool is_signed = false;                  // FLAGS.SIGNED only: NO signer was verified
    std::vector<std::uint8_t> ad;            // authenticated by the header MAC
};

// Reads part of the message without reading the whole payload. Before it is
// returned, opening steps 1-7 ran exactly as a full open, and the final chunk
// was verified. What it does NOT give: no signer (a signed envelope read this
// way has no sender authentication and no forwarding detection), and no
// completeness (bytes never read are not checked). A read that fails
// authentication SPENDS the reader: every later read throws DecryptionError
// and the caller MUST treat the envelope as invalid. Not safe for concurrent
// use. Move-only; the destructor wipes the payload key (C _free).
class RandomAccessReader {
public:
    RandomAccessReader() = default;
    RandomAccessReader(const RandomAccessReader&) = delete;
    RandomAccessReader& operator=(const RandomAccessReader&) = delete;
    RandomAccessReader(RandomAccessReader&& o) noexcept
        : p_(std::exchange(o.p_, nullptr)), src_(std::move(o.src_)), owned_(std::move(o.owned_)) {}
    RandomAccessReader& operator=(RandomAccessReader&& o) noexcept {
        if (this != &o) {
            reset();
            p_ = std::exchange(o.p_, nullptr);
            src_ = std::move(o.src_);
            owned_ = std::move(o.owned_);
        }
        return *this;
    }
    ~RandomAccessReader() { reset(); }

    // Over a read-at source of `envelope_len` bytes; `read_at` is owned by the
    // reader. The source MUST NOT change while the reader is used. A throw from
    // `read_at` is rethrown here (or from read()) and never crosses the C layer.
    static RandomAccessReader open(ReadAtFn read_at, std::uint64_t envelope_len,
                                   const std::vector<IdentityRef>& identities,
                                   std::span<const std::uint8_t> expected_ad = {},
                                   std::optional<std::size_t> max_anonymous_stanzas = std::nullopt) {
        RandomAccessReader r;
        r.src_ = std::make_unique<detail::ReadAtCtx>();
        r.src_->fn = std::move(read_at);
        if (!r.src_->fn)
            throw InvalidArgument(OSTRAKON_SEAL_V2_E_INVALID_ARG, "ostrakon_seal v2: empty read-at callable");
        std::vector<const ostrakon_seal_v2_identity*> ids;
        for (const auto& id : identities) ids.push_back(id.c_ptr());
        ostrakon_seal_v2_random_access_options o;
        ostrakon_seal_v2_random_access_options_init(&o);
        std::size_t anon = max_anonymous_stanzas.value_or(0);
        if (max_anonymous_stanzas) o.max_anonymous_stanzas = &anon;
        int rc = ostrakon_seal_v2_open_random_access(detail::osv2cpp_tramp_read_at, r.src_.get(), envelope_len,
                                                     ids.data(), ids.size(), detail::ptr_or_null(expected_ad),
                                                     expected_ad.size(), &o, &r.p_);
        detail::check_with(rc, r.src_->slot, "RandomAccessReader::open");
        return r;
    }

    // Over an envelope the reader takes ownership of (moved in, never copied
    // by the C layer: the vector's storage stays put while the reader lives).
    static RandomAccessReader open(std::vector<std::uint8_t> envelope,
                                   const std::vector<IdentityRef>& identities,
                                   std::span<const std::uint8_t> expected_ad = {},
                                   std::optional<std::size_t> max_anonymous_stanzas = std::nullopt) {
        RandomAccessReader r;
        r.owned_ = std::make_unique<std::vector<std::uint8_t>>(std::move(envelope));
        r.open_buffer(std::span<const std::uint8_t>(*r.owned_), identities, expected_ad, max_anonymous_stanzas);
        return r;
    }

    // Over a BORROWED buffer: it must stay unchanged and outlive the reader.
    static RandomAccessReader open_borrowed(std::span<const std::uint8_t> envelope,
                                            const std::vector<IdentityRef>& identities,
                                            std::span<const std::uint8_t> expected_ad = {},
                                            std::optional<std::size_t> max_anonymous_stanzas = std::nullopt) {
        RandomAccessReader r;
        r.open_buffer(envelope, identities, expected_ad, max_anonymous_stanzas);
        return r;
    }

    [[nodiscard]] explicit operator bool() const noexcept { return p_ != nullptr; }
    // Lvalues only: the pointer of a temporary dies with it.
    [[nodiscard]] const ostrakon_seal_v2_random_access* c_ptr() const& noexcept { return p_; }
    const ostrakon_seal_v2_random_access* c_ptr() const&& = delete;

    // Copy message bytes [offset, offset + buf.size()) into `buf`, clamped to
    // the end of the message; returns the count. buf.size() above
    // kRandomAccessMaxRead (16 MiB) is InvalidFormat and does not spend the
    // reader. On any throw no message byte is left in `buf`.
    std::size_t read(std::uint64_t offset, std::span<std::uint8_t> buf) {
        if (!p_) throw InvalidArgument(OSTRAKON_SEAL_V2_E_INVALID_ARG, "ostrakon_seal v2: empty reader");
        std::size_t got = 0;
        int rc = ostrakon_seal_v2_random_access_read(p_, offset, buf.empty() ? nullptr : buf.data(), buf.size(), &got);
        if (rc != OSTRAKON_SEAL_V2_OK) {
            if (src_) detail::check_with(rc, src_->slot, "RandomAccessReader::read");
            detail::throw_code(rc, "RandomAccessReader::read");
        }
        return got;
    }

    // As read(), into a new vector of at most `len` bytes.
    std::vector<std::uint8_t> read(std::uint64_t offset, std::size_t len) {
        if (len > kRandomAccessMaxRead)   // before allocating; the C layer refuses it too
            throw InvalidFormat(OSTRAKON_SEAL_V2_E_INVALID_FORMAT,
                                "ostrakon_seal v2: one random-access read is at most 16 MiB");
        std::vector<std::uint8_t> out(len);
        out.resize(read(offset, std::span<std::uint8_t>(out)));
        return out;
    }

    [[nodiscard]] RandomAccessInfo info() const {
        if (!p_) throw InvalidArgument(OSTRAKON_SEAL_V2_E_INVALID_ARG, "ostrakon_seal v2: empty reader");
        ostrakon_seal_v2_random_access_info i{};
        ostrakon_seal_v2_random_access_get_info(p_, &i);
        RandomAccessInfo o;
        o.profile = i.profile;
        o.flags = i.flags;
        o.ts_ms = i.ts_ms;
        o.nrecip = i.nrecip;
        std::memcpy(o.recipient_kid.data(), i.recipient_kid, kKidBytes);
        o.message_length = i.message_length;
        o.is_signed = i.is_signed != 0;
        if (i.ad_len) o.ad.assign(i.ad, i.ad + i.ad_len);
        return o;
    }

    [[nodiscard]] std::uint64_t message_length() const { return info().message_length; }

private:
    void open_buffer(std::span<const std::uint8_t> envelope, const std::vector<IdentityRef>& identities,
                     std::span<const std::uint8_t> expected_ad, std::optional<std::size_t> max_anonymous_stanzas) {
        std::vector<const ostrakon_seal_v2_identity*> ids;
        for (const auto& id : identities) ids.push_back(id.c_ptr());
        ostrakon_seal_v2_random_access_options o;
        ostrakon_seal_v2_random_access_options_init(&o);
        std::size_t anon = max_anonymous_stanzas.value_or(0);
        if (max_anonymous_stanzas) o.max_anonymous_stanzas = &anon;
        detail::check(ostrakon_seal_v2_open_random_access_buffer(detail::ptr_or_null(envelope), envelope.size(),
                                                                 ids.data(), ids.size(),
                                                                 detail::ptr_or_null(expected_ad), expected_ad.size(),
                                                                 &o, &p_),
                      "RandomAccessReader::open");
    }
    void reset() noexcept {
        ostrakon_seal_v2_random_access_free(p_);   // wipes the payload key; before its source
        p_ = nullptr;
        src_.reset();
        owned_.reset();
    }
    ostrakon_seal_v2_random_access* p_ = nullptr;
    std::unique_ptr<detail::ReadAtCtx> src_;
    std::unique_ptr<std::vector<std::uint8_t>> owned_;
};

// ---------------------------------------------------------------------------
// Re-wrapping (section 12)
// ---------------------------------------------------------------------------

namespace detail {
inline std::vector<const ostrakon_seal_v2_recipient*> c_recipients(const std::vector<RecipientRef>& rs) {
    std::vector<const ostrakon_seal_v2_recipient*> v;
    v.reserve(rs.size());
    for (const auto& r : rs) v.push_back(r.c_ptr());
    return v;
}
inline std::vector<const ostrakon_seal_v2_identity*> c_identities(const std::vector<IdentityRef>& ids) {
    std::vector<const ostrakon_seal_v2_identity*> v;
    v.reserve(ids.size());
    for (const auto& i : ids) v.push_back(i.c_ptr());
    return v;
}
} // namespace detail

// The same file key wrapped to `new_recipients` (only NRECIP changes; the
// payload is copied byte for byte). `max_anonymous_stanzas` has the open
// meaning (nullopt: 1 024; 0: refuse every anonymous envelope).
inline void rewrap_stream(const ReadFn& rd, const WriteFn& wr,
                          const std::vector<IdentityRef>& identities,
                          const std::vector<RecipientRef>& new_recipients,
                          std::optional<std::size_t> max_anonymous_stanzas = std::nullopt) {
    auto ids = detail::c_identities(identities);
    auto rs = detail::c_recipients(new_recipients);
    std::size_t anon = max_anonymous_stanzas.value_or(0);
    detail::StreamCtx s{&rd, &wr, {}};
    int rc = ostrakon_seal_v2_rewrap_stream(detail::osv2cpp_tramp_stream_read, &s, detail::osv2cpp_tramp_stream_write, &s,
                                            ids.data(), ids.size(), rs.data(), rs.size(),
                                            max_anonymous_stanzas ? &anon : nullptr);
    detail::check_with(rc, s.slot, "rewrap_stream");
}

inline std::vector<std::uint8_t> rewrap(std::span<const std::uint8_t> envelope,
                                        const std::vector<IdentityRef>& identities,
                                        const std::vector<RecipientRef>& new_recipients,
                                        std::optional<std::size_t> max_anonymous_stanzas = std::nullopt) {
    if (max_anonymous_stanzas) {
        // The C one-shot uses the default bound; a bound goes through the stream.
        std::size_t off = 0;
        std::vector<std::uint8_t> out;
        ReadFn rd = [&](std::span<std::uint8_t> b) {
            std::size_t n = std::min(b.size(), envelope.size() - off);
            if (n) std::memcpy(b.data(), envelope.data() + off, n);
            off += n;
            return n;
        };
        WriteFn wr = [&](std::span<const std::uint8_t> d) { out.insert(out.end(), d.begin(), d.end()); };
        rewrap_stream(rd, wr, identities, new_recipients, max_anonymous_stanzas);
        return out;
    }
    auto ids = detail::c_identities(identities);
    auto rs = detail::c_recipients(new_recipients);
    detail::CBuffer out;
    detail::check(ostrakon_seal_v2_rewrap(detail::ptr_or_null(envelope), envelope.size(), ids.data(), ids.size(),
                                          rs.data(), rs.size(), &out.p, &out.n),
                  "rewrap");
    return out.take();
}

// ---------------------------------------------------------------------------
// Inspection (no secrets; NOTHING here is authenticated)
// ---------------------------------------------------------------------------

struct Inspection {
    std::uint64_t ts_ms = 0;
    std::uint8_t profile = 0;
    std::uint16_t flags = 0;
    bool is_signed = false, is_anonymous = false, is_padded = false;
    std::uint16_t nrecip = 0;
    std::vector<std::array<std::uint8_t, kTagBytes>> tags;
    std::vector<std::uint8_t> ad;
    std::size_t header_length = 0;
    std::size_t payload_length = 0;
    // matching_stanzas[r]: the stanza indices whose tag matches recipient r
    // (empty outer vector for an ANONYMOUS envelope).
    std::vector<std::vector<std::size_t>> matching_stanzas;
};

inline Inspection inspect(std::span<const std::uint8_t> envelope,
                          const std::vector<RecipientRef>& recipients = {}) {
    auto rs = detail::c_recipients(recipients);
    ostrakon_seal_v2_inspection* in = nullptr;
    detail::check(ostrakon_seal_v2_inspect(detail::ptr_or_null(envelope), envelope.size(), rs.data(), rs.size(), &in),
                  "inspect");
    std::unique_ptr<ostrakon_seal_v2_inspection, void (*)(ostrakon_seal_v2_inspection*)> guard(
        in, ostrakon_seal_v2_inspection_free);
    Inspection o;
    o.ts_ms = in->ts_ms;
    o.profile = in->profile;
    o.flags = in->flags;
    o.is_signed = in->is_signed != 0;
    o.is_anonymous = in->is_anonymous != 0;
    o.is_padded = in->is_padded != 0;
    o.nrecip = in->nrecip;
    o.tags.resize(in->nrecip);
    for (std::size_t k = 0; k < in->nrecip; ++k) std::memcpy(o.tags[k].data(), in->tags[k], kTagBytes);
    if (in->ad_len) o.ad.assign(in->ad, in->ad + in->ad_len);
    o.header_length = in->header_length;
    o.payload_length = in->payload_length;
    o.matching_stanzas.resize(in->n_match_recipients);
    for (std::size_t r = 0; r < in->n_match_recipients; ++r)
        for (std::size_t k = 0; k < in->nrecip; ++k)
            if (in->match[r * in->nrecip + k]) o.matching_stanzas[r].push_back(k);
    return o;
}

// ---------------------------------------------------------------------------
// Epoch recipient keys (section 13)
// ---------------------------------------------------------------------------

struct EpochBundleInfo {
    std::uint8_t version = 0;
    std::uint8_t profile = 0;
    Kid identity_kid{};
    std::uint64_t not_before = 0, not_after = 0, seq = 0;    // Unix seconds; SEQ
    std::vector<std::uint8_t> epoch_public_key;               // raw bytes, NOT verified
};

// Structural parse only (BadKey; both profiles since TSEAL-00114). NOTHING here is
// verified: seal to an epoch key only through epoch_recipient().
inline EpochBundleInfo parse_epoch_bundle(std::span<const std::uint8_t> bundle) {
    ostrakon_seal_v2_epoch_bundle_info i{};
    detail::check(ostrakon_seal_v2_epoch_bundle_parse(detail::ptr_or_null(bundle), bundle.size(), &i),
                  "parse_epoch_bundle");
    EpochBundleInfo o;
    o.version = i.version;
    o.profile = i.profile;
    std::memcpy(o.identity_kid.data(), i.identity_kid, kKidBytes);
    o.not_before = i.not_before;
    o.not_after = i.not_after;
    o.seq = i.seq;
    o.epoch_public_key.assign(i.epoch_public_key, i.epoch_public_key + i.epoch_public_key_len);
    return o;
}

struct EpochPolicy {
    std::vector<SignerPublicRef> pinned;       // pinned identity keys
    // The time this verification checks the window at (kNow: the clock). Not
    // stored in the returned key: every seal and rewrap re-checks the window
    // against the real clock.
    std::uint64_t now_unix = kNow;
    std::uint64_t max_lifetime = 0;            // 0: 8 days
    std::uint64_t min_seq = 0;                 // highest SEQ seen for this (identity, profile)
    // The bundle with the highest SEQ this sender accepted for the same
    // (IDENTITY_KID, PROFILE) (rollback rule, TSEAL-00102). nullopt: none.
    std::optional<std::vector<std::uint8_t>> previous_bundle;
};

// Verify a bundle as a sender must before sealing to it; any failure is
// BadKey (a previous bundle of another identity or profile: InvalidFormat),
// never a fallback to another key.
inline Recipient epoch_recipient(std::span<const std::uint8_t> bundle, const EpochPolicy& policy,
                                 std::uint8_t profile = kProfileMLKEM1024) {
    std::vector<const ostrakon_seal_v2_signer_public*> pins;
    for (const auto& p : policy.pinned) pins.push_back(p.c_ptr());
    ostrakon_seal_v2_epoch_policy p;
    ostrakon_seal_v2_epoch_policy_init(&p);
    p.pinned = pins.data();
    p.n_pinned = pins.size();
    p.now_unix = policy.now_unix;
    p.max_lifetime = policy.max_lifetime;
    p.min_seq = policy.min_seq;
    if (policy.previous_bundle) {
        static const std::uint8_t empty_bundle[1] = {0};
        p.previous_bundle = policy.previous_bundle->empty() ? empty_bundle : policy.previous_bundle->data();
        p.previous_bundle_len = policy.previous_bundle->size();
    }
    ostrakon_seal_v2_recipient* r = nullptr;
    detail::check(ostrakon_seal_v2_epoch_recipient(detail::ptr_or_null(bundle), bundle.size(), profile, &p, &r),
                  "epoch_recipient");
    return Recipient::adopt(r);
}

struct EpochKey {
    Identity identity;                 // holds the FRESH epoch seed (RAND_priv_bytes, never derived)
    std::vector<std::uint8_t> bundle;  // signed by the identity key
};

// Issue a new epoch key: a fresh seed and its bundle signed by `identity_key`.
// `not_before` kNow reads the clock; `lifetime` 0 means 8 days. Keep the
// epoch seed only until NOT_AFTER plus a grace period.
inline EpochKey issue_epoch_key(const SignerKey& identity_key, std::uint64_t seq,
                                std::uint64_t not_before = kNow, std::uint64_t lifetime = 0,
                                std::uint8_t profile = kProfileMLKEM1024) {
    ostrakon_seal_v2_identity* id = nullptr;
    detail::CBuffer b;
    detail::check(ostrakon_seal_v2_issue_epoch_key(detail::need(identity_key.c_ptr(), "issue_epoch_key"), profile, seq, not_before, lifetime,
                                                   &id, &b.p, &b.n),
                  "issue_epoch_key");
    return EpochKey{Identity::adopt(id), b.take()};
}

#ifdef OSTRAKON_SEAL_TEST_SEAMS
// Test-only (TESS-00062): fix the clock of the seal / rewrap epoch window
// check and the default clock of epoch_recipient (Unix seconds); kNow restores
// the real clock. Exists only with OSTRAKON_SEAL_TEST_SEAMS and the C
// test-seams object. Not thread-safe.
inline void test_set_epoch_now(std::uint64_t now) noexcept { ostrakon_seal_v2_test_set_epoch_now(now); }
#endif

} // namespace ostrakon_seal::v2

#endif // OSTRAKON_SEAL_V2_HPP
