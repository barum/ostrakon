// SPDX-License-Identifier: Apache-2.0

// ostrakon_seal.hpp — C++ wrapper over the C reference (../c/ostrakon_seal.h).
//
// Pure post-quantum encryption envelope: ML-KEM-1024 + AES-256-GCM (or
// ChaCha20-Poly1305) + a 32-byte UtC commitment tag.
//
// This header provides idiomatic C++ types (std::vector<std::uint8_t>,
// std::span, std::string for error messages, RAII for key zeroization)
// over the C ABI. It links against `ostrakon_seal.o` from the C reference
// build (which compiles hkdf_sha3.c in, TSEAL-00075), plus libcrypto for
// OpenSSL 3.5+.
//
// Authority order: whitepaper -> python/ostrakon_seal.py -> c/ostrakon_seal.h -> THIS
// HEADER. The C header is the canonical ABI; the C++ wrapper is a thin
// adapter that adds type safety and RAII.

#ifndef OSTRAKON_SEAL_HPP
#define OSTRAKON_SEAL_HPP

#include <array>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

extern "C" {
#include "ostrakon_seal.h"
}

namespace ostrakon_seal {

inline constexpr std::uint8_t kVariant = OSTRAKON_SEAL_VARIANT;
inline constexpr std::uint8_t kSuiteMLKEM1024AESGCM = OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM;
inline constexpr std::uint8_t kSuiteMLKEM1024ChaCha = OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA;
// Hybrid suite 0x06: X25519 + ML-KEM-1024 + AES-256-GCM + UtC (TSEAL-00031).
inline constexpr std::uint8_t kSuiteHybridX25519MLKEM1024AESGCM =
    OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
inline constexpr std::size_t  kHeaderBytes        = OSTRAKON_SEAL_HEADER_BYTES;
inline constexpr std::size_t  kMLKem1024PKBytes   = OSTRAKON_SEAL_MLKEM1024_PK_BYTES;
inline constexpr std::size_t  kMLKem1024SKBytes   = OSTRAKON_SEAL_MLKEM1024_SK_BYTES;
inline constexpr std::size_t  kMLKem1024CTBytes   = OSTRAKON_SEAL_MLKEM1024_CT_BYTES;
inline constexpr std::size_t  kMLKem1024SSBytes   = OSTRAKON_SEAL_MLKEM1024_SS_BYTES;
inline constexpr std::size_t  kX25519PKBytes      = OSTRAKON_SEAL_X25519_PK_BYTES;
inline constexpr std::size_t  kX25519SKBytes      = OSTRAKON_SEAL_X25519_SK_BYTES;
inline constexpr std::size_t  kHybridPKBytes      = OSTRAKON_SEAL_HYBRID_PK_BYTES;
inline constexpr std::size_t  kHybridSKBytes      = OSTRAKON_SEAL_HYBRID_SK_BYTES;
inline constexpr std::size_t  kHybridCTBytes      = OSTRAKON_SEAL_HYBRID_CT_BYTES;
inline constexpr std::size_t  kHybridSeedBytes    = OSTRAKON_SEAL_HYBRID_SEED_BYTES;
inline constexpr std::size_t  kMLKem1024SeedBytes = OSTRAKON_SEAL_MLKEM1024_SEED_BYTES;
inline constexpr std::size_t  kAEADNonceBytes     = OSTRAKON_SEAL_AEAD_NONCE_BYTES;
inline constexpr std::size_t  kAEADTagBytes       = OSTRAKON_SEAL_AEAD_TAG_BYTES;
inline constexpr std::size_t  kCommitBytes        = OSTRAKON_SEAL_COMMIT_BYTES;
inline constexpr std::size_t  kMaxKEMCTLen        = OSTRAKON_SEAL_MAX_KEM_CT_LEN;
inline constexpr std::size_t  kMaxADLen           = OSTRAKON_SEAL_MAX_AD_LEN;
// Plaintext cap, 2^32 bytes inclusive. uint64_t so it is exact on 32-bit
// targets (TSEAL-00051).
inline constexpr std::uint64_t kMaxPlaintext       = OSTRAKON_SEAL_MAX_PLAINTEXT;
inline constexpr std::uint64_t kMaxEnvelopeLen     = OSTRAKON_SEAL_MAX_ENVELOPE_LEN;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

class Error : public std::runtime_error {
public:
    explicit Error(int code, std::string what)
        : std::runtime_error(std::move(what)), code_(code) {}
    [[nodiscard]] int code() const noexcept { return code_; }
private:
    int code_;
};

class UnknownVariant : public Error {
public: using Error::Error;
};
class UnknownSuite : public Error {
public: using Error::Error;
};
class InvalidLength : public Error {
public: using Error::Error;
};
class DecryptionError : public Error {
public:
    DecryptionError() : Error(OSTRAKON_SEAL_E_DECRYPT_FAILED, "ostrakon_seal: envelope failed authentication") {}
};
// Key-class structural error (OSTRAKON_SEAL_E_BAD_KEY): suite/key mismatch,
// a key of the wrong length, or (TSEAL-00056) an expanded private key given
// where the seed is required. Distinguishable from DecryptionError by design.
class BadKey : public Error {
public: using Error::Error;
};
// RETIRED (TSEAL-00087): the C library no longer returns
// OSTRAKON_SEAL_E_CTR_EXHAUSTED (the sender borrows last_ts + 1 instead), so
// nothing throws this any more. Kept so existing catch clauses compile.
class CounterExhausted : public Error {
public: using Error::Error;
};
// The clock reading is outside [0, 2^48-1] (e.g. a pre-1970 clock), or the
// sender counter is exhausted at the maximum timestamp (TESS-00054,
// TSEAL-00087; Python ClockRangeError). Sender-side only; state unchanged.
class ClockRangeError : public Error {
public: using Error::Error;
};

namespace detail {

inline void throw_for_code(int rc, const char* where) {
    switch (rc) {
        case OSTRAKON_SEAL_OK: return;
        case OSTRAKON_SEAL_E_INVALID_LEN:
            throw InvalidLength(rc, std::string("ostrakon_seal: invalid length at ") + where);
        case OSTRAKON_SEAL_E_UNKNOWN_VARIANT:
            throw UnknownVariant(rc, std::string("ostrakon_seal: unknown variant byte at ") + where);
        case OSTRAKON_SEAL_E_UNKNOWN_SUITE:
            throw UnknownSuite(rc, std::string("ostrakon_seal: unknown suite byte at ") + where);
        case OSTRAKON_SEAL_E_DECRYPT_FAILED:
            throw DecryptionError();
        case OSTRAKON_SEAL_E_RNG:
            throw Error(rc, "ostrakon_seal: CSPRNG failure");
        case OSTRAKON_SEAL_E_BUF_TOO_SMALL:
            throw Error(rc, "ostrakon_seal: output buffer too small");
        case OSTRAKON_SEAL_E_BAD_KEY:
            throw BadKey(rc, std::string("ostrakon_seal: bad key at ") + where);
        case OSTRAKON_SEAL_E_CTR_EXHAUSTED:
            throw CounterExhausted(rc, std::string("ostrakon_seal: sender counter exhausted for this millisecond at ") + where);
        case OSTRAKON_SEAL_E_CLOCK_RANGE:
            throw ClockRangeError(rc, std::string("ostrakon_seal: clock reading outside the 48-bit timestamp range at ") + where);
        default:
            throw Error(rc, std::string("ostrakon_seal: internal error at ") + where);
    }
}

// TSEAL-00051: refuse oversized inputs before allocating an output buffer
// or doing any KEM/AEAD work. The C library enforces the same caps; these
// checks stop the wrapper from first allocating a multi-GiB vector.
inline void check_encrypt_lengths(std::size_t pt_len, std::size_t ad_len,
                                  std::size_t need, const char* where) {
    if (static_cast<std::uint64_t>(pt_len) > kMaxPlaintext ||
        static_cast<std::uint64_t>(ad_len) > static_cast<std::uint64_t>(kMaxADLen) ||
        need == 0) {
        throw InvalidLength(OSTRAKON_SEAL_E_INVALID_LEN,
                            std::string("ostrakon_seal: invalid length at ") + where);
    }
}

// TSEAL-00084 (seal-interop-matrix-8): an envelope shorter than the 16-byte
// header -- including an empty vector, whose data() may be nullptr -- is
// InvalidLength here, before the C library sees the pointer, as in every
// other port. (The C library also checks the length before the pointer
// since TSEAL-00075; this keeps the wrapper right on its own.)
inline void check_envelope_length(std::size_t env_len, const char* where) {
    if (env_len < static_cast<std::size_t>(OSTRAKON_SEAL_HEADER_BYTES) ||
        static_cast<std::uint64_t>(env_len) > kMaxEnvelopeLen) {
        throw InvalidLength(OSTRAKON_SEAL_E_INVALID_LEN,
                            std::string("ostrakon_seal: invalid length at ") + where);
    }
}

} // namespace detail

// ---------------------------------------------------------------------------
// Keys (RAII)
// ---------------------------------------------------------------------------

class PublicKey {
public:
    PublicKey() = default;
    explicit PublicKey(const ostrakon_seal_pub_t& src) : inner_(src) {}

    [[nodiscard]] const ostrakon_seal_pub_t* c_ptr() const noexcept { return &inner_; }
    [[nodiscard]] ostrakon_seal_pub_t* c_ptr() noexcept { return &inner_; }
    [[nodiscard]] std::uint8_t suite() const noexcept { return inner_.suite; }

    [[nodiscard]] std::vector<std::uint8_t> to_bytes() const {
        return std::vector<std::uint8_t>(inner_.pk, inner_.pk + kMLKem1024PKBytes);
    }

    static PublicKey from_bytes(const std::vector<std::uint8_t>& pk, std::uint8_t suite) {
        if (pk.size() != kMLKem1024PKBytes) {
            throw BadKey(OSTRAKON_SEAL_E_BAD_KEY, "ostrakon_seal: public key must be 1568 bytes");
        }
        PublicKey out;
        out.inner_.suite = suite;
        std::memcpy(out.inner_.pk, pk.data(), kMLKem1024PKBytes);
        return out;
    }

private:
    ostrakon_seal_pub_t inner_{};
};

// Private key — zeroizes on destruction.
class PrivateKey {
public:
    PrivateKey() = default;
    explicit PrivateKey(const ostrakon_seal_priv_t& src) : inner_(src) {}

    PrivateKey(const PrivateKey&) = delete;
    PrivateKey& operator=(const PrivateKey&) = delete;
    PrivateKey(PrivateKey&& other) noexcept : inner_(other.inner_) {
        std::memset(&other.inner_, 0, sizeof(other.inner_));
    }
    PrivateKey& operator=(PrivateKey&& other) noexcept {
        if (this != &other) {
            ostrakon_seal_zeroize_priv(&inner_);
            inner_ = other.inner_;
            std::memset(&other.inner_, 0, sizeof(other.inner_));
        }
        return *this;
    }
    ~PrivateKey() { ostrakon_seal_zeroize_priv(&inner_); }

    [[nodiscard]] const ostrakon_seal_priv_t* c_ptr() const noexcept { return &inner_; }
    [[nodiscard]] ostrakon_seal_priv_t* c_ptr() noexcept { return &inner_; }
    [[nodiscard]] std::uint8_t suite() const noexcept { return inner_.suite; }

    // Seed-only import (TSEAL-00056): the 64-byte FIPS 203 seed (d || z) is
    // the only private-key interchange form. Any other length -- including a
    // 3168-byte expanded key -- throws BadKey; use from_expanded_legacy() to
    // load a key issued before TSEAL-00056.
    static PrivateKey from_seed(const std::vector<std::uint8_t>& seed, std::uint8_t suite) {
        PrivateKey out;
        int rc = ostrakon_seal_keypair_from_seed(suite, seed.data(), seed.size(),
                                                 &out.inner_, nullptr);
        detail::throw_for_code(rc, "PrivateKey::from_seed");
        return out;
    }

    // Same as from_seed(): the seed is the byte form of a private key.
    static PrivateKey from_bytes(const std::vector<std::uint8_t>& seed, std::uint8_t suite) {
        return from_seed(seed, suite);
    }

    // LEGACY: load an expanded 3168-byte decapsulation key (FIPS 203 hash
    // check enforced). Only for decrypting envelopes sealed to keys issued
    // before TSEAL-00056; such keys cannot be converted to a seed.
    static PrivateKey from_expanded_legacy(const std::vector<std::uint8_t>& sk, std::uint8_t suite) {
        PrivateKey out;
        int rc = ostrakon_seal_priv_from_expanded_legacy(suite, sk.data(), sk.size(),
                                                         &out.inner_, nullptr);
        detail::throw_for_code(rc, "PrivateKey::from_expanded_legacy");
        return out;
    }

private:
    ostrakon_seal_priv_t inner_{};
};

// ---------------------------------------------------------------------------
// Hybrid keys (suite 0x06, RAII) — TSEAL-00031
// ---------------------------------------------------------------------------
//
// Separate types from the non-hybrid PublicKey/PrivateKey so the non-hybrid
// API stays byte-for-byte unchanged. These wrap the dedicated
// ostrakon_seal_pub_hybrid_t / ostrakon_seal_priv_hybrid_t C structs (1600 B pk,
// 3200 B sk = ML-KEM-1024 half || X25519 half). Always tagged suite 0x06.

class HybridPublicKey {
public:
    HybridPublicKey() = default;
    explicit HybridPublicKey(const ostrakon_seal_pub_hybrid_t& src) : inner_(src) {}

    [[nodiscard]] const ostrakon_seal_pub_hybrid_t* c_ptr() const noexcept { return &inner_; }
    [[nodiscard]] ostrakon_seal_pub_hybrid_t* c_ptr() noexcept { return &inner_; }
    [[nodiscard]] std::uint8_t suite() const noexcept { return inner_.suite; }

    [[nodiscard]] std::vector<std::uint8_t> to_bytes() const {
        return std::vector<std::uint8_t>(inner_.pk, inner_.pk + kHybridPKBytes);
    }

    static HybridPublicKey from_bytes(const std::vector<std::uint8_t>& pk) {
        if (pk.size() != kHybridPKBytes) {
            throw BadKey(OSTRAKON_SEAL_E_BAD_KEY,
                         "ostrakon_seal: hybrid public key must be 1600 bytes");
        }
        HybridPublicKey out;
        out.inner_.suite = kSuiteHybridX25519MLKEM1024AESGCM;
        std::memcpy(out.inner_.pk, pk.data(), kHybridPKBytes);
        return out;
    }

private:
    ostrakon_seal_pub_hybrid_t inner_{};
};

// Hybrid private key — zeroizes on destruction.
class HybridPrivateKey {
public:
    HybridPrivateKey() = default;
    explicit HybridPrivateKey(const ostrakon_seal_priv_hybrid_t& src) : inner_(src) {}

    HybridPrivateKey(const HybridPrivateKey&) = delete;
    HybridPrivateKey& operator=(const HybridPrivateKey&) = delete;
    HybridPrivateKey(HybridPrivateKey&& other) noexcept : inner_(other.inner_) {
        std::memset(&other.inner_, 0, sizeof(other.inner_));
    }
    HybridPrivateKey& operator=(HybridPrivateKey&& other) noexcept {
        if (this != &other) {
            ostrakon_seal_zeroize_priv_hybrid(&inner_);
            inner_ = other.inner_;
            std::memset(&other.inner_, 0, sizeof(other.inner_));
        }
        return *this;
    }
    ~HybridPrivateKey() { ostrakon_seal_zeroize_priv_hybrid(&inner_); }

    [[nodiscard]] const ostrakon_seal_priv_hybrid_t* c_ptr() const noexcept { return &inner_; }
    [[nodiscard]] ostrakon_seal_priv_hybrid_t* c_ptr() noexcept { return &inner_; }
    [[nodiscard]] std::uint8_t suite() const noexcept { return inner_.suite; }

    // Seed-only import (TSEAL-00056): the 96-byte hybrid seed (ML-KEM-1024
    // d || z, 64 B || X25519 scalar, 32 B). Any other length -- including a
    // 3200-byte expanded key -- throws BadKey.
    static HybridPrivateKey from_seed(const std::vector<std::uint8_t>& seed) {
        HybridPrivateKey out;
        int rc = ostrakon_seal_keypair_hybrid_from_seed(seed.data(), seed.size(),
                                                        &out.inner_, nullptr);
        detail::throw_for_code(rc, "HybridPrivateKey::from_seed");
        return out;
    }

    // Same as from_seed(): the seed is the byte form of a private key.
    static HybridPrivateKey from_bytes(const std::vector<std::uint8_t>& seed) {
        return from_seed(seed);
    }

    // LEGACY: load an expanded 3200-byte hybrid key (ML-KEM-1024 sk || X25519
    // scalar) issued before TSEAL-00056.
    static HybridPrivateKey from_expanded_legacy(const std::vector<std::uint8_t>& sk) {
        HybridPrivateKey out;
        int rc = ostrakon_seal_priv_hybrid_from_expanded_legacy(sk.data(), sk.size(),
                                                                &out.inner_, nullptr);
        detail::throw_for_code(rc, "HybridPrivateKey::from_expanded_legacy");
        return out;
    }

private:
    ostrakon_seal_priv_hybrid_t inner_{};
};

struct DecodedHeader {
    std::uint64_t timestamp_ms{};
    std::uint8_t  variant{};
    std::uint8_t  suite{};
    std::uint16_t counter{};
    std::uint16_t kem_ct_len{};
    std::uint32_t ad_len{};
};

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

inline std::pair<PrivateKey, PublicKey> generate_keypair(std::uint8_t suite = kSuiteMLKEM1024AESGCM) {
    PrivateKey priv;
    PublicKey pub;
    int rc = ostrakon_seal_generate_keypair(suite, priv.c_ptr(), pub.c_ptr());
    detail::throw_for_code(rc, "generate_keypair");
    return {std::move(priv), std::move(pub)};
}

// Fresh seed from the OS CSPRNG (64 B for 0x01/0x02, 96 B for 0x06). Persist
// THIS, never the expanded key (TSEAL-00056).
inline std::vector<std::uint8_t> generate_seed(std::uint8_t suite = kSuiteMLKEM1024AESGCM) {
    std::size_t n = (suite == kSuiteHybridX25519MLKEM1024AESGCM) ? kHybridSeedBytes
                                                                  : kMLKem1024SeedBytes;
    std::vector<std::uint8_t> seed(n);
    detail::throw_for_code(ostrakon_seal_generate_seed(suite, seed.data(), seed.size()),
                           "generate_seed");
    return seed;
}

// Deterministic suite 0x01/0x02 keypair from a 64-byte seed (TSEAL-00056).
// Any other length, including a 3168-byte expanded key, throws BadKey.
inline std::pair<PrivateKey, PublicKey>
generate_keypair_from_seed(const std::vector<std::uint8_t>& seed,
                           std::uint8_t suite = kSuiteMLKEM1024AESGCM) {
    PrivateKey priv;
    PublicKey pub;
    int rc = ostrakon_seal_keypair_from_seed(suite, seed.data(), seed.size(),
                                             priv.c_ptr(), pub.c_ptr());
    detail::throw_for_code(rc, "generate_keypair_from_seed");
    return {std::move(priv), pub};
}

inline std::vector<std::uint8_t> encrypt(
    const std::vector<std::uint8_t>& pt,
    const PublicKey& pub,
    std::uint8_t suite = kSuiteMLKEM1024AESGCM,
    const std::vector<std::uint8_t>& ad = {},
    std::uint64_t ts_ms = UINT64_MAX,
    std::uint16_t counter = 0)
{
    std::size_t need = ostrakon_seal_encrypt_output_size(pt.size(), ad.size());
    detail::check_encrypt_lengths(pt.size(), ad.size(), need, "encrypt");
    std::vector<std::uint8_t> out(need);
    std::size_t actual = need;
    int rc = ostrakon_seal_encrypt(
        pt.empty() ? nullptr : pt.data(), pt.size(),
        pub.c_ptr(), suite,
        ad.empty() ? nullptr : ad.data(), ad.size(),
        ts_ms, counter,
        out.data(), out.size(), &actual);
    detail::throw_for_code(rc, "encrypt");
    out.resize(actual);
    return out;
}

inline std::vector<std::uint8_t> decrypt(
    const std::vector<std::uint8_t>& env,
    const PrivateKey& priv,
    const std::vector<std::uint8_t>& expected_ad)
{
    // Upper bound: envelope size minus fixed overhead.
    detail::check_envelope_length(env.size(), "decrypt");
    std::size_t cap = env.size();
    std::vector<std::uint8_t> out(cap > 0 ? cap : 1);
    std::size_t actual = out.size();
    int rc = ostrakon_seal_decrypt(
        env.data(), env.size(),
        priv.c_ptr(),
        expected_ad.empty() ? nullptr : expected_ad.data(), expected_ad.size(),
        out.data(), out.size(), &actual);
    detail::throw_for_code(rc, "decrypt");
    out.resize(actual);
    return out;
}

// ---------------------------------------------------------------------------
// Hybrid operations (suite 0x06, TSEAL-00031)
// ---------------------------------------------------------------------------
//
// Mirror the non-hybrid surface but route to the C hybrid entry points
// (ostrakon_seal_*_hybrid). Suite is implicitly 0x06. Suite/key mismatch maps
// to the BadKey-class Error (OSTRAKON_SEAL_E_BAD_KEY); every auth-class failure
// (bad AEAD tag, bad commit, mangled ML-KEM ct, tampered X25519 ephemeral, AD
// mismatch) maps to the single DecryptionError. Both halves use the OS CSPRNG
// (the X25519 ephemeral is fresh per envelope, so K_session stays fresh and the
// deterministic HKDF nonce remains safe).

inline std::pair<HybridPrivateKey, HybridPublicKey> generate_keypair_hybrid() {
    HybridPrivateKey priv;
    HybridPublicKey pub;
    int rc = ostrakon_seal_generate_keypair_hybrid(priv.c_ptr(), pub.c_ptr());
    detail::throw_for_code(rc, "generate_keypair_hybrid");
    return {std::move(priv), std::move(pub)};
}

// Deterministically reconstruct a hybrid keypair from a 96-byte seed
// (ML-KEM-1024 seed d||z, 64 B || X25519 scalar, 32 B). Matches the
// Python/Go/Rust/C seed ordering — used by the conformance vectors.
inline std::pair<HybridPrivateKey, HybridPublicKey>
generate_keypair_hybrid_from_seed(const std::vector<std::uint8_t>& seed) {
    if (seed.size() != kHybridSeedBytes) {
        throw BadKey(OSTRAKON_SEAL_E_BAD_KEY,
                     "ostrakon_seal: hybrid seed must be 96 bytes");
    }
    HybridPrivateKey priv;
    HybridPublicKey pub;
    int rc = ostrakon_seal_generate_keypair_hybrid_from_seed(
        seed.data(), priv.c_ptr(), pub.c_ptr());
    detail::throw_for_code(rc, "generate_keypair_hybrid_from_seed");
    return {std::move(priv), std::move(pub)};
}

inline std::vector<std::uint8_t> encrypt_hybrid(
    const std::vector<std::uint8_t>& pt,
    const HybridPublicKey& pub,
    const std::vector<std::uint8_t>& ad = {},
    std::uint64_t ts_ms = UINT64_MAX,
    std::uint16_t counter = 0)
{
    std::size_t need = ostrakon_seal_encrypt_hybrid_output_size(pt.size(), ad.size());
    detail::check_encrypt_lengths(pt.size(), ad.size(), need, "encrypt_hybrid");
    std::vector<std::uint8_t> out(need);
    std::size_t actual = need;
    int rc = ostrakon_seal_encrypt_hybrid(
        pt.empty() ? nullptr : pt.data(), pt.size(),
        pub.c_ptr(),
        ad.empty() ? nullptr : ad.data(), ad.size(),
        ts_ms, counter,
        out.data(), out.size(), &actual);
    detail::throw_for_code(rc, "encrypt_hybrid");
    out.resize(actual);
    return out;
}

inline std::vector<std::uint8_t> decrypt_hybrid(
    const std::vector<std::uint8_t>& env,
    const HybridPrivateKey& priv,
    const std::vector<std::uint8_t>& expected_ad)
{
    detail::check_envelope_length(env.size(), "decrypt_hybrid");
    std::size_t cap = env.size();
    std::vector<std::uint8_t> out(cap > 0 ? cap : 1);
    std::size_t actual = out.size();
    int rc = ostrakon_seal_decrypt_hybrid(
        env.data(), env.size(),
        priv.c_ptr(),
        expected_ad.empty() ? nullptr : expected_ad.data(), expected_ad.size(),
        out.data(), out.size(), &actual);
    detail::throw_for_code(rc, "decrypt_hybrid");
    out.resize(actual);
    return out;
}

// Envelope size for suite 0x06, or 0 when pt_len / ad_len exceed their caps
// or the size does not fit in size_t (TSEAL-00051).
inline std::size_t envelope_size_hybrid(std::size_t pt_len, std::size_t ad_len) noexcept {
    return ostrakon_seal_encrypt_hybrid_output_size(pt_len, ad_len);
}

inline DecodedHeader peek_header(const std::vector<std::uint8_t>& env) {
    ostrakon_seal_header_t h{};
    int rc = ostrakon_seal_peek_header(env.data(), env.size(), &h);
    detail::throw_for_code(rc, "peek_header");
    return DecodedHeader{
        h.timestamp_ms, h.variant, h.suite, h.counter, h.kem_ct_len, h.ad_len
    };
}

// Structural AD peek (TSEAL-00047): returns a copy of the cleartext-on-wire
// associated-data bytes WITHOUT decrypting — the routing-before-decrypt
// companion to peek_header(). Canonical use: OstrakonID-as-AD routing.
//
// WARNING: the returned bytes are UNAUTHENTICATED until decrypt() succeeds —
// every byte is attacker-controlled. Routing/lookup only; never act on them
// as trusted data.
//
// Rejects exactly what peek_header rejects (unknown variant/suite, bad
// declared lengths) plus InvalidLength when the declared AD region extends
// past the envelope (truncated input).
inline std::vector<std::uint8_t> peek_ad(const std::vector<std::uint8_t>& env) {
    const std::uint8_t* ad = nullptr;
    std::uint32_t ad_len = 0;
    int rc = ostrakon_seal_peek_ad(env.data(), env.size(), &ad, &ad_len);
    detail::throw_for_code(rc, "peek_ad");
    return std::vector<std::uint8_t>(ad, ad + ad_len);
}

inline bool validate(const std::vector<std::uint8_t>& env) noexcept {
    return ostrakon_seal_validate(env.data(), env.size()) != 0;
}

inline bool validate_min_timestamp(const std::vector<std::uint8_t>& env, std::uint64_t min_ms) noexcept {
    return ostrakon_seal_validate_min_timestamp(env.data(), env.size(), min_ms) != 0;
}

// Envelope size for suites 0x01/0x02, or 0 when pt_len / ad_len exceed their
// caps or the size does not fit in size_t (TSEAL-00051).
inline std::size_t envelope_size(std::size_t pt_len, std::size_t ad_len) noexcept {
    return ostrakon_seal_encrypt_output_size(pt_len, ad_len);
}

#ifdef OSTRAKON_SEAL_TEST_SEAMS
// Test-only clock override (TESS-00062): exists only when the translation unit
// defines OSTRAKON_SEAL_TEST_SEAMS and links the C test-seams object.
inline void set_now_ms_for_testing(std::uint64_t value) noexcept {
    ostrakon_seal_set_now_ms_for_testing(value);
}
#endif

// ---------------------------------------------------------------------------
// SenderContext (TSEAL-00047, parity with Go/Rust/Python/TS)
// ---------------------------------------------------------------------------
//
// Stateful, internally-locked source of monotonic (timestamp_ms, counter)
// pairs for issuing many envelopes from one logical sender. Wraps the
// caller-synchronized C primitive `ostrakon_seal_sender_ctx_t` behind a
// std::mutex, so one instance is safe to share across threads.
//
// Counter semantics: the per-envelope K_session is fresh (new KEM
// encapsulation per envelope), so CTR is informational — uniqueness/security
// never depend on it — but monotonic (ts, ctr) per sender is the documented
// sender discipline. Before this class the C++ wrapper silently defaulted
// counter=0 on every encrypt() call; use SenderContext when issuing more
// than one envelope per sender.
//
// Inherits the C ABI's never-stall rule (TESS-00054, TSEAL-00087): a
// backward clock step stays on the last timestamp, counter exhaustion
// borrows last_ts + 1, and a clock outside [0, 2^48-1] (or exhaustion at
// 2^48-1) throws ClockRangeError with the state unchanged.
class SenderContext {
public:
    explicit SenderContext(std::uint8_t suite = kSuiteMLKEM1024AESGCM) {
        int rc = ostrakon_seal_sender_ctx_init(&ctx_, suite);
        detail::throw_for_code(rc, "sender_ctx_init");
    }
    SenderContext(const SenderContext&) = delete;
    SenderContext& operator=(const SenderContext&) = delete;

    [[nodiscard]] std::uint8_t suite() const noexcept { return ctx_.suite; }

    // Next monotonic (timestamp_ms, counter) pair; pass straight to
    // encrypt(). Throws ClockRangeError for an out-of-range clock.
    std::pair<std::uint64_t, std::uint16_t> next_counter() {
        std::lock_guard<std::mutex> lock(mu_);
        std::uint64_t ts = 0;
        std::uint16_t ctr = 0;
        int rc = ostrakon_seal_sender_ctx_next_counter(&ctx_, &ts, &ctr);
        detail::throw_for_code(rc, "sender_ctx_next_counter");
        return {ts, ctr};
    }

    // max(0, last_ts - now) in ms; non-zero after a backward clock step or
    // sustained counter exhaustion (TESS-00054).
    std::uint64_t lead_ms() {
        std::lock_guard<std::mutex> lock(mu_);
        return ostrakon_seal_sender_ctx_lead_ms(&ctx_);
    }

    // Convenience: encrypt with the next monotonic ts/counter pair.
    std::vector<std::uint8_t> encrypt(const std::vector<std::uint8_t>& pt,
                                      const PublicKey& pub,
                                      const std::vector<std::uint8_t>& ad = {}) {
        auto [ts, ctr] = next_counter();
        return ostrakon_seal::encrypt(pt, pub, ctx_.suite, ad, ts, ctr);
    }

private:
    ostrakon_seal_sender_ctx_t ctx_{};
    std::mutex mu_;
};

} // namespace ostrakon_seal

#endif // OSTRAKON_SEAL_HPP
