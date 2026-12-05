// SPDX-License-Identifier: Apache-2.0

// test_ostrakon_seal.cpp — C++ smoke tests for ostrakon_seal.hpp.
//
// Builds against the C reference's self-contained test-seams object
// (ostrakon_seal_testseams.o, which compiles hkdf_sha3.c in) and libcrypto, then exercises the C++ wrapper end-to-end.

#include "ostrakon_seal.hpp"

#include <cassert>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

static int g_pass = 0, g_fail = 0;

#define EXPECT(cond, name) do {                                  \
    if (cond) { std::printf("PASS %s\n", name); ++g_pass; }      \
    else      { std::printf("FAIL %s\n", name); ++g_fail; }      \
} while (0)

// Minimal KAT tooling: the vectors are machine-generated with a predictable
// shape, so a first-occurrence string scan is sufficient (mirrors the C
// test's find_str_field approach).
static std::string slurp(const char* path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

static std::string first_str_field(const std::string& json, const std::string& key,
                                   std::size_t from = 0) {
    const std::string needle = "\"" + key + "\": \"";
    std::size_t p = json.find(needle, from);
    if (p == std::string::npos) return {};
    p += needle.size();
    std::size_t e = json.find('"', p);
    if (e == std::string::npos) return {};
    return json.substr(p, e - p);
}

// Forward-advancing field scan (mirrors the C test's find_str_field): finds
// the next `"key": "..."` at or after `pos`, returns its string value, and
// advances `pos` past the value's closing quote so successive calls read the
// record's fields in document order. Returns false (and leaves pos) if not
// found. This is robust to records that omit some fields (e.g. negative
// hybrid_ad_binding records have no expected_plaintext_hex).
static bool next_str_field(const std::string& json, const std::string& key,
                           std::size_t& pos, std::string& out) {
    const std::string needle = "\"" + key + "\": \"";
    std::size_t p = json.find(needle, pos);
    if (p == std::string::npos) return false;
    p += needle.size();
    std::size_t e = json.find('"', p);
    if (e == std::string::npos) return false;
    out = json.substr(p, e - p);
    pos = e + 1;
    return true;
}

static std::vector<std::uint8_t> unhex(const std::string& s) {
    std::vector<std::uint8_t> out(s.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::uint8_t>(
            std::stoi(s.substr(2 * i, 2), nullptr, 16));
    }
    return out;
}

int main() {
    using namespace ostrakon_seal;

    // Roundtrip AES-GCM
    {
        auto [priv, pub] = generate_keypair(kSuiteMLKEM1024AESGCM);
        std::vector<std::uint8_t> pt = {'h','e','l','l','o',' ','c','+','+'};
        auto env = encrypt(pt, pub);
        auto got = decrypt(env, priv, {});
        EXPECT(got == pt, "roundtrip_aesgcm");
    }

    // Roundtrip ChaCha
    {
        auto [priv, pub] = generate_keypair(kSuiteMLKEM1024ChaCha);
        std::vector<std::uint8_t> pt = {'c','h','a'};
        auto env = encrypt(pt, pub, kSuiteMLKEM1024ChaCha);
        auto got = decrypt(env, priv, {});
        EXPECT(got == pt, "roundtrip_chacha");
    }

    // AD binding positive
    {
        auto [priv, pub] = generate_keypair();
        std::vector<std::uint8_t> ad(41);
        for (size_t i = 0; i < 41; ++i) ad[i] = static_cast<std::uint8_t>(i);
        std::vector<std::uint8_t> pt = {'w','i','t','h',' ','A','D'};
        auto env = encrypt(pt, pub, kSuiteMLKEM1024AESGCM, ad);
        auto got = decrypt(env, priv, ad);
        EXPECT(got == pt, "ad_binding_positive");
    }

    // AD binding negative (1-bit flip)
    {
        auto [priv, pub] = generate_keypair();
        std::vector<std::uint8_t> ad = {1, 2, 3, 4, 5};
        auto env = encrypt({'x'}, pub, kSuiteMLKEM1024AESGCM, ad);
        auto wrong = ad;
        wrong[0] ^= 0x01;
        bool threw = false;
        try {
            (void)decrypt(env, priv, wrong);
        } catch (const DecryptionError&) {
            threw = true;
        } catch (...) {
            threw = false;
        }
        EXPECT(threw, "ad_binding_wrong_ad_throws");
    }

    // Variant rejection
    {
        auto [priv, pub] = generate_keypair();
        auto env = encrypt({'x'}, pub);
        for (std::uint8_t v : {0x00, 0x01, 0x02, 0x03, 0x05, 0xFE, 0xFF}) {
            auto bad = env;
            bad[6] = v;
            bool threw = false;
            try { (void)decrypt(bad, priv, {}); }
            catch (const UnknownVariant&) { threw = true; }
            catch (...) {}
            if (!threw) { std::printf("FAIL variant_rejection 0x%02x\n", v); ++g_fail; }
        }
        std::printf("PASS variant_rejection (7 cases)\n"); ++g_pass;
    }

    // Suite rejection
    {
        auto [priv, pub] = generate_keypair();
        auto env = encrypt({'x'}, pub);
        for (std::uint8_t s : {0x00, 0x03, 0x10, 0xFE, 0xFF}) {
            auto bad = env;
            bad[7] = s;
            bool threw = false;
            try { (void)decrypt(bad, priv, {}); }
            catch (const UnknownSuite&) { threw = true; }
            catch (...) {}
            if (!threw) { std::printf("FAIL suite_rejection 0x%02x\n", s); ++g_fail; }
        }
        std::printf("PASS suite_rejection (5 cases)\n"); ++g_pass;
    }

    // Tamper detection
    {
        auto [priv, pub] = generate_keypair();
        std::vector<std::uint8_t> ad = {'i','d'};
        auto env = encrypt({'t','a','m','p','e','r'}, pub, kSuiteMLKEM1024AESGCM, ad);
        struct Spot { const char* name; std::size_t idx; };
        const Spot spots[] = {
            {"kem_ct", kHeaderBytes + 500},
            {"ad",     kHeaderBytes + 1568},
            {"nonce",  kHeaderBytes + 1568 + 2},
            {"aead",   kHeaderBytes + 1568 + 2 + 12},
            {"tag",    env.size() - kCommitBytes - 1},
            {"commit", env.size() - 1},
        };
        for (const auto& s : spots) {
            auto bad = env;
            bad[s.idx] ^= 0x01;
            bool threw = false;
            try { (void)decrypt(bad, priv, ad); } catch (...) { threw = true; }
            if (!threw) { std::printf("FAIL tamper %s\n", s.name); ++g_fail; }
        }
        std::printf("PASS tamper (6 sites)\n"); ++g_pass;
    }

    // Non-hybrid path vs suite 0x06 — TSEAL-00031 (mirrors the C reference's
    // test_nonhybrid_path_rejects_0x06).
    //
    // With hybrid support landed, suite 0x06 is now a KNOWN suite:
    // ostrakon_seal_peek_header() ACCEPTS it (pinning KEM_CT_LEN to the 1600 B
    // hybrid size). The NON-hybrid decrypt() path still rejects a 0x06
    // envelope, but as a structural BadKey (its non-hybrid PrivateKey carries a
    // 0x01/0x02 key; priv->suite != header.suite 0x06), never the auth-class
    // DecryptionError, never UnknownSuite.
    //
    // Header bytes are copied verbatim from the first record (hybrid_empty)
    // of ../conformance/vectors/hybrid_decrypt.json: ts=1700000000000,
    // variant=0x04, suite=0x06, ctr=10, kem_ct_len=1600, ad_len=0. The body
    // is zero-padded to the declared structural size (1600 KEM_CT + 12 nonce
    // + 16 tag + 32 commit = 1676 B total).
    {
        const std::uint8_t hybrid_header[16] = {
            0x01, 0x8b, 0xcf, 0xe5, 0x68, 0x00, 0x04, 0x06,
            0x00, 0x0a, 0x06, 0x40, 0x00, 0x00, 0x00, 0x00,
        };
        std::vector<std::uint8_t> env(16 + 1600 + 12 + 16 + 32, 0x00);
        std::memcpy(env.data(), hybrid_header, sizeof(hybrid_header));

        // Structural layer: peek_header now ACCEPTS 0x06 (known suite, 1600 B).
        bool peek_ok = false;
        try {
            auto h = peek_header(env);
            peek_ok = (h.suite == 0x06 && h.kem_ct_len == 1600);
        } catch (...) {}
        EXPECT(peek_ok, "suite_0x06_peek_header_known_suite");

        // Non-hybrid decrypt with a 0x01 key: BadKey (suite/key mismatch),
        // before any KEM/AEAD work. Never UnknownSuite, never DecryptionError.
        auto [priv, pub] = generate_keypair();
        bool dec_badkey = false;
        try { (void)decrypt(env, priv, {}); }
        catch (const DecryptionError&) {}
        catch (const UnknownSuite&) {}
        catch (const Error& e) { dec_badkey = (e.code() == OSTRAKON_SEAL_E_BAD_KEY); }
        catch (...) {}
        EXPECT(dec_badkey, "suite_0x06_nonhybrid_decrypt_bad_key");

        // A well-formed 0x01 envelope re-tagged 0x06 has the wrong KEM_CT_LEN
        // (1568, not 1600) so peek_header — and thus decrypt — rejects it with
        // InvalidLength.
        auto env2 = encrypt({'x'}, pub);
        env2[7] = 0x06;
        bool retag_invalid = false;
        try { (void)decrypt(env2, priv, {}); }
        catch (const InvalidLength&) { retag_invalid = true; }
        catch (...) {}
        EXPECT(retag_invalid, "suite_0x06_retag_decrypt_invalid_length");
    }

    // TSEAL-00084 (seal-interop-matrix-8): an empty envelope -- a
    // default-constructed vector, data() == nullptr -- and any envelope
    // shorter than the header are InvalidLength on every entry point, never
    // the generic internal error. Checked for each suite.
    {
        auto [p1, q1] = generate_keypair(kSuiteMLKEM1024AESGCM);
        auto [p2, q2] = generate_keypair(kSuiteMLKEM1024ChaCha);
        auto [ph, qh] = generate_keypair_hybrid();
        (void)q1; (void)q2; (void)qh;
        auto invalid_len = [](auto&& fn) {
            try { fn(); } catch (const InvalidLength& e) {
                return e.code() == OSTRAKON_SEAL_E_INVALID_LEN;
            } catch (...) {}
            return false;
        };
        bool ok = true;
        for (std::size_t n : {std::size_t{0}, std::size_t{1}, std::size_t{15}}) {
            std::vector<std::uint8_t> env;          // n == 0: no storage at all
            if (n > 0) env.assign(n, 0x04);
            ok = ok && invalid_len([&] { (void)decrypt(env, p1, {}); })
                    && invalid_len([&] { (void)decrypt(env, p2, {}); })
                    && invalid_len([&] { (void)decrypt_hybrid(env, ph, {}); })
                    && invalid_len([&] { (void)peek_header(env); })
                    && invalid_len([&] { (void)peek_ad(env); });
        }
        EXPECT(ok, "empty_and_short_envelope_invalid_length");
    }

    // Peek header
    {
        auto [priv, pub] = generate_keypair();
        (void)priv;
        set_now_ms_for_testing(1700000000000ULL);
        auto env = encrypt({'x'}, pub, kSuiteMLKEM1024AESGCM, {}, UINT64_MAX, 7);
        set_now_ms_for_testing(UINT64_MAX);
        auto h = peek_header(env);
        EXPECT(h.timestamp_ms == 1700000000000ULL && h.variant == 0x04 && h.suite == 0x01 && h.counter == 7
               && h.kem_ct_len == 1568 && h.ad_len == 0, "peek_header");
    }

    // peek_ad (TSEAL-00047 / TP-081) — structural AD peek. Unauthenticated
    // until decrypt; every returned byte is attacker-controlled.
    {
        auto [priv, pub] = generate_keypair();
        (void)priv;
        std::vector<std::uint8_t> ad(41);
        for (std::size_t i = 0; i < 41; ++i) ad[i] = static_cast<std::uint8_t>(i);
        auto env = encrypt({'x'}, pub, kSuiteMLKEM1024AESGCM, ad);
        EXPECT(peek_ad(env) == ad, "peek_ad_roundtrip");

        // Truncated mid-AD: declared AD region extends past the envelope.
        std::vector<std::uint8_t> trunc(
            env.begin(), env.begin() + static_cast<long>(kHeaderBytes + kMLKem1024CTBytes + 41 - 1));
        bool threw = false;
        try { (void)peek_ad(trunc); }
        catch (const InvalidLength&) { threw = true; }
        catch (...) {}
        EXPECT(threw, "peek_ad_truncated_invalid_length");

        // Unknown variant / suite: rejected exactly like peek_header.
        auto badv = env; badv[6] = 0x03;
        bool threw_v = false;
        try { (void)peek_ad(badv); } catch (const UnknownVariant&) { threw_v = true; } catch (...) {}
        // 0x06 is a KNOWN suite (hybrid), but this non-hybrid envelope carries
        // KEM_CT_LEN=1568, not the 1600 a 0x06 envelope requires — so
        // peek_header (via peek_ad) rejects InvalidLength, not UnknownSuite.
        auto bad6 = env; bad6[7] = 0x06;
        bool threw_6 = false;
        try { (void)peek_ad(bad6); } catch (const InvalidLength&) { threw_6 = true; } catch (...) {}
        // A genuinely unimplemented suite byte (0x05) is UnknownSuite.
        auto bads = env; bads[7] = 0x05;
        bool threw_s = false;
        try { (void)peek_ad(bads); } catch (const UnknownSuite&) { threw_s = true; } catch (...) {}
        EXPECT(threw_v && threw_6 && threw_s, "peek_ad_unknown_variant_suite");
    }

    // peek_ad KAT: first positive record of ad_binding.json binds a 41-byte
    // OstrakonID-style AD; peek_ad must return exactly those bytes without
    // decrypting.
    {
        std::string json = slurp("../conformance/vectors/ad_binding.json");
        if (json.empty()) {
            std::printf("FAIL kat_peek_ad: cannot read ../conformance/vectors/ad_binding.json\n");
            ++g_fail;
        } else {
            auto env = unhex(first_str_field(json, "envelope_hex"));
            auto expected_ad = unhex(first_str_field(json, "expected_ad_hex"));
            EXPECT(!env.empty() && expected_ad.size() == 41 && peek_ad(env) == expected_ad,
                   "kat_peek_ad_positive_pqid_a");

            std::vector<std::uint8_t> trunc(env.begin(), env.begin() + static_cast<long>(
                kHeaderBytes + kMLKem1024CTBytes + expected_ad.size() - 1));
            bool threw = false;
            try { (void)peek_ad(trunc); }
            catch (const InvalidLength&) { threw = true; }
            catch (...) {}
            EXPECT(threw, "kat_peek_ad_truncated");
        }
    }

    // KyberSlash regression KAT: kyberslash_regression.json carries ONE
    // negative record (mlkem_ct_corrupt_byte768, op=decrypt_should_fail,
    // suite=0x01 pure ML-KEM-1024 + AES-256-GCM + UtC). Its envelope is a valid
    // suite-0x01 envelope whose ML-KEM ciphertext byte 768 has been flipped, so
    // decapsulation yields the wrong shared secret -> AEAD auth fails. The
    // suite-0x01 secret key is rebuilt from the record's 64-byte
    // private_key_seed_hex through PrivateKey::from_seed (TSEAL-00056: the
    // seed is the only private-key interchange form), exactly as the
    // C/Go/Rust/Python conformance runners do. The full decrypt()
    // MUST raise the single auth-class DecryptionError (DECRYPT_FAILED), never
    // BadKey (the suite tag matches the header) and never UnknownSuite.
    {
        std::string json = slurp("../conformance/vectors/kyberslash_regression.json");
        if (json.empty()) {
            std::printf("FAIL kat_kyberslash_regression: cannot read "
                        "../conformance/vectors/kyberslash_regression.json\n");
            ++g_fail;
        } else {
            auto sk  = unhex(first_str_field(json, "private_key_seed_hex"));
            auto env = unhex(first_str_field(json, "envelope_hex"));
            auto expected_ad = unhex(first_str_field(json, "expected_ad_hex"));
            if (sk.size() != kMLKem1024SeedBytes || env.empty()) {
                std::printf("FAIL kat_kyberslash_regression: malformed record "
                            "(sk=%zu env=%zu)\n", sk.size(), env.size());
                ++g_fail;
            } else {
                auto priv = PrivateKey::from_seed(sk, kSuiteMLKEM1024AESGCM);
                bool threw = false;
                try {
                    (void)decrypt(env, priv, expected_ad);
                } catch (const DecryptionError&) {
                    threw = true;
                } catch (...) {
                    threw = false;
                }
                EXPECT(threw, "kat_kyberslash_regression_decrypt_failed");
            }
        }
    }

    // v1 rejects OstrakonSeal v2 (TSEAL-00103): the invalid.json records for
    // variant 0x06 — a synthetic header and a real v2 profile-0x01 envelope,
    // the latter also through decrypt() with a valid suite-0x01 key — must
    // raise exactly UnknownVariant. Records are located by name.
    {
        std::string json = slurp("../conformance/vectors/invalid.json");
        struct Case { const char* name; bool with_key; };
        const Case cases[] = {
            {"variant_0x06_rejected", false},
            {"v2_profile1_envelope_rejected", false},
            {"v2_profile1_envelope_decrypt_rejected", true},
        };
        for (const auto& c : cases) {
            std::string label = std::string("kat_invalid_") + c.name;
            std::size_t pos = json.find(std::string("\"name\": \"") + c.name + "\"");
            std::string seed_hex, env_hex;
            bool found = pos != std::string::npos
                && (!c.with_key || next_str_field(json, "private_key_seed_hex", pos, seed_hex))
                && next_str_field(json, "envelope_hex", pos, env_hex);
            if (!found || env_hex.empty()) {
                std::printf("FAIL %s: record not found in invalid.json\n", label.c_str());
                ++g_fail;
                continue;
            }
            auto env = unhex(env_hex);
            bool unknown_variant = false;
            try {
                if (c.with_key) {
                    auto priv = PrivateKey::from_seed(unhex(seed_hex), kSuiteMLKEM1024AESGCM);
                    (void)decrypt(env, priv, {});
                } else {
                    (void)peek_header(env);
                }
            } catch (const UnknownVariant&) {
                unknown_variant = true;
            } catch (...) {
            }
            EXPECT(unknown_variant, label.c_str());
        }
    }

    // SenderContext (TSEAL-00047 / TP-080) — monotonic (ts, ctr) issuance.
    // CTR is informational (K_session is fresh per envelope) but
    // monotonicity is the documented sender discipline; the C++ wrapper
    // previously defaulted counter=0 silently on every encrypt.
    {
        auto [priv, pub] = generate_keypair();
        (void)priv;
        SenderContext ctx;  // defaults to suite 0x01
        set_now_ms_for_testing(1700000000000ULL);
        bool monotonic = true;
        int prev = -1;
        for (int i = 0; i < 5; ++i) {
            auto env = ctx.encrypt({'x'}, pub, {'y'});
            auto h = peek_header(env);
            if (static_cast<int>(h.counter) <= prev || h.timestamp_ms != 1700000000000ULL) {
                monotonic = false;
            }
            prev = static_cast<int>(h.counter);
        }
        EXPECT(monotonic, "sender_context_monotonic");

        // Never stall (TSEAL-00087): a backward clock step keeps issuing on
        // the last timestamp and lead_ms() reports it; a pre-1970 clock is
        // ClockRangeError.
        set_now_ms_for_testing(1699999990000ULL);
        auto [ts_b, ctr_b] = ctx.next_counter();
        EXPECT(ts_b == 1700000000000ULL && ctr_b == 5, "sender_context_backward_step");
        EXPECT(ctx.lead_ms() == 10000, "sender_context_lead_ms");
        set_now_ms_for_testing(static_cast<std::uint64_t>(static_cast<std::int64_t>(-5)));
        bool range_threw = false;
        try { (void)ctx.next_counter(); }
        catch (const ClockRangeError&) { range_threw = true; }
        catch (...) {}
        EXPECT(range_threw, "sender_context_clock_range");
        set_now_ms_for_testing(UINT64_MAX);

        bool init_threw = false;
        try { SenderContext bad(0x06); }  // hybrid: C SenderContext is 0x01/0x02 only
        catch (const UnknownSuite&) { init_threw = true; }
        catch (...) {}
        EXPECT(init_threw, "sender_context_rejects_unknown_suite");
    }

    // -----------------------------------------------------------------------
    // Hybrid suite 0x06 (X25519 + ML-KEM-1024 + AES-256-GCM + UtC), TSEAL-00031.
    // Mirrors the C / Rust / Go hybrid set: roundtrip, envelope size + wire
    // KEM_CT_LEN==1600, AD-binding negative, X25519-half tamper, from-seed
    // determinism, suite/key consistency, and KAT byte-identity consumption of
    // hybrid_decrypt.json + hybrid_ad_binding.json.
    // -----------------------------------------------------------------------

    // Hybrid roundtrip.
    {
        auto [priv, pub] = generate_keypair_hybrid();
        EXPECT(pub.suite() == 0x06 && priv.suite() == 0x06, "hybrid_keypair_suite");
        std::vector<std::uint8_t> pt = {'h','y','b','r','i','d',' ','c','+','+'};
        auto env = encrypt_hybrid(pt, pub);
        auto got = decrypt_hybrid(env, priv, {});
        EXPECT(got == pt, "hybrid_roundtrip");
    }

    // Hybrid envelope size + wire KEM_CT_LEN == 1600 + peek_header agrees.
    {
        auto [priv, pub] = generate_keypair_hybrid();
        (void)priv;
        std::vector<std::uint8_t> ad(41);
        for (std::size_t i = 0; i < 41; ++i) ad[i] = static_cast<std::uint8_t>(i);
        std::vector<std::uint8_t> pt = {'s','i','z','e'};
        auto env = encrypt_hybrid(pt, pub, ad);
        // Envelope size matches the hybrid predicate (32 B larger in KEM_CT).
        bool size_ok = (env.size() == envelope_size_hybrid(pt.size(), ad.size()));
        // Wire KEM_CT_LEN field (big-endian at offset 10) == 1600.
        std::uint16_t wire_kem_ct_len =
            static_cast<std::uint16_t>((env[10] << 8) | env[11]);
        auto h = peek_header(env);
        EXPECT(size_ok && wire_kem_ct_len == 1600 && h.suite == 0x06
               && h.kem_ct_len == 1600 && env.size() == kHeaderBytes + kHybridCTBytes
                  + ad.size() + kAEADNonceBytes + pt.size() + kAEADTagBytes + kCommitBytes,
               "hybrid_envelope_size_and_kem_ct_len");
    }

    // Hybrid AD binding positive + negative (1-bit flip -> DecryptionError).
    {
        auto [priv, pub] = generate_keypair_hybrid();
        std::vector<std::uint8_t> ad(41);
        for (std::size_t i = 0; i < 41; ++i) ad[i] = static_cast<std::uint8_t>(0x80 + i);
        std::vector<std::uint8_t> pt = {'b','o','u','n','d'};
        auto env = encrypt_hybrid(pt, pub, ad);
        auto got = decrypt_hybrid(env, priv, ad);
        EXPECT(got == pt, "hybrid_ad_binding_positive");

        auto wrong = ad;
        wrong[7] ^= 0x01;
        bool threw = false;
        try { (void)decrypt_hybrid(env, priv, wrong); }
        catch (const DecryptionError&) { threw = true; }
        catch (...) {}
        EXPECT(threw, "hybrid_ad_binding_negative");
    }

    // Hybrid X25519-half tamper: flip a byte in the trailing 32 B of KEM_CT
    // (the X25519 ephemeral pk). The combiner output diverges -> single
    // auth-class DecryptionError (the hybrid-specific failure mode).
    {
        auto [priv, pub] = generate_keypair_hybrid();
        std::vector<std::uint8_t> pt = {'t','a','m','p','e','r'};
        auto env = encrypt_hybrid(pt, pub);
        // KEM_CT spans [HEADER .. HEADER+1600); the X25519 ephemeral pk is the
        // last 32 bytes of that region.
        std::size_t x_eph_off = kHeaderBytes + kMLKem1024CTBytes + 5;
        env[x_eph_off] ^= 0x40;
        bool threw = false;
        try { (void)decrypt_hybrid(env, priv, {}); }
        catch (const DecryptionError&) { threw = true; }
        catch (...) {}
        EXPECT(threw, "hybrid_x25519_tamper");
    }

    // Hybrid from-seed determinism: a 96-byte seed reconstructs a stable
    // keypair, and the seed-derived key round-trips an envelope.
    {
        std::vector<std::uint8_t> seed(kHybridSeedBytes);
        for (std::size_t i = 0; i < seed.size(); ++i)
            seed[i] = static_cast<std::uint8_t>(i * 3 + 11);
        auto [p1, q1] = generate_keypair_hybrid_from_seed(seed);
        auto [p2, q2] = generate_keypair_hybrid_from_seed(seed);
        bool stable = (q1.to_bytes() == q2.to_bytes());
        std::vector<std::uint8_t> pt = {'s','e','e','d'};
        auto env = encrypt_hybrid(pt, q1);
        auto got = decrypt_hybrid(env, p1, {});
        // Cross-decrypt with the independently reconstructed private key too.
        auto got2 = decrypt_hybrid(env, p2, {});
        EXPECT(stable && got == pt && got2 == pt, "hybrid_from_seed_determinism");
    }

    // Hybrid suite/key consistency.
    {
        // decrypt(): a hybrid priv whose suite tag is wrong -> BadKey.
        auto [priv, pub] = generate_keypair_hybrid();
        auto env = encrypt_hybrid({'x'}, pub);
        // Forge a hybrid private key tagged with the wrong suite (0x01) but the
        // correct key bytes; decrypt_hybrid must reject on the priv.suite check.
        auto sk_bytes = std::vector<std::uint8_t>(
            priv.c_ptr()->sk, priv.c_ptr()->sk + kHybridSKBytes);
        auto mis = HybridPrivateKey::from_expanded_legacy(sk_bytes);
        mis.c_ptr()->suite = 0x01;  // header is 0x06 -> mismatch
        bool dec_badkey = false;
        try { (void)decrypt_hybrid(env, mis, {}); }
        catch (const DecryptionError&) {}
        catch (const Error& e) { dec_badkey = (e.code() == OSTRAKON_SEAL_E_BAD_KEY); }
        catch (...) {}
        EXPECT(dec_badkey, "hybrid_decrypt_suite_key_mismatch_bad_key");

        // encrypt(): a hybrid pub whose suite tag is not 0x06 -> BadKey.
        auto pk_bytes = pub.to_bytes();
        auto mis_pub = HybridPublicKey::from_bytes(pk_bytes);
        mis_pub.c_ptr()->suite = 0x01;
        bool enc_badkey = false;
        try { (void)encrypt_hybrid({'x'}, mis_pub); }
        catch (const Error& e) { enc_badkey = (e.code() == OSTRAKON_SEAL_E_BAD_KEY); }
        catch (...) {}
        EXPECT(enc_badkey, "hybrid_encrypt_suite_key_mismatch_bad_key");
    }

    // KAT byte-identity: decrypt every record of hybrid_decrypt.json to the
    // Python-generated expected plaintext. THIS is the cross-language
    // byte-identity gate for suite 0x06 — the proof the C++ port is correct.
    // Fields are read in document order via a forward cursor: every record is
    // op="decrypt" (positive). Field order: name, op, suite,
    // private_key_seed_hex, private_key_hex, public_key_hex, envelope_hex,
    // expected_ad_hex, expected_plaintext_hex.
    {
        std::string json = slurp("../conformance/vectors/hybrid_decrypt.json");
        if (json.empty()) {
            std::printf("FAIL kat_hybrid_decrypt: cannot read "
                        "../conformance/vectors/hybrid_decrypt.json\n");
            ++g_fail;
        } else {
            std::size_t pos = 0;
            int records = 0;
            bool all_ok = true;
            std::string nm, op, sk_hex, env_hex, ad_hex, pt_hex;
            while (next_str_field(json, "name", pos, nm)) {
                if (!next_str_field(json, "private_key_seed_hex", pos, sk_hex)) break;
                if (!next_str_field(json, "envelope_hex", pos, env_hex)) break;
                if (!next_str_field(json, "expected_ad_hex", pos, ad_hex)) break;
                if (!next_str_field(json, "expected_plaintext_hex", pos, pt_hex)) break;

                if (sk_hex.size() != kHybridSeedBytes * 2) {
                    std::printf("FAIL kat-h:%s bad seed len\n", nm.c_str());
                    all_ok = false; ++g_fail; continue;
                }
                auto sk  = unhex(sk_hex);
                auto env = unhex(env_hex);
                auto expected_ad = ad_hex.empty() ? std::vector<std::uint8_t>{} : unhex(ad_hex);
                auto expected_pt = pt_hex.empty() ? std::vector<std::uint8_t>{} : unhex(pt_hex);
                auto priv = HybridPrivateKey::from_seed(sk);
                bool ok = false;
                try {
                    auto got = decrypt_hybrid(env, priv, expected_ad);
                    ok = (got == expected_pt);
                } catch (const std::exception& e) {
                    std::printf("FAIL kat-h:%s threw %s\n", nm.c_str(), e.what());
                }
                if (!ok) {
                    std::printf("FAIL kat-h:%s plaintext mismatch\n", nm.c_str());
                    all_ok = false; ++g_fail;
                } else {
                    ++records;
                }
            }
            EXPECT(all_ok && records == 4,
                   "kat_hybrid_decrypt_json_byte_identical (4 records)");
        }
    }

    // KAT byte-identity: hybrid_ad_binding.json. Schema differs from
    // hybrid_decrypt.json — records carry op="decrypt" (positive, with
    // expected_plaintext_hex) or op="decrypt_should_fail" (negative, with
    // error_kind DECRYPT_FAILED and NO expected_plaintext_hex). Positive
    // records must decrypt byte-identically with the matching AD; negative
    // records (wrong AD / flipped X25519 ephemeral) must throw DecryptionError.
    // Switch on `op`; fields are scanned in document order via the forward
    // cursor (mirrors the C reference test_kat_ad_binding).
    {
        std::string json = slurp("../conformance/vectors/hybrid_ad_binding.json");
        if (json.empty()) {
            std::printf("FAIL kat_hybrid_ad_binding: cannot read "
                        "../conformance/vectors/hybrid_ad_binding.json\n");
            ++g_fail;
        } else {
            std::size_t pos = 0;
            int records = 0, positives = 0, negatives = 0;
            bool all_ok = true;
            std::string nm, op, sk_hex, env_hex, ad_hex;
            while (next_str_field(json, "name", pos, nm)) {
                if (!next_str_field(json, "op", pos, op)) break;
                if (!next_str_field(json, "private_key_seed_hex", pos, sk_hex)) break;
                if (!next_str_field(json, "envelope_hex", pos, env_hex)) break;
                if (!next_str_field(json, "expected_ad_hex", pos, ad_hex)) break;
                bool expect_fail = (op == "decrypt_should_fail");

                if (sk_hex.size() != kHybridSeedBytes * 2) {
                    std::printf("FAIL kat-h-ad:%s bad seed len\n", nm.c_str());
                    all_ok = false; ++g_fail; continue;
                }
                auto sk  = unhex(sk_hex);
                auto env = unhex(env_hex);
                auto ad  = ad_hex.empty() ? std::vector<std::uint8_t>{} : unhex(ad_hex);
                auto priv = HybridPrivateKey::from_seed(sk);

                bool ok = false;
                if (expect_fail) {
                    // Negative: must throw the single auth-class DecryptionError.
                    try { (void)decrypt_hybrid(env, priv, ad); }
                    catch (const DecryptionError&) { ok = true; }
                    catch (...) {}
                    if (ok) ++negatives;
                } else {
                    // Positive: decrypt byte-identically. Recover the expected
                    // plaintext field that follows the AD field for this record.
                    std::string pt_hex;
                    std::size_t pt_pos = pos;
                    next_str_field(json, "expected_plaintext_hex", pt_pos, pt_hex);
                    auto expected_pt = pt_hex.empty()
                        ? std::vector<std::uint8_t>{} : unhex(pt_hex);
                    try {
                        auto got = decrypt_hybrid(env, priv, ad);
                        ok = (got == expected_pt);
                    } catch (const std::exception& e) {
                        std::printf("FAIL kat-h-ad:%s threw %s\n", nm.c_str(), e.what());
                    }
                    if (ok) ++positives;
                }
                if (!ok) { std::printf("FAIL kat-h-ad:%s (expect_fail=%d)\n",
                                       nm.c_str(), expect_fail ? 1 : 0);
                           all_ok = false; ++g_fail; }
                else ++records;
            }
            // 2 negatives since TSEAL-00031, + 11 tamper / tampered-seed
            // negatives appended by TSEAL-00067, + 2 envelopes built over
            // the all-zero X25519 secret appended by TSEAL-00087.
            EXPECT(all_ok && records == 17 && positives == 2 && negatives == 15,
                   "kat_hybrid_ad_binding_json_byte_identical (2 pos + 15 neg)");
        }
    }

    // -----------------------------------------------------------------------
    // Seed-only key interchange (TSEAL-00056). The C++ port has no ostrakon-seal
    // conformance runner, so key_interchange.json is consumed here, record by
    // record, with the same semantics as the C/Go/Rust/Python runners.
    {
        // Determinism + round trip through generate_seed / from_seed.
        auto seed = generate_seed(kSuiteMLKEM1024ChaCha);
        auto [p1, q1] = generate_keypair_from_seed(seed, kSuiteMLKEM1024ChaCha);
        auto p2 = PrivateKey::from_bytes(seed, kSuiteMLKEM1024ChaCha);
        auto env = encrypt({'k', 'i'}, q1, kSuiteMLKEM1024ChaCha);
        auto got = decrypt(env, p2, {});
        bool same_sk = std::memcmp(p1.c_ptr()->sk, p2.c_ptr()->sk, kMLKem1024SKBytes) == 0;
        EXPECT(seed.size() == kMLKem1024SeedBytes && same_sk
               && got == std::vector<std::uint8_t>({'k', 'i'}), "seed_keypair_roundtrip");

        // The in-memory expanded key is NOT an import form: BadKey from the
        // default entry, accepted only through from_expanded_legacy().
        std::vector<std::uint8_t> expanded(p1.c_ptr()->sk, p1.c_ptr()->sk + kMLKem1024SKBytes);
        bool bad = false;
        try { (void)PrivateKey::from_bytes(expanded, kSuiteMLKEM1024ChaCha); }
        catch (const BadKey&) { bad = true; }
        catch (...) {}
        auto legacy = PrivateKey::from_expanded_legacy(expanded, kSuiteMLKEM1024ChaCha);
        EXPECT(bad && decrypt(env, legacy, {}) == got, "expanded_import_bad_key_legacy_ok");
    }
    {
        std::string json = slurp("../conformance/vectors/key_interchange.json");
        if (json.empty()) {
            std::printf("FAIL kat_key_interchange: cannot read "
                        "../conformance/vectors/key_interchange.json\n");
            ++g_fail;
        } else {
            // Split into records at each "name" key (no nested string fields).
            std::vector<std::string> recs;
            const std::string nk = "\"name\": \"";
            std::size_t at = json.find(nk);
            while (at != std::string::npos) {
                std::size_t next = json.find(nk, at + nk.size());
                recs.push_back(json.substr(at, next == std::string::npos ? std::string::npos : next - at));
                at = next;
            }
            auto suite_of = [](const std::string& r) -> std::uint8_t {
                std::size_t p = r.find("\"suite\": ");
                return p == std::string::npos ? kSuiteMLKEM1024AESGCM
                    : static_cast<std::uint8_t>(std::stoi(r.substr(p + 9)));
            };
            // Public key the seed entry derives (throws on a non-seed).
            auto pub_from_seed = [](std::uint8_t suite, const std::vector<std::uint8_t>& seed) {
                if (suite == kSuiteHybridX25519MLKEM1024AESGCM) {
                    auto pair = generate_keypair_hybrid_from_seed(seed);
                    return pair.second.to_bytes();
                }
                auto pair = generate_keypair_from_seed(seed, suite);
                return pair.second.to_bytes();
            };
            int passed = 0;
            for (const auto& r : recs) {
                std::string nm = first_str_field(r, "name");
                std::string op = first_str_field(r, "op");
                std::uint8_t suite = suite_of(r);
                bool ok = false;
                try {
                    if (op == "keypair_from_seed") {
                        ok = pub_from_seed(suite, unhex(first_str_field(r, "private_key_seed_hex")))
                             == unhex(first_str_field(r, "expected_public_key_hex"));
                    } else if (op == "decrypt") {
                        auto priv = PrivateKey::from_seed(unhex(first_str_field(r, "private_key_seed_hex")), suite);
                        ok = decrypt(unhex(first_str_field(r, "envelope_hex")), priv,
                                     unhex(first_str_field(r, "expected_ad_hex")))
                             == unhex(first_str_field(r, "expected_plaintext_hex"));
                    } else if (op == "private_key_import_should_fail") {
                        auto key = unhex(first_str_field(r, "private_key_hex"));
                        try {
                            if (suite == kSuiteHybridX25519MLKEM1024AESGCM) (void)HybridPrivateKey::from_bytes(key);
                            else (void)PrivateKey::from_bytes(key, suite);
                        } catch (const BadKey&) { ok = true; }
                    } else if (op == "keypair_import_should_fail") {
                        ok = pub_from_seed(suite, unhex(first_str_field(r, "private_key_seed_hex")))
                             != unhex(first_str_field(r, "public_key_hex"));
                    } else if (op == "pkcs8_seed_only") {
                        auto seed = unhex(first_str_field(r, "private_key_seed_hex"));
                        auto prefix = unhex(first_str_field(r, "pkcs8_prefix_hex"));
                        auto der = unhex(first_str_field(r, "pkcs8_hex"));
                        auto joined = prefix;
                        joined.insert(joined.end(), seed.begin(), seed.end());
                        ok = prefix.size() == 22 && der.size() == 86 && der == joined
                             && pub_from_seed(suite, std::vector<std::uint8_t>(der.begin() + 22, der.end()))
                                == unhex(first_str_field(r, "expected_public_key_hex"));
                    }
                } catch (const std::exception& e) {
                    std::printf("FAIL kat-ki:%s threw %s\n", nm.c_str(), e.what());
                    ok = false;
                }
                if (ok) ++passed;
                else { std::printf("FAIL kat-ki:%s (op=%s)\n", nm.c_str(), op.c_str()); ++g_fail; }
            }
            EXPECT(!recs.empty() && passed == static_cast<int>(recs.size()),
                   "kat_key_interchange_json (all records)");
        }
    }

    // Length handling (TSEAL-00051): the plaintext cap is exactly 2^32 and
    // 64-bit typed; oversized inputs size to 0 and are refused before any
    // allocation or KEM/AEAD work.
    {
        static_assert(kMaxPlaintext == 4294967296ULL, "cap must be 2^32");
        static_assert(kMaxEnvelopeLen > kMaxPlaintext, "envelope bound above cap");
        bool ok = envelope_size(SIZE_MAX, 0) == 0
               && envelope_size_hybrid(SIZE_MAX, 0) == 0
               && envelope_size(0, kMaxADLen + 1) == 0
               && envelope_size(0, 0) != 0;
#if SIZE_MAX > 0xFFFFFFFFu
        ok = ok && envelope_size(static_cast<std::size_t>(kMaxPlaintext) + 1, 0) == 0
                && envelope_size(static_cast<std::size_t>(kMaxPlaintext), 0) != 0;
#endif
        EXPECT(ok, "len:envelope_size_caps");

        auto throws_invalid_len = [](auto&& fn) {
            try { fn(); } catch (const InvalidLength&) { return true; } catch (...) {}
            return false;
        };
        bool rejected =
            throws_invalid_len([] { detail::check_encrypt_lengths(SIZE_MAX, 0, 0, "t"); })
            && throws_invalid_len([] { detail::check_encrypt_lengths(0, kMaxADLen + 1, 0, "t"); })
#if SIZE_MAX > 0xFFFFFFFFu
            && throws_invalid_len([] {
                   detail::check_encrypt_lengths(static_cast<std::size_t>(kMaxPlaintext) + 1, 0, 1, "t"); })
            && throws_invalid_len([] {
                   detail::check_envelope_length(static_cast<std::size_t>(kMaxEnvelopeLen) + 1, "t"); })
#endif
            && !throws_invalid_len([] { detail::check_encrypt_lengths(0, 0, 1, "t"); })
            && !throws_invalid_len([] { detail::check_envelope_length(4096, "t"); });
        EXPECT(rejected, "len:oversized_inputs_throw_invalid_length");
    }

    std::printf("\nTotal: %d pass, %d fail\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
