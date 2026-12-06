// SPDX-License-Identifier: Apache-2.0

// test_ostrakon_seal_v2.cpp — tests for ostrakon_seal_v2.hpp, the C++ wrapper
// over the OstrakonSeal v2 DRAFT C API (TSEAL-00107).
//
// 1. Every record of ../conformance/vectors-v2-draft/*.json (not unit/), with
//    the v2_* ops and pass/fail rules of the C seal runner
//    (tools/conformance/c/seal_v2_ops.c, itself a port of the Python
//    runner), driven through the C++ wrapper only. The per-file PASS count
//    and the set of SKIPped records must equal the C pins in
//    tools/conformance/expected.json ("_draft" -> "c"): the C++ wrapper SKIPs
//    exactly what C SKIPs (only the doc pseudo-records since TSEAL-00114,
//    which brought profile 0x02 to C); range.json runs in full through
//    RandomAccessReader.
// 2. Round trips, the error-class mapping, C++ exceptions thrown through every
//    callback (read, write, read-at, decapsulate), move semantics, epoch keys,
//    decapsulator identities and random access.
// 3. Profile 0x02, MLKEM1024-P384 (TSEAL-00114): round trips, the 32-byte
//    seed, profile/key mismatch, two-custodian identities and the I2 point
//    check.
//
// The byte-exact sealing KATs (vectors-v2-draft/unit/seal_kat.json) need the
// C derandomised seal seam; the C unit test replays them and the wrapper does
// not re-expose that seam (TSEAL-00063). The only seam used here is the epoch
// clock, through test_set_epoch_now() (OSTRAKON_SEAL_TEST_SEAMS build).

#include "ostrakon_seal_v2.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/params.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <type_traits>
#include <vector>

namespace v2 = ostrakon_seal::v2;
using Bytes = std::vector<std::uint8_t>;

static int g_pass = 0, g_fail = 0;

#define EXPECT(cond, ...) do {                                            \
    if (cond) { ++g_pass; }                                               \
    else { std::printf("FAIL "); std::printf(__VA_ARGS__);                \
           std::printf("  (%s:%d)\n", __FILE__, __LINE__); ++g_fail; }    \
} while (0)

static const char* VECTORS = "../conformance/vectors-v2-draft/";
static const char* EXPECTED = "../../tools/conformance/expected.json";
static const char* PIN_PREFIX = "ostrakon-seal/conformance/vectors-v2-draft/";

// ---------------------------------------------------------------------------
// Minimal JSON DOM (the vectors nest objects and arrays)
// ---------------------------------------------------------------------------

// Object members are two parallel vectors (keys, vals): std::vector<J> may
// name the incomplete J, std::pair<std::string, J> may not (clang/libstdc++).
struct J {
    enum T { Null, Bool, Num, Str, Arr, Obj } t = Null;
    bool b = false;
    std::string s;                                  // string value, or number text
    std::vector<J> a;                               // array items
    std::vector<std::string> keys;                  // object member names, in order
    std::vector<J> vals;                            // object member values

    const J* get(const std::string& k) const;
    bool has(const std::string& k) const;
    std::string str(const std::string& k) const;
    std::uint64_t u64(const std::string& k) const;
    bool boolean(const std::string& k) const;
    const std::vector<J>& arr(const std::string& k) const;
};

const J* J::get(const std::string& k) const {
    if (t != Obj) return nullptr;
    for (std::size_t i = 0; i < keys.size(); ++i) if (keys[i] == k) return &vals[i];
    return nullptr;
}
bool J::has(const std::string& k) const { return get(k) != nullptr; }
std::string J::str(const std::string& k) const {
    const J* v = get(k);
    return v && v->t == Str ? v->s : std::string();
}
std::uint64_t J::u64(const std::string& k) const {
    const J* v = get(k);
    return v && v->t == Num ? std::strtoull(v->s.c_str(), nullptr, 10) : 0;
}
bool J::boolean(const std::string& k) const {
    const J* v = get(k);
    return v && v->t == Bool && v->b;
}
const std::vector<J>& J::arr(const std::string& k) const {
    static const std::vector<J> none;
    const J* v = get(k);
    return v && v->t == Arr ? v->a : none;
}

struct Parser {
    const char* p;
    void ws() { while (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t') ++p; }
    std::string string() {
        std::string out;
        ++p;   // opening quote
        while (*p && *p != '"') {
            if (*p == '\\') {
                ++p;
                switch (*p) {
                    case 'n': out += '\n'; break;
                    case 't': out += '\t'; break;
                    case 'r': out += '\r'; break;
                    case 'b': out += '\b'; break;
                    case 'f': out += '\f'; break;
                    case 'u': {
                        unsigned v = std::strtoul(std::string(p + 1, 4).c_str(), nullptr, 16);
                        p += 4;
                        if (v < 0x80) out += static_cast<char>(v);
                        else if (v < 0x800) { out += static_cast<char>(0xC0 | (v >> 6)); out += static_cast<char>(0x80 | (v & 0x3F)); }
                        else { out += static_cast<char>(0xE0 | (v >> 12)); out += static_cast<char>(0x80 | ((v >> 6) & 0x3F)); out += static_cast<char>(0x80 | (v & 0x3F)); }
                        break;
                    }
                    default: out += *p; break;
                }
                ++p;
            } else {
                out += *p++;
            }
        }
        if (*p == '"') ++p;
        return out;
    }
    J value() {
        ws();
        J j;
        if (*p == '{' || *p == '[') {
            bool obj = *p == '{';
            char close = obj ? '}' : ']';
            j.t = obj ? J::Obj : J::Arr;
            ++p;
            ws();
            if (*p == close) { ++p; return j; }
            for (;;) {
                ws();
                if (obj) {
                    std::string k = string();
                    ws();
                    if (*p != ':') { std::fprintf(stderr, "bad JSON\n"); std::exit(2); }
                    ++p;
                    J v = value();
                    j.keys.push_back(std::move(k));
                    j.vals.push_back(std::move(v));
                } else {
                    j.a.push_back(value());
                }
                ws();
                if (*p == ',') { ++p; continue; }
                if (*p == close) { ++p; return j; }
                std::fprintf(stderr, "bad JSON\n");
                std::exit(2);
            }
        }
        if (*p == '"') { j.t = J::Str; j.s = string(); return j; }
        if (!std::strncmp(p, "true", 4)) { j.t = J::Bool; j.b = true; p += 4; return j; }
        if (!std::strncmp(p, "false", 5)) { j.t = J::Bool; p += 5; return j; }
        if (!std::strncmp(p, "null", 4)) { p += 4; return j; }
        const char* s = p;
        while (*p == '-' || *p == '+' || *p == '.' || *p == 'e' || *p == 'E' || (*p >= '0' && *p <= '9')) ++p;
        if (p == s) { std::fprintf(stderr, "bad JSON\n"); std::exit(2); }
        j.t = J::Num;
        j.s.assign(s, p);
        return j;
    }
};

static std::string slurp(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

static J parse_file(const std::string& path) {
    std::string text = slurp(path);
    if (text.empty()) { std::fprintf(stderr, "cannot read %s\n", path.c_str()); std::exit(2); }
    Parser ps{text.c_str()};
    return ps.value();
}

// ---------------------------------------------------------------------------
// Bytes and hex
// ---------------------------------------------------------------------------

static Bytes unhex(const std::string& s) {
    auto hv = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        std::fprintf(stderr, "bad hex in vector\n");
        std::exit(2);
    };
    Bytes b(s.size() / 2);
    for (std::size_t i = 0; i < b.size(); ++i) b[i] = static_cast<std::uint8_t>(hv(s[2 * i]) << 4 | hv(s[2 * i + 1]));
    return b;
}

template <class C>
static std::string tohex(const C& c) {
    static const char d[] = "0123456789abcdef";
    std::string s;
    for (auto x : c) { s += d[static_cast<std::uint8_t>(x) >> 4]; s += d[static_cast<std::uint8_t>(x) & 15]; }
    return s;
}

static std::string sha512hex(const Bytes& b) {
    std::uint8_t md[64];
    unsigned int l = 0;
    if (EVP_Digest(b.data(), b.size(), md, &l, EVP_sha512(), nullptr) != 1) { std::fprintf(stderr, "sha512\n"); std::exit(2); }
    return tohex(std::vector<std::uint8_t>(md, md + 64));
}

static Bytes jhex(const J& o, const std::string& k) { return unhex(o.str(k)); }

// ---------------------------------------------------------------------------
// Outcomes and error kinds
// ---------------------------------------------------------------------------

struct Result {
    enum K { Pass, Fail, Skip } k = Pass;
    std::string msg;
};
static Result pass() { return {}; }
static Result fail(std::string m) { return {Result::Fail, std::move(m)}; }

// The kind name the vectors use for the exception in flight.
static std::string kind_of_current() {
    try { throw; }
    catch (const v2::InvalidFormat&) { return "INVALID_FORMAT"; }
    catch (const v2::BadKey&) { return "BAD_KEY"; }
    catch (const v2::NoMatchingRecipient&) { return "NO_MATCHING_RECIPIENT"; }
    catch (const v2::CustodyError&) { return "CUSTODY_ERROR"; }
    catch (const v2::DecryptionError&) { return "DECRYPT_FAILED"; }
    catch (const v2::SignerError&) { return "SIGNER_ERROR"; }
    catch (const v2::Unsupported&) { return "UNSUPPORTED"; }
    catch (const v2::Error& e) { return "UNEXPECTED(" + std::string(e.what()) + ")"; }
    catch (const std::exception& e) { return std::string("UNEXPECTED(") + e.what() + ")"; }
    catch (...) { return "UNEXPECTED"; }
}

// Run `f`; "" when it returned, else the kind of what it threw.
template <class F>
static std::string kind_of(F&& f) {
    try { f(); return ""; }
    catch (...) { return kind_of_current(); }
}

// A should-fail call: compare its class with the record's error_kind.
static Result want_kind(const J& r, const std::string& got, const char* verb) {
    std::string want = r.str("error_kind");
    if (got.empty()) return fail("expected " + want + ", " + verb);
    if (got == want) return pass();
    return fail("got=" + got + " want=" + want);
}

// seal_v2_ops._diff: every key of `expected` must be checked and equal.
struct Checker {
    const J* exp;
    std::set<std::string> seen;
    std::string diff;
    explicit Checker(const J* e) : exp(e) {}
    bool want(const std::string& k) { if (!exp || !exp->has(k)) return false; seen.insert(k); return true; }
    void add(const std::string& k, const std::string& got, const std::string& w) {
        if (!diff.empty()) diff += "; ";
        diff += k + ": got=" + got.substr(0, 48) + " want=" + w.substr(0, 48);
    }
    void u64(const std::string& k, std::uint64_t got) {
        if (!want(k)) return;
        const J* v = exp->get(k);
        if (v->t != J::Num || v->s.find('-') != std::string::npos || std::strtoull(v->s.c_str(), nullptr, 10) != got)
            add(k, std::to_string(got), v->s);
    }
    void boolean(const std::string& k, bool got) {
        if (!want(k)) return;
        const J* v = exp->get(k);
        if (v->t != J::Bool || v->b != got) add(k, got ? "true" : "false", "?");
    }
    void str(const std::string& k, const std::optional<std::string>& got) {
        if (!want(k)) return;
        const J* v = exp->get(k);
        if (!got) { if (v->t != J::Null) add(k, "null", v->s); return; }
        if (v->t != J::Str || v->s != *got) add(k, *got, v->t == J::Str ? v->s : "null");
    }
    Result done() {
        if (exp)
            for (const auto& k : exp->keys)
                if (!seen.count(k)) add(k, "(not checked by the C++ test)", "?");
        return diff.empty() ? pass() : fail(diff);
    }
};

// ---------------------------------------------------------------------------
// Key helpers
// ---------------------------------------------------------------------------

static std::vector<v2::Identity> identities(const J& r, const std::string& k) {
    std::vector<v2::Identity> out;
    for (const auto& it : r.arr(k))
        out.push_back(v2::Identity::from_seed(static_cast<std::uint8_t>(it.u64("profile")), jhex(it, "seed_hex")));
    return out;
}

static std::vector<v2::IdentityRef> refs(const std::vector<v2::Identity>& ids) {
    return std::vector<v2::IdentityRef>(ids.begin(), ids.end());
}

static v2::Recipient recipient(const J& spec) {
    return v2::Recipient::from_bytes(static_cast<std::uint8_t>(spec.u64("profile")), jhex(spec, "public_key_hex"));
}

static std::vector<v2::Recipient> recipients(const J& r, const std::string& k) {
    std::vector<v2::Recipient> out;
    for (const auto& it : r.arr(k)) out.push_back(recipient(it));
    return out;
}

static std::vector<v2::RecipientRef> rrefs(const std::vector<v2::Recipient>& rs) {
    return std::vector<v2::RecipientRef>(rs.begin(), rs.end());
}

static std::vector<v2::SignerPublic> signer_publics(const J& o, const std::string& k) {
    std::vector<v2::SignerPublic> out;
    for (const auto& it : o.arr(k)) out.push_back(v2::SignerPublic::from_bytes(unhex(it.t == J::Str ? it.s : "")));
    return out;
}

static std::vector<v2::SignerPublicRef> srefs(const std::vector<v2::SignerPublic>& ss) {
    return std::vector<v2::SignerPublicRef>(ss.begin(), ss.end());
}

// seal_v2_ops._open_kwargs.
static v2::OpenOptions open_options(const J& r, const std::vector<v2::SignerPublic>& trusted) {
    v2::OpenOptions o;
    o.trusted_signers = srefs(trusted);
    o.require_signer = r.boolean("require_signer");
    if (r.has("recipient_kid_hex")) o.recipient_kid = jhex(r, "recipient_kid_hex");
    if (r.has("max_anonymous_stanzas")) o.max_anonymous_stanzas = static_cast<std::size_t>(r.u64("max_anonymous_stanzas"));
    return o;
}

// Memory streams answering in odd-sized pieces, to exercise short reads.
static v2::ReadFn reader_over(const Bytes& b, std::size_t& off) {
    return [&b, &off](std::span<std::uint8_t> buf) {
        std::size_t n = std::min({buf.size(), b.size() - off, static_cast<std::size_t>(7777)});
        if (n) std::memcpy(buf.data(), b.data() + off, n);
        off += n;
        return n;
    };
}

static v2::WriteFn writer_into(Bytes& out) {
    return [&out](std::span<const std::uint8_t> d) { out.insert(out.end(), d.begin(), d.end()); };
}

static const char* signer_name(v2::SignerStatus s) {
    return s == v2::SignerStatus::Verified ? "verified" : s == v2::SignerStatus::Unverified ? "unverified" : "unsigned";
}

static bool plaintext_matches(const Bytes& pt, const J& exp) {
    if (exp.has("plaintext_hex")) return tohex(pt) == exp.str("plaintext_hex");
    return sha512hex(pt) == exp.str("plaintext_sha512");
}

static void check_open_result(Checker& c, const v2::OpenResult& res, const Bytes& pt) {
    c.str("plaintext_hex", tohex(pt));
    c.str("plaintext_sha512", sha512hex(pt));
    c.u64("profile", res.profile);
    c.u64("flags", res.flags);
    c.u64("ts_ms", res.ts_ms);
    c.u64("nrecip", res.nrecip);
    c.str("recipient_kid_hex", tohex(res.recipient_kid));
    c.u64("message_length", res.message_length);
    c.str("signer", std::string(signer_name(res.signer)));
    c.str("signer_kid_hex", res.signer_kid ? std::optional<std::string>(tohex(*res.signer_kid)) : std::nullopt);
}

static bool same_result(const v2::OpenResult& a, const v2::OpenResult& b) {
    return a.profile == b.profile && a.flags == b.flags && a.ts_ms == b.ts_ms && a.nrecip == b.nrecip
        && a.recipient_kid == b.recipient_kid && a.message_length == b.message_length && a.signer == b.signer
        && a.signer_kid == b.signer_kid;
}

// ---------------------------------------------------------------------------
// Ops (tools/conformance/c/seal_v2_ops.c, through the C++ wrapper)
// ---------------------------------------------------------------------------

static Result run_open(const J& r) {
    Bytes env = jhex(r, "envelope_hex"), ad = jhex(r, "expected_ad_hex");
    auto ids = identities(r, "identities");
    auto tr = signer_publics(r, "trusted_signers_hex");
    auto o = open_options(r, tr);
    std::size_t off = 0;
    Bytes out;
    v2::OpenResult res = v2::open_stream(reader_over(env, off), writer_into(out), refs(ids), ad, o);
    Checker c(r.get("expected"));
    check_open_result(c, res, out);
    Result rr = c.done();
    if (rr.k == Result::Pass) {   // the one-shot call must agree
        std::string k = kind_of([&] {
            v2::Opened got = v2::open(env, refs(ids), ad, o);
            if (got.message != out || !same_result(got.result, res)) throw std::runtime_error("differs");
        });
        if (!k.empty()) rr = fail("open disagrees with open_stream: " + k);
    }
    return rr;
}

static Result run_open_should_fail(const J& r) {
    Bytes env = jhex(r, "envelope_hex"), ad = jhex(r, "expected_ad_hex");
    std::string want = r.str("error_kind");
    auto ids = identities(r, "identities");
    auto tr = signer_publics(r, "trusted_signers_hex");
    auto o = open_options(r, tr);
    std::size_t off = 0;
    Bytes out;
    std::string got = kind_of([&] { (void)v2::open_stream(reader_over(env, off), writer_into(out), refs(ids), ad, o); });
    if (got.empty()) return fail("expected " + want + ", opened " + std::to_string(out.size()) + " bytes");
    if (got != want) return fail("got=" + got + " want=" + want);
    if (out.size() > r.u64("max_released_bytes"))
        return fail("released " + std::to_string(out.size()) + " bytes before failing");
    got = kind_of([&] { (void)v2::open(env, refs(ids), ad, o); });
    if (got.empty()) return fail("open returned plaintext");
    if (got != want) return fail("open got=" + got + " want=" + want);
    return pass();
}

static Result run_inspect(const J& r) {
    Bytes env = jhex(r, "envelope_hex");
    auto rs = recipients(r, "recipients");
    v2::Inspection in = v2::inspect(env, rrefs(rs));
    Checker c(r.get("expected"));
    c.u64("ts_ms", in.ts_ms);
    c.u64("profile", in.profile);
    c.u64("flags", in.flags);
    c.boolean("signed", in.is_signed);
    c.boolean("anonymous", in.is_anonymous);
    c.boolean("padded", in.is_padded);
    c.u64("nrecip", in.nrecip);
    c.str("ad_hex", tohex(in.ad));
    c.u64("header_length", in.header_length);
    c.u64("payload_length", in.payload_length);
    if (c.want("tags_hex")) {
        const J* tags = c.exp->get("tags_hex");
        bool ok = tags->t == J::Arr && tags->a.size() == in.tags.size();
        for (std::size_t k = 0; ok && k < in.tags.size(); ++k) ok = tags->a[k].s == tohex(in.tags[k]);
        if (!ok) c.add("tags_hex", "(differs)", "?");
    }
    if (c.want("matching_stanzas")) {
        const J* ms = c.exp->get("matching_stanzas");
        bool ok = ms->t == J::Arr && ms->a.size() == in.matching_stanzas.size();
        for (std::size_t i = 0; ok && i < in.matching_stanzas.size(); ++i) {
            const J& row = ms->a[i];
            ok = row.t == J::Arr && row.a.size() == in.matching_stanzas[i].size();
            for (std::size_t m = 0; ok && m < row.a.size(); ++m)
                ok = std::strtoull(row.a[m].s.c_str(), nullptr, 10) == in.matching_stanzas[i][m];
        }
        if (!ok) c.add("matching_stanzas", "(differs)", "?");
    }
    return c.done();
}

static Result run_inspect_should_fail(const J& r) {
    Bytes env = jhex(r, "envelope_hex");
    return want_kind(r, kind_of([&] { (void)v2::inspect(env); }), "parsed");
}

static Result run_rewrap_then_open(const J& r) {
    Bytes env = jhex(r, "envelope_hex"), ad = jhex(r, "expected_ad_hex");
    const J* exp = r.get("expected");
    auto opener = identities(r, "identities");
    auto new_ids = identities(r, "new_recipients");
    std::vector<v2::RecipientRef> pubs;
    for (const auto& id : new_ids) pubs.push_back(id.public_key());
    Bytes nw = v2::rewrap(env, refs(opener), pubs);
    v2::Inspection ho = v2::inspect(env), hn = v2::inspect(nw);
    if (env.size() - ho.header_length != nw.size() - hn.header_length
        || !std::equal(env.begin() + static_cast<std::ptrdiff_t>(ho.header_length), env.end(),
                       nw.begin() + static_cast<std::ptrdiff_t>(hn.header_length)))
        return fail("payload bytes changed by rewrap");
    if (!std::equal(env.begin(), env.begin() + 14, nw.begin())) return fail("FIXED prefix changed by rewrap");
    if (hn.nrecip != exp->u64("nrecip") || hn.is_anonymous != ho.is_anonymous) return fail("nrecip / anonymous");
    auto tr = signer_publics(r, "trusted_signers_hex");
    auto o = open_options(r, tr);
    for (std::size_t i = 0; i < new_ids.size(); ++i) {
        v2::Opened got;
        std::string k = kind_of([&] { got = v2::open(nw, {new_ids[i]}, ad, o); });
        if (!k.empty()) return fail("new recipient " + std::to_string(i) + " failed: " + k);
        if (!plaintext_matches(got.message, *exp)) return fail("new recipient: plaintext differs");
        if (exp->has("signer") && exp->str("signer") != signer_name(got.result.signer))
            return fail(std::string("new recipient: signer=") + signer_name(got.result.signer));
    }
    auto dropped = identities(r, "dropped_identities");
    for (std::size_t i = 0; i < dropped.size(); ++i) {
        std::string k = kind_of([&] { (void)v2::open(nw, {dropped[i]}, ad); });
        if (k.empty()) return fail("dropped identity still opens");
        if (k != r.str("dropped_error_kind")) return fail("dropped identity: got=" + k);
    }
    return pass();
}

static Result run_rewrap_should_fail(const J& r) {
    Bytes env = jhex(r, "envelope_hex");
    std::string k = kind_of([&] {
        auto opener = identities(r, "identities");
        auto nr = recipients(r, "new_recipients");
        (void)v2::rewrap(env, refs(opener), rrefs(nr));
    });
    return want_kind(r, k, "re-wrapped");
}

struct SealArgs {
    std::vector<v2::Recipient> rs;
    std::optional<v2::SignerKey> signer;
    v2::SealOptions o;
};

// seal_v2_ops._seal_args.
static void seal_args(const J& r, SealArgs& a) {
    a.rs = recipients(r, "recipients");
    if (r.has("signer_seed_hex")) a.signer = v2::SignerKey::from_seed(jhex(r, "signer_seed_hex"));
    a.o.ts_ms = r.u64("ts_ms");
    a.o.pad = r.boolean("pad");
    a.o.anonymous = r.boolean("anonymous");
    a.o.signer = a.signer ? &*a.signer : nullptr;
    if (r.has("signer_recipient_kids_hex")) {
        std::vector<Bytes> kids;
        for (const auto& k : r.arr("signer_recipient_kids_hex")) kids.push_back(unhex(k.s));
        a.o.signer_recipient_kids = std::move(kids);
    }
}

static Result run_seal_open(const J& r) {
    Bytes m = jhex(r, "message_hex"), ad = jhex(r, "ad_hex");
    const J* exp = r.get("expected");
    auto profile = static_cast<std::uint8_t>(r.u64("profile"));
    SealArgs a;
    seal_args(r, a);
    Bytes env[2] = {v2::seal(m, rrefs(a.rs), ad, a.o, profile), v2::seal(m, rrefs(a.rs), ad, a.o, profile)};
    if (env[0] == env[1]) return fail("two seals produced identical envelopes");
    auto ids = identities(r, "identities");
    for (const auto& e : env) {
        v2::Inspection in = v2::inspect(e, rrefs(a.rs));
        if (in.profile != profile || in.flags != exp->u64("flags") || in.nrecip != exp->u64("nrecip")
            || in.ts_ms != r.u64("ts_ms") || in.ad != ad)
            return fail("header fields");
        if (!in.is_anonymous) {   // every stanza matched by exactly one recipient
            for (std::size_t k = 0; k < in.nrecip; ++k) {
                std::size_t hits = 0;
                for (const auto& row : in.matching_stanzas) hits += static_cast<std::size_t>(std::count(row.begin(), row.end(), k));
                if (hits != 1) return fail("stanza tags do not match the recipients");
            }
        }
        if (exp->has("envelope_length") && e.size() != exp->u64("envelope_length")) return fail("envelope length");
        for (const auto& id : ids) {
            v2::OpenOptions o;
            if (a.signer) o.trusted_signers = {a.signer->public_key()};
            v2::Opened got;
            std::string k = kind_of([&] { got = v2::open(e, {id}, ad, o); });
            if (!k.empty()) return fail("open failed: " + k);
            if (got.message != m || exp->str("signer") != signer_name(got.result.signer))
                return fail(std::string("open: plaintext or signer (") + signer_name(got.result.signer) + ") differs");
        }
    }
    return pass();
}

static Result run_seal_should_fail(const J& r) {
    Bytes ad = r.has("ad_zero_length") ? Bytes(static_cast<std::size_t>(r.u64("ad_zero_length")), 0) : jhex(r, "ad_hex");
    std::string k = kind_of([&] {
        SealArgs a;
        seal_args(r, a);
        const std::uint8_t msg[1] = {'m'};
        (void)v2::seal(msg, rrefs(a.rs), ad, a.o, static_cast<std::uint8_t>(r.u64("profile")));
    });
    return want_kind(r, k, "sealed");
}

static Result run_key_id(const J& r) {
    Bytes data = jhex(r, "public_key_hex");
    v2::Kid kid = r.str("key_kind") == "signer"
        ? v2::SignerPublic::from_bytes(data).key_id()
        : v2::Recipient::from_bytes(static_cast<std::uint8_t>(r.u64("profile")), data).key_id();
    return tohex(kid) == r.str("expected_hex") ? pass() : fail("got=" + tohex(kid));
}

static Result run_identity_from_seed(const J& r) {
    auto id = v2::Identity::from_seed(static_cast<std::uint8_t>(r.u64("profile")), jhex(r, "seed_hex"));
    return tohex(id.public_key().to_bytes()) == r.str("expected_public_key_hex") ? pass() : fail("public key differs");
}

static Result run_identity_should_fail(const J& r) {
    Bytes seed = jhex(r, "seed_hex");
    return want_kind(r, kind_of([&] { (void)v2::Identity::from_seed(static_cast<std::uint8_t>(r.u64("profile")), seed); }),
                     "imported");
}

static Result run_signer_from_seed(const J& r) {
    auto k = v2::SignerKey::from_seed(jhex(r, "seed_hex"));
    if (tohex(k.public_key().to_bytes()) != r.str("expected_public_key_hex")) return fail("public key differs");
    if (tohex(k.public_key().key_id()) != r.str("expected_key_id_hex")) return fail("key id differs");
    return pass();
}

static Result run_recipient_key(const J& r) {
    auto k = recipient(r);
    return tohex(k.key_id()) == r.str("expected_key_id_hex") ? pass() : fail("key id got=" + tohex(k.key_id()));
}

static Result run_recipient_key_should_fail(const J& r) {
    return want_kind(r, kind_of([&] { (void)recipient(r); }), "imported");
}

static Result run_padme(const J& r) {
    std::uint64_t got = v2::padme(r.u64("length")), want = r.u64("expected");
    return got == want ? pass() : fail("got=" + std::to_string(got) + " want=" + std::to_string(want));
}

// Epoch bundles (SPEC-v2 13). Inputs under "epoch".
static v2::Recipient epoch_recipient_call(const J& r) {
    const J& ep = *r.get("epoch");
    auto pins = signer_publics(ep, "pinned_hex");
    v2::EpochPolicy p;
    p.pinned = srefs(pins);
    p.now_unix = ep.u64("now");
    if (ep.has("max_lifetime")) p.max_lifetime = ep.u64("max_lifetime");
    if (ep.has("min_seq")) p.min_seq = ep.u64("min_seq");
    if (ep.has("previous_bundle_hex")) p.previous_bundle = jhex(ep, "previous_bundle_hex");
    return v2::epoch_recipient(jhex(ep, "bundle_hex"), p, static_cast<std::uint8_t>(r.u64("profile")));
}

static v2::Identity epoch_identity(const J& ep) {
    auto pins = signer_publics(ep, "pinned_hex");
    return v2::Identity::from_epoch_seed(jhex(ep, "seed_hex"), jhex(ep, "bundle_hex"), srefs(pins));
}

static Result run_epoch_recipient(const J& r) {
    v2::Recipient rk = epoch_recipient_call(r);
    v2::EpochBundleInfo info = v2::parse_epoch_bundle(jhex(*r.get("epoch"), "bundle_hex"));
    auto ikid = rk.epoch_identity_kid();
    Checker c(r.get("expected"));
    c.str("identity_kid_hex", ikid ? tohex(*ikid) : std::string());
    c.u64("not_before", info.not_before);
    c.u64("not_after", info.not_after);
    c.u64("seq", info.seq);
    c.str("epoch_public_key_hex", tohex(rk.to_bytes()));
    c.str("epoch_key_id_hex", tohex(rk.key_id()));
    return c.done();
}

static Result run_epoch_recipient_should_fail(const J& r) {
    return want_kind(r, kind_of([&] { (void)epoch_recipient_call(r); }), "accepted");
}

static Result run_epoch_identity_should_fail(const J& r) {
    return want_kind(r, kind_of([&] { (void)epoch_identity(*r.get("epoch")); }), "imported");
}

// seal_v2_epoch_ops._open_kwargs: trusted signers and a supplied kid only.
static v2::Opened epoch_open_call(const J& r, const v2::Identity& id) {
    auto tr = signer_publics(r, "trusted_signers_hex");
    v2::OpenOptions o;
    o.trusted_signers = srefs(tr);
    if (r.has("recipient_kid_hex")) o.recipient_kid = jhex(r, "recipient_kid_hex");
    return v2::open(jhex(r, "envelope_hex"), {id}, jhex(r, "expected_ad_hex"), o);
}

static Result run_epoch_open(const J& r) {
    auto id = epoch_identity(*r.get("epoch"));
    v2::Opened got = epoch_open_call(r, id);
    Checker c(r.get("expected"));
    c.str("recipient_kid_hex", tohex(got.result.recipient_kid));
    c.str("signer", std::string(signer_name(got.result.signer)));
    c.u64("message_length", got.result.message_length);
    c.str("plaintext_hex", tohex(got.message));
    c.str("plaintext_sha512", sha512hex(got.message));
    return c.done();
}

static Result run_epoch_open_should_fail(const J& r) {
    return want_kind(r, kind_of([&] {
        auto id = epoch_identity(*r.get("epoch"));
        (void)epoch_open_call(r, id);
    }), "opened");
}

static Result run_epoch_rewrap_then_open(const J& r) {
    const J& ep = *r.get("epoch");
    const J* exp = r.get("expected");
    Bytes env = jhex(r, "envelope_hex"), ad = jhex(r, "expected_ad_hex");
    auto id = epoch_identity(ep);
    const J& as = *ep.get("archive");
    auto archive = v2::Identity::from_seed(static_cast<std::uint8_t>(as.u64("profile")), jhex(as, "seed_hex"));
    Bytes arch = v2::rewrap(env, {id}, {archive.public_key()});
    v2::Kid record = id.recipient_kid();
    if (tohex(record) != exp->str("archive_recipient_kid_hex")) return fail("archive record kid differs");
    auto tr = signer_publics(r, "trusted_signers_hex");
    v2::OpenOptions o;
    o.trusted_signers = srefs(tr);
    o.recipient_kid = Bytes(record.begin(), record.end());
    o.require_signer = true;
    v2::Opened got = v2::open(arch, {archive}, ad, o);
    if (!plaintext_matches(got.message, *exp) || exp->str("signer") != signer_name(got.result.signer))
        return fail("archive open: plaintext or signer differs");
    v2::Inspection ho = v2::inspect(env), hn = v2::inspect(arch);
    if (env.size() - ho.header_length != arch.size() - hn.header_length
        || !std::equal(env.begin() + static_cast<std::ptrdiff_t>(ho.header_length), env.end(),
                       arch.begin() + static_cast<std::ptrdiff_t>(hn.header_length)))
        return fail("payload bytes changed by rewrap");
    v2::OpenOptions o2;
    o2.trusted_signers = srefs(tr);
    std::string k = kind_of([&] { (void)v2::open(arch, {archive}, ad, o2); });
    if (k.empty()) return fail("archive open without the recorded kid succeeded");
    if (k != exp->str("without_record_error_kind")) return fail("without record: got=" + k);
    return pass();
}

// Random-access opening (range.json), through a read-at source that answers
// in odd-sized pieces.
static v2::RandomAccessReader ra_open_record(const J& r, const Bytes& env, const Bytes& ad) {
    auto ids = identities(r, "identities");
    std::optional<std::size_t> anon;
    if (r.has("max_anonymous_stanzas")) anon = static_cast<std::size_t>(r.u64("max_anonymous_stanzas"));
    return v2::RandomAccessReader::open(
        [&env](std::uint64_t off, std::span<std::uint8_t> buf) -> std::size_t {
            if (off >= env.size()) return 0;
            std::size_t n = std::min({buf.size(), env.size() - static_cast<std::size_t>(off), static_cast<std::size_t>(7777)});
            std::memcpy(buf.data(), env.data() + off, n);
            return n;
        },
        env.size(), refs(ids), ad, anon);
}

static std::string ra_reads(v2::RandomAccessReader& ra, const J& range) {
    for (const auto& rd : range.arr("reads")) {
        std::uint64_t off = rd.u64("offset");
        auto len = static_cast<std::size_t>(rd.u64("length"));
        Bytes got;
        std::string k = kind_of([&] { got = ra.read(off, len); });
        if (!k.empty()) return "read " + std::to_string(off) + "+" + std::to_string(len) + ": " + k;
        if (!plaintext_matches(got, rd)) return "read " + std::to_string(off) + ": plaintext differs";
    }
    return "";
}

static Result run_open_range(const J& r) {
    Bytes env = jhex(r, "envelope_hex"), ad = jhex(r, "expected_ad_hex");
    v2::RandomAccessReader ra = ra_open_record(r, env, ad);
    v2::RandomAccessInfo info = ra.info();
    Checker c(r.get("expected"));
    c.u64("message_length", info.message_length);
    c.boolean("signed", info.is_signed);
    c.u64("profile", info.profile);
    c.u64("flags", info.flags);
    c.u64("nrecip", info.nrecip);
    c.str("recipient_kid_hex", tohex(info.recipient_kid));
    Result res = c.done();
    if (res.k != Result::Pass) return res;
    if (info.ad != ad) return fail("reader AD differs");
    const J* range = r.get("range");
    std::string msg = range ? ra_reads(ra, *range) : std::string();
    return msg.empty() ? pass() : fail(msg);
}

static Result run_open_range_should_fail(const J& r) {
    Bytes env = jhex(r, "envelope_hex"), ad = jhex(r, "expected_ad_hex");
    const J* range = r.get("range");   // absent for records that fail at open
    const J* fr = range ? range->get("fail_read") : nullptr;
    std::optional<v2::RandomAccessReader> ra;
    std::string k = kind_of([&] { ra.emplace(ra_open_record(r, env, ad)); });
    if (!fr) return want_kind(r, k, "opened");
    if (!k.empty()) return fail("open_random_access: " + k);
    std::string msg = ra_reads(*ra, *range);
    if (!msg.empty()) return fail(msg);
    auto len = static_cast<std::size_t>(fr->u64("length"));
    Bytes buf(len, 0xA5);
    std::size_t got = 1;
    k = kind_of([&] { got = ra->read(fr->u64("offset"), std::span<std::uint8_t>(buf)); });
    // A failed read leaves no plaintext behind: every byte is the sentinel or zero.
    bool clean = std::all_of(buf.begin(), buf.end(), [](std::uint8_t b) { return b == 0xA5 || b == 0; });
    Result res = want_kind(r, k, "read succeeded");
    if (res.k != Result::Pass) return res;
    if (got != 1 || !clean) return fail("failed read left plaintext behind");   // got untouched by a throw
    k = kind_of([&] { (void)ra->read(0, 1); });
    if (k != "DECRYPT_FAILED") return fail("reader not spent after a failed read: " + k);
    return pass();
}

static Result dispatch(const J& r) {
    const std::string op = r.str("op");
    try {
        if (op == "v2_open") return run_open(r);
        if (op == "v2_open_should_fail") return run_open_should_fail(r);
        if (op == "v2_inspect") return run_inspect(r);
        if (op == "v2_inspect_should_fail") return run_inspect_should_fail(r);
        if (op == "v2_rewrap_then_open") return run_rewrap_then_open(r);
        if (op == "v2_rewrap_should_fail") return run_rewrap_should_fail(r);
        if (op == "v2_seal_open") return run_seal_open(r);
        if (op == "v2_seal_should_fail") return run_seal_should_fail(r);
        if (op == "v2_key_id") return run_key_id(r);
        if (op == "v2_identity_from_seed") return run_identity_from_seed(r);
        if (op == "v2_identity_should_fail") return run_identity_should_fail(r);
        if (op == "v2_signer_from_seed") return run_signer_from_seed(r);
        if (op == "v2_recipient_key") return run_recipient_key(r);
        if (op == "v2_recipient_key_should_fail") return run_recipient_key_should_fail(r);
        if (op == "v2_padme") return run_padme(r);
        if (op == "v2_epoch_recipient") return run_epoch_recipient(r);
        if (op == "v2_epoch_recipient_should_fail") return run_epoch_recipient_should_fail(r);
        if (op == "v2_epoch_identity_should_fail") return run_epoch_identity_should_fail(r);
        if (op == "v2_epoch_open") return run_epoch_open(r);
        if (op == "v2_epoch_open_should_fail") return run_epoch_open_should_fail(r);
        if (op == "v2_epoch_rewrap_then_open") return run_epoch_rewrap_then_open(r);
        if (op == "v2_open_range") return run_open_range(r);
        if (op == "v2_open_range_should_fail") return run_open_range_should_fail(r);
    } catch (...) {
        // A setup or must-succeed call threw.
        std::string k = kind_of_current();
        return fail("unexpected " + k);
    }
    return fail("unknown op \"" + op + "\"");
}

// envelope_segments: slices of other records' envelopes in the same file.
static void resolve_segments(J& arr) {
    for (auto& r : arr.a) {
        const J* segs = r.get("envelope_segments");
        if (!segs || r.has("envelope_hex")) continue;
        std::string hex;
        for (const auto& seg : segs->a) {
            if (seg.has("hex")) { hex += seg.str("hex"); continue; }
            std::string from = seg.str("from"), piece;
            for (const auto& o : arr.a)
                if (o.t == J::Obj && o.str("name") == from && o.has("envelope_hex")) { piece = o.str("envelope_hex"); break; }
            auto start = static_cast<std::size_t>(seg.u64("start")), end = static_cast<std::size_t>(seg.u64("end"));
            if (2 * end > piece.size() || start > end) { std::fprintf(stderr, "bad envelope_segments\n"); std::exit(2); }
            hex += piece.substr(2 * start, 2 * (end - start));
        }
        J v;
        v.t = J::Str;
        v.s = std::move(hex);
        r.keys.emplace_back("envelope_hex");
        r.vals.push_back(std::move(v));
    }
}

static void test_draft_vectors() {
    J expected = parse_file(EXPECTED);
    const J* pins = expected.get("_draft") ? expected.get("_draft")->get("c") : nullptr;
    EXPECT(pins && pins->t == J::Obj, "expected.json has _draft.c pins");
    if (!pins) return;
    std::size_t files = 0;
    for (std::size_t pi = 0; pi < pins->keys.size(); ++pi) {
        const std::string& key = pins->keys[pi];
        const J& pin = pins->vals[pi];
        if (key.rfind(PIN_PREFIX, 0) != 0) continue;
        std::string file = key.substr(std::strlen(PIN_PREFIX));
        if (file.find('/') != std::string::npos) continue;   // unit/ is not harness input
        ++files;
        J arr = parse_file(std::string(VECTORS) + file);
        resolve_segments(arr);
        std::size_t passed = 0;
        std::set<std::string> skipped;
        for (const auto& r : arr.a) {
            std::string name = r.str("name");
            if (name == "doc") { skipped.insert(name); continue; }
            Result res = dispatch(r);
            if (res.k == Result::Pass) ++passed;
            else if (res.k == Result::Skip) skipped.insert(name);
            else { std::printf("FAIL %s %s: %s\n", file.c_str(), name.c_str(), res.msg.c_str()); ++g_fail; }
        }
        std::set<std::string> want_skip;
        for (const auto& s : pin.arr("skip_ids")) want_skip.insert(s.s);
        EXPECT(passed == pin.u64("pass"), "%s: %zu PASS, C pins %llu", file.c_str(), passed,
               static_cast<unsigned long long>(pin.u64("pass")));
        EXPECT(skipped == want_skip, "%s: SKIP set differs from the C pins (%zu vs %zu)", file.c_str(),
               skipped.size(), want_skip.size());
        std::printf("vectors %-22s %3zu PASS %2zu SKIP\n", file.c_str(), passed, skipped.size());
    }
    EXPECT(files == 11, "%zu draft vector files pinned for C, want 11", files);
}

// ---------------------------------------------------------------------------
// Wrapper tests
// ---------------------------------------------------------------------------

struct Boom : std::exception {
    const char* what() const noexcept override { return "boom"; }
};

static Bytes text(const char* s) { return Bytes(s, s + std::strlen(s)); }

static Bytes pattern(std::size_t n) {
    Bytes b(n);
    for (std::size_t i = 0; i < n; ++i) b[i] = static_cast<std::uint8_t>(i * 31 + 7);
    return b;
}

static void test_roundtrip_and_flags() {
    auto a = v2::Identity::generate(), b = v2::Identity::generate();
    auto signer = v2::SignerKey::generate();
    Bytes msg = text("hello v2 c++"), ad = text("record-7");

    Bytes env = v2::seal(msg, {a.public_key(), b.public_key()}, ad);
    v2::Opened got = v2::open(env, {b}, ad);
    EXPECT(got.message == msg, "roundtrip plaintext");
    EXPECT(got.result.nrecip == 2 && got.result.profile == v2::kProfileMLKEM1024, "roundtrip header");
    EXPECT(got.result.recipient_kid == b.public_key().key_id() && b.recipient_kid() == b.public_key().key_id(),
           "recipient kid derived from the opening key");
    EXPECT(got.result.signer == v2::SignerStatus::Unsigned && !got.result.signer_kid, "unsigned");
    EXPECT(got.result.message_length == msg.size(), "message length");

    v2::Inspection in = v2::inspect(env, {a.public_key(), b.public_key()});
    EXPECT(in.nrecip == 2 && in.tags.size() == 2 && in.ad == ad, "inspect fields");
    EXPECT(in.matching_stanzas.size() == 2 && in.matching_stanzas[0].size() == 1 && in.matching_stanzas[1].size() == 1
           && in.matching_stanzas[0][0] != in.matching_stanzas[1][0], "inspect matches one stanza per recipient");
    EXPECT(env.size() == v2::envelope_size(v2::kProfileMLKEM1024, 2, ad.size(), msg.size()), "envelope_size");

    v2::SealOptions so;
    so.pad = true;
    so.anonymous = true;
    so.signer = &signer;
    so.ts_ms = 0;
    Bytes senv = v2::seal(msg, {a.public_key()}, ad, so);
    v2::Inspection si = v2::inspect(senv);
    EXPECT(si.is_signed && si.is_anonymous && si.is_padded && si.ts_ms == 0 && si.matching_stanzas.empty(), "flags set");
    v2::OpenOptions trusted;
    trusted.trusted_signers = {signer.public_key()};
    trusted.require_signer = true;
    got = v2::open(senv, {a}, ad, trusted);
    EXPECT(got.message == msg && got.result.signer == v2::SignerStatus::Verified
           && got.result.signer_kid == signer.public_key().key_id(), "signed: verified");
    got = v2::open(senv, {a}, ad);
    EXPECT(got.result.signer == v2::SignerStatus::Unverified, "signed, untrusted: unverified");
    v2::OpenOptions req;
    req.require_signer = true;
    EXPECT(kind_of([&] { (void)v2::open(senv, {a}, ad, req); }) == "SIGNER_ERROR", "require_signer without trust");

    // Seeds round-trip through SecretBytes.
    v2::SecretBytes seed = a.seed();
    EXPECT(seed.size() == v2::kP1SeedBytes, "seed size");
    auto a2 = v2::Identity::from_seed(v2::kProfileMLKEM1024, seed);
    EXPECT(a2.public_key().to_bytes() == a.public_key().to_bytes(), "identity from seed");
    auto s2 = v2::SignerKey::from_seed(signer.seed());
    EXPECT(s2.public_key().key_id() == signer.public_key().key_id(), "signer from seed");
    auto sp = v2::SignerPublic::from_bytes(signer.public_key().to_bytes());
    EXPECT(sp.key_id() == signer.public_key().key_id(), "signer public from bytes");
    auto rp = v2::Recipient::from_bytes(v2::kProfileMLKEM1024, a.public_key().to_bytes());
    EXPECT(v2::open(v2::seal(msg, {rp}), {a}).message == msg, "recipient from bytes");
    EXPECT(!rp.epoch_identity_kid(), "an ordinary recipient has no epoch identity kid");

    // Rewrap keeps the payload and changes the recipients.
    Bytes rw = v2::rewrap(env, {a}, {b.public_key()});
    EXPECT(v2::open(rw, {b}, ad).message == msg, "rewrap opens for the new recipient");
    EXPECT(kind_of([&] { (void)v2::open(rw, {a}, ad); }) == "NO_MATCHING_RECIPIENT", "rewrap drops the old recipient");
}

static void test_error_mapping() {
    auto a = v2::Identity::generate(), b = v2::Identity::generate(), c = v2::Identity::generate();
    Bytes msg = text("errors"), ad = text("ad");
    Bytes env = v2::seal(msg, {a.public_key(), b.public_key()}, ad);

    // DecryptionError: one class, one message, the C code.
    std::string m1, m2;
    try { (void)v2::open(env, {a}, text("other")); } catch (const v2::DecryptionError& e) {
        m1 = e.what();
        EXPECT(e.code() == OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "DecryptionError code");
    }
    Bytes flip = env;
    flip.back() ^= 0x01;
    try { (void)v2::open(flip, {a}, ad); } catch (const v2::DecryptionError& e) { m2 = e.what(); }
    EXPECT(!m1.empty() && m1 == m2, "AD mismatch and chunk tag share one DecryptionError message");
    Bytes mac = env;
    mac[v2::inspect(env).header_length - 1] ^= 0x01;   // last header-MAC byte
    EXPECT(kind_of([&] { (void)v2::open(mac, {a}, ad); }) == "DECRYPT_FAILED", "header MAC flip");

    Bytes var = env;
    var[6] = 0x04;
    EXPECT(kind_of([&] { (void)v2::open(var, {a}, ad); }) == "INVALID_FORMAT", "variant byte flip");
    EXPECT(kind_of([&] { (void)v2::inspect(Bytes{}); }) == "INVALID_FORMAT", "empty envelope");
    EXPECT(kind_of([&] { (void)v2::open(env, {c}, ad); }) == "NO_MATCHING_RECIPIENT", "no matching recipient");
    EXPECT(kind_of([&] { (void)v2::open(env, {}, ad); }) == "BAD_KEY", "no identity of the profile");
    EXPECT(kind_of([&] { (void)v2::Recipient::from_bytes(v2::kProfileMLKEM1024, Bytes(100)); }) == "BAD_KEY",
           "short recipient key");
    EXPECT(kind_of([&] { (void)v2::Identity::from_seed(v2::kProfileMLKEM1024, Bytes(3168)); }) == "BAD_KEY",
           "expanded key refused");
    EXPECT(kind_of([&] { (void)v2::Identity::generate(0x02); }).empty(), "profile 0x02 supported (TSEAL-00114)");
    EXPECT(kind_of([&] { (void)v2::Identity::generate(0x07); }) == "INVALID_FORMAT", "unknown profile");
    EXPECT(kind_of([&] { (void)v2::seal(msg, {}, ad); }) == "INVALID_FORMAT", "no recipients");
    EXPECT(kind_of([&] { (void)v2::seal(msg, {a.public_key(), a.public_key()}, ad); }) == "BAD_KEY",
           "duplicate recipients");
    v2::SealOptions badkid;
    badkid.signer_recipient_kids = std::vector<Bytes>{Bytes(47)};
    auto signer = v2::SignerKey::generate();
    badkid.signer = &signer;
    EXPECT(kind_of([&] { (void)v2::seal(msg, {a.public_key()}, ad, badkid); }) == "INVALID_FORMAT",
           "wrong-length trailer kid");

    // max_anonymous_stanzas: nullopt = default, 0 refuses, n refuses NRECIP > n.
    v2::SealOptions anon;
    anon.anonymous = true;
    Bytes aenv = v2::seal(msg, {a.public_key(), b.public_key()}, ad, anon);
    v2::OpenOptions o;
    EXPECT(v2::open(aenv, {b}, ad, o).message == msg, "anonymous, default bound");
    o.max_anonymous_stanzas = 0;
    EXPECT(kind_of([&] { (void)v2::open(aenv, {b}, ad, o); }) == "INVALID_FORMAT", "bound 0 refuses anonymous");
    o.max_anonymous_stanzas = 1;
    EXPECT(kind_of([&] { (void)v2::open(aenv, {b}, ad, o); }) == "INVALID_FORMAT", "bound 1 refuses 2 stanzas");
    o.max_anonymous_stanzas = 2;
    EXPECT(v2::open(aenv, {b}, ad, o).message == msg, "bound 2 opens");
    EXPECT(kind_of([&] { (void)v2::rewrap(aenv, {b}, {c.public_key()}, 0); }) == "INVALID_FORMAT",
           "rewrap bound 0 refuses anonymous");
    EXPECT(v2::open(v2::rewrap(aenv, {b}, {c.public_key()}, 2), {c}, ad).message == msg, "rewrap with a bound");
    EXPECT(kind_of([&] { (void)v2::RandomAccessReader::open(aenv, {b}, ad, 0); }) == "INVALID_FORMAT",
           "random access bound 0");

    // A supplied kid needs exactly one identity.
    v2::OpenOptions kid;
    kid.recipient_kid = Bytes(48, 1);
    EXPECT(kind_of([&] { (void)v2::open(env, {a, b}, ad, kid); }) == "INVALID_FORMAT", "supplied kid, two identities");
    kid.recipient_kid = Bytes(47, 1);
    EXPECT(kind_of([&] { (void)v2::open(env, {a}, ad, kid); }) == "INVALID_FORMAT", "supplied kid of 47 bytes");
}

static void test_streaming_and_callback_exceptions() {
    auto a = v2::Identity::generate();
    Bytes msg = pattern(3 * v2::kChunkBytes + 1234), ad = text("stream");

    // Streaming seal (declared length), streaming open, buffer open agree.
    Bytes env;
    std::size_t off = 0;
    v2::SealOptions so;
    so.length = msg.size();
    v2::seal_stream(reader_over(msg, off), writer_into(env), {a.public_key()}, ad, so);
    std::size_t off2 = 0;
    Bytes out;
    v2::OpenResult res = v2::open_stream(reader_over(env, off2), writer_into(out), {a}, ad);
    EXPECT(out == msg && res.message_length == msg.size(), "stream roundtrip");
    EXPECT(v2::open(env, {a}, ad).message == msg, "buffer open of a streamed envelope");

    // A throwing read callback: the caller sees its own exception, not IoError.
    bool boom = false;
    try {
        v2::seal_stream([](std::span<std::uint8_t>) -> std::size_t { throw Boom(); },
                        [](std::span<const std::uint8_t>) {}, {a.public_key()}, ad);
    } catch (const Boom&) { boom = true; } catch (...) {}
    EXPECT(boom, "seal_stream rethrows the read callback's exception");

    // A throwing write callback in open_stream.
    boom = false;
    std::size_t off3 = 0;
    try {
        (void)v2::open_stream(reader_over(env, off3), [](std::span<const std::uint8_t>) { throw Boom(); }, {a}, ad);
    } catch (const Boom&) { boom = true; } catch (...) {}
    EXPECT(boom, "open_stream rethrows the write callback's exception");

    // A callback that fails without throwing (reports more than it was given): IoError.
    EXPECT(kind_of([&] {
        v2::seal_stream([](std::span<std::uint8_t> b) { return b.size() + 1; },
                        [](std::span<const std::uint8_t>) {}, {a.public_key()}, ad);
    }).find("UNEXPECTED") == 0, "misbehaving read callback");
    bool io = false;
    try {
        v2::seal_stream([](std::span<std::uint8_t> b) { return b.size() + 1; },
                        [](std::span<const std::uint8_t>) {}, {a.public_key()}, ad);
    } catch (const v2::IoError& e) { io = e.code() == OSTRAKON_SEAL_V2_E_IO; } catch (...) {}
    EXPECT(io, "misbehaving read callback is IoError");

    // Rewrap stream with a throwing writer.
    boom = false;
    std::size_t off4 = 0;
    try {
        v2::rewrap_stream(reader_over(env, off4), [](std::span<const std::uint8_t>) { throw Boom(); }, {a},
                          {a.public_key()});
    } catch (const Boom&) { boom = true; } catch (...) {}
    EXPECT(boom, "rewrap_stream rethrows the write callback's exception");

    // Read-at source: a throw while opening, then a throw during a read
    // (which does not spend the reader), then reads that succeed.
    bool fail_reads = true;
    std::size_t calls = 0;
    auto src = [&](std::uint64_t o, std::span<std::uint8_t> buf) -> std::size_t {
        ++calls;
        if (fail_reads) throw Boom();
        if (o >= env.size()) return 0;
        std::size_t n = std::min(buf.size(), env.size() - static_cast<std::size_t>(o));
        std::memcpy(buf.data(), env.data() + o, n);
        return n;
    };
    boom = false;
    try { (void)v2::RandomAccessReader::open(src, env.size(), {a}, ad); } catch (const Boom&) { boom = true; } catch (...) {}
    EXPECT(boom && calls > 0, "random access open rethrows the read-at exception");
    fail_reads = false;
    v2::RandomAccessReader ra = v2::RandomAccessReader::open(src, env.size(), {a}, ad);
    fail_reads = true;
    boom = false;
    try { (void)ra.read(v2::kChunkBytes, 10); } catch (const Boom&) { boom = true; } catch (...) {}
    EXPECT(boom, "random access read rethrows the read-at exception");
    fail_reads = false;
    Bytes part = ra.read(v2::kChunkBytes - 5, 10);
    EXPECT(part == Bytes(msg.begin() + v2::kChunkBytes - 5, msg.begin() + v2::kChunkBytes + 5),
           "reader not spent by a callback exception");
}

static void test_decapsulator() {
    auto a = v2::Identity::generate(), b = v2::Identity::generate();
    Bytes msg = text("kms"), ad;
    Bytes env = v2::seal(msg, {b.public_key(), a.public_key()}, ad);

    // A custodian holding a's seed, decapsulating through OpenSSL.
    v2::SecretBytes seed = a.seed();
    int mode = 0, calls = 0;
    auto custodian = [&](std::span<const std::uint8_t> enc) -> v2::SecretBytes {
        ++calls;
        if (mode == 1) throw Boom();
        EVP_PKEY_CTX* kc = EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-1024", nullptr);
        EVP_PKEY* k = nullptr;
        OSSL_PARAM params[] = {OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, seed.data(), seed.size()), OSSL_PARAM_END};
        bool ok = kc && EVP_PKEY_fromdata_init(kc) > 0 && EVP_PKEY_fromdata(kc, &k, EVP_PKEY_KEYPAIR, params) > 0;
        EVP_PKEY_CTX_free(kc);
        EVP_PKEY_CTX* dc = ok ? EVP_PKEY_CTX_new_from_pkey(nullptr, k, nullptr) : nullptr;
        v2::SecretBytes ss(32);
        std::size_t l = ss.size();
        ok = ok && dc && EVP_PKEY_decapsulate_init(dc, nullptr) > 0
             && EVP_PKEY_decapsulate(dc, ss.data(), &l, enc.data(), enc.size()) > 0;
        EVP_PKEY_CTX_free(dc);
        EVP_PKEY_free(k);
        if (!ok) throw std::runtime_error("decapsulate");
        if (mode == 2) ss.resize(31);   // a short reply
        return ss;
    };
    auto d = v2::Identity::from_decapsulator(a.public_key(), custodian);
    EXPECT(kind_of([&] { (void)d.seed(); }) == "BAD_KEY", "decapsulator identity has no seed");
    v2::Opened got = v2::open(env, {d}, ad);
    EXPECT(got.message == msg && calls == 1, "custodian opens");
    EXPECT(got.result.recipient_kid == a.public_key().key_id(), "custodian recipient kid");
    mode = 1;
    EXPECT(kind_of([&] { (void)v2::open(env, {d}, ad); }) == "CUSTODY_ERROR", "throwing custodian is CustodyError");
    mode = 2;
    EXPECT(kind_of([&] { (void)v2::open(env, {d}, ad); }) == "CUSTODY_ERROR", "short reply is CustodyError");
    mode = 0;
    // Moving the identity keeps its callback context alive.
    v2::Identity moved = std::move(d);
    EXPECT(!d && moved && v2::open(env, {moved}, ad).message == msg, "moved decapsulator identity opens");
    EXPECT(kind_of([&] { (void)v2::Identity::from_decapsulator(a.public_key(), nullptr); }) == "BAD_KEY",
           "no callable");
    OPENSSL_cleanse(seed.data(), seed.size());
}

static void test_random_access() {
    auto a = v2::Identity::generate();
    Bytes msg = pattern(3 * v2::kChunkBytes + 100), ad = text("ra");
    Bytes env = v2::seal(msg, {a.public_key()}, ad);

    v2::RandomAccessReader ra = v2::RandomAccessReader::open(env, {a}, ad);   // owning copy
    v2::RandomAccessInfo info = ra.info();
    EXPECT(info.message_length == msg.size() && !info.is_signed && info.ad == ad
           && info.recipient_kid == a.public_key().key_id(), "reader info");
    EXPECT(ra.read(0, msg.size()) == msg, "read everything");
    EXPECT(ra.read(2 * v2::kChunkBytes - 3, 7) == Bytes(msg.begin() + 2 * v2::kChunkBytes - 3,
                                                         msg.begin() + 2 * v2::kChunkBytes + 4), "read across a chunk");
    EXPECT(ra.read(msg.size() - 2, 100).size() == 2 && ra.read(msg.size() + 5, 10).empty(), "reads clamp");
    EXPECT(kind_of([&] { (void)ra.read(0, v2::kRandomAccessMaxRead + 1); }) == "INVALID_FORMAT", "read bound");
    Bytes big(v2::kRandomAccessMaxRead + 1);
    EXPECT(kind_of([&] { (void)ra.read(0, std::span<std::uint8_t>(big)); }) == "INVALID_FORMAT",
           "read bound (span), checked by C");
    EXPECT(ra.read(0, 4) == Bytes(msg.begin(), msg.begin() + 4), "reader usable after the bound");

    // Move semantics: the moved-to reader works, the moved-from one refuses.
    v2::RandomAccessReader ra2 = std::move(ra);
    EXPECT(!ra && ra2 && ra2.read(10, 5) == Bytes(msg.begin() + 10, msg.begin() + 15), "move-constructed reader");
    EXPECT(kind_of([&] { (void)ra.read(0, 1); }).find("UNEXPECTED") == 0, "moved-from reader refuses");
    v2::RandomAccessReader ra3;
    ra3 = std::move(ra2);
    EXPECT(ra3.read(v2::kChunkBytes, 3) == Bytes(msg.begin() + v2::kChunkBytes, msg.begin() + v2::kChunkBytes + 3),
           "move-assigned reader");

    // A tampered middle chunk: the open succeeds (steps 1-7, final chunk), the
    // read touching it fails and spends the reader.
    std::size_t hl = v2::inspect(env).header_length;
    Bytes bad = env;
    bad[hl + 24 + 32 + (v2::kChunkBytes + 16) + 10] ^= 0x01;   // salt, commitment, chunk 0, then chunk 1
    v2::RandomAccessReader rb = v2::RandomAccessReader::open_borrowed(bad, {a}, ad);
    EXPECT(rb.read(0, 10) == Bytes(msg.begin(), msg.begin() + 10), "untouched chunk reads");
    Bytes sink(10, 0xA5);
    EXPECT(kind_of([&] { (void)rb.read(v2::kChunkBytes, std::span<std::uint8_t>(sink)); }) == "DECRYPT_FAILED",
           "tampered chunk");
    EXPECT(std::all_of(sink.begin(), sink.end(), [](std::uint8_t x) { return x == 0xA5 || x == 0; }),
           "failed read leaves no plaintext");
    EXPECT(kind_of([&] { (void)rb.read(0, 1); }) == "DECRYPT_FAILED", "reader spent");

    // Truncation is caught at open.
    Bytes cut(env.begin(), env.end() - 1);
    EXPECT(kind_of([&] { (void)v2::RandomAccessReader::open(cut, {a}, ad); }) == "DECRYPT_FAILED", "truncated");
    // Signed envelope: no signer is reported, ever.
    auto signer = v2::SignerKey::generate();
    v2::SealOptions so;
    so.signer = &signer;
    Bytes senv = v2::seal(msg, {a.public_key()}, ad, so);
    auto rs = v2::RandomAccessReader::open(senv, {a}, ad);
    EXPECT(rs.info().is_signed && rs.message_length() == msg.size() && rs.read(0, 8) == Bytes(msg.begin(), msg.begin() + 8),
           "signed envelope read without a signer");
}

static void test_move_semantics() {
    auto a = v2::Identity::generate();
    const ostrakon_seal_v2_identity* raw = a.c_ptr();
    v2::Identity b = std::move(a);
    EXPECT(!a && b.c_ptr() == raw, "identity move-construct");
    v2::Identity c = v2::Identity::generate();
    c = std::move(b);
    EXPECT(!b && c.c_ptr() == raw, "identity move-assign");

    auto r = v2::Recipient::from_bytes(v2::kProfileMLKEM1024, c.public_key().to_bytes());
    v2::Recipient r2 = std::move(r);
    EXPECT(!r && r2 && r2.key_id() == c.public_key().key_id(), "recipient move");
    std::vector<v2::Recipient> rv;
    rv.push_back(std::move(r2));
    auto other = v2::Identity::generate();
    rv.push_back(v2::Recipient::from_bytes(v2::kProfileMLKEM1024, other.public_key().to_bytes()));
    Bytes env = v2::seal(text("m"), rrefs(rv));
    EXPECT(v2::open(env, {c}).message == text("m"), "recipients moved into a vector seal");

    auto s = v2::SignerKey::generate();
    v2::Kid sk = s.public_key().key_id();
    v2::SignerKey s2 = std::move(s);
    EXPECT(!s.c_ptr() && s2.public_key().key_id() == sk, "signer key move");
    auto sp = v2::SignerPublic::from_bytes(s2.public_key().to_bytes());
    v2::SignerPublic sp2;
    sp2 = std::move(sp);
    EXPECT(!sp.c_ptr() && sp2.key_id() == sk, "signer public move");
}

// Borrowed views bind to lvalue owners only (review M1): a view of a
// temporary would dangle, so these conversions must not compile.
static_assert(std::is_convertible_v<const v2::Recipient&, v2::RecipientRef>);
static_assert(!std::is_convertible_v<v2::Recipient&&, v2::RecipientRef>);
static_assert(!std::is_convertible_v<v2::Recipient, v2::RecipientRef>);
static_assert(std::is_convertible_v<const v2::Identity&, v2::IdentityRef>);
static_assert(!std::is_convertible_v<v2::Identity&&, v2::IdentityRef>);
static_assert(!std::is_convertible_v<v2::Identity, v2::IdentityRef>);
static_assert(std::is_convertible_v<const v2::SignerPublic&, v2::SignerPublicRef>);
static_assert(!std::is_convertible_v<v2::SignerPublic&&, v2::SignerPublicRef>);
static_assert(!std::is_convertible_v<v2::SignerPublic, v2::SignerPublicRef>);
template <class T> concept HasRvalueRef = requires(T&& t) { std::move(t).ref(); };
template <class T> concept HasRvaluePublicKey = requires(T&& t) { std::move(t).public_key(); };
template <class T> concept HasLvaluePublicKey = requires(const T& t) { t.public_key(); };
static_assert(!HasRvalueRef<v2::Recipient> && !HasRvalueRef<v2::Identity> && !HasRvalueRef<v2::SignerPublic>);
static_assert(!HasRvaluePublicKey<v2::Identity> && !HasRvaluePublicKey<v2::SignerKey>);
static_assert(HasLvaluePublicKey<v2::Identity> && HasLvaluePublicKey<v2::SignerKey>);
template <class T> concept HasRvalueCPtr = requires(T&& t) { std::move(t).c_ptr(); };
template <class T> concept HasLvalueCPtr = requires(const T& t) { t.c_ptr(); };
static_assert(!HasRvalueCPtr<v2::Recipient> && !HasRvalueCPtr<v2::Identity> && !HasRvalueCPtr<v2::SignerKey>
              && !HasRvalueCPtr<v2::SignerPublic> && !HasRvalueCPtr<v2::RandomAccessReader>);
static_assert(HasLvalueCPtr<v2::Recipient> && HasLvalueCPtr<v2::Identity> && HasLvalueCPtr<v2::SignerKey>
              && HasLvalueCPtr<v2::SignerPublic> && HasLvalueCPtr<v2::RandomAccessReader>);

static void test_moved_from() {
    auto id = v2::Identity::generate();
    auto signer = v2::SignerKey::generate();
    auto sp = v2::SignerPublic::from_bytes(signer.public_key().to_bytes());
    auto rp = v2::Recipient::from_bytes(v2::kProfileMLKEM1024, id.public_key().to_bytes());
    v2::Identity id2 = std::move(id);
    v2::SignerKey signer2 = std::move(signer);
    v2::SignerPublic sp2 = std::move(sp);
    v2::Recipient rp2 = std::move(rp);
    auto bad_arg = [](auto&& f) {
        try { f(); } catch (const v2::InvalidArgument& e) { return e.code() == OSTRAKON_SEAL_V2_E_INVALID_ARG; } catch (...) {}
        return false;
    };
    // Review L1: accessors refuse instead of passing NULL to C (a crash or an
    // all-zero kid).
    EXPECT(!id && bad_arg([&] { (void)id.recipient_kid(); }), "moved-from Identity::recipient_kid");
    EXPECT(bad_arg([&] { (void)id.public_key(); }) && bad_arg([&] { (void)id.profile(); })
           && bad_arg([&] { (void)id.seed(); }) && bad_arg([&] { (void)id.is_epoch(); }), "moved-from Identity accessors");
    EXPECT(!sp && bad_arg([&] { (void)sp.to_bytes(); }) && bad_arg([&] { (void)sp.key_id(); }),
           "moved-from SignerPublic accessors");
    EXPECT(bad_arg([&] { (void)sp.ref().to_bytes(); }), "SignerPublicRef of a moved-from key");
    EXPECT(!rp && bad_arg([&] { (void)rp.key_id(); }) && bad_arg([&] { (void)rp.to_bytes(); })
           && bad_arg([&] { (void)rp.profile(); }) && bad_arg([&] { (void)rp.epoch_identity_kid(); }),
           "moved-from Recipient accessors");
    EXPECT(!signer && bad_arg([&] { (void)signer.public_key(); }) && bad_arg([&] { (void)signer.seed(); }),
           "moved-from SignerKey accessors");
    EXPECT(bad_arg([&] { (void)v2::issue_epoch_key(signer, 1); }), "issue_epoch_key with a moved-from key");
    EXPECT(bad_arg([&] { (void)v2::seal(text("m"), {rp}); }), "seal to a moved-from recipient");
    EXPECT(bad_arg([&] { (void)v2::open(Bytes(100), {id}); }), "open with a moved-from identity");
    EXPECT(bad_arg([&] { (void)v2::RecipientRef().key_id(); }), "empty RecipientRef");

    // Review M2: a moved-from SignerKey must not seal unsigned silently.
    v2::SealOptions so;
    so.signer = &signer;
    EXPECT(bad_arg([&] { (void)v2::seal(text("m"), {rp2}, {}, so); }), "seal with a moved-from SignerKey refused");
    so.signer = &signer2;
    Bytes env = v2::seal(text("m"), {rp2}, {}, so);
    EXPECT(v2::inspect(env).is_signed && signer2 && sp2 && id2, "seal with the moved-to SignerKey is signed");
}

static void test_epoch() {
    auto idkey = v2::SignerKey::generate(), other = v2::SignerKey::generate();
    v2::EpochKey ek = v2::issue_epoch_key(idkey, 5);
    v2::EpochBundleInfo info = v2::parse_epoch_bundle(ek.bundle);
    EXPECT(ek.bundle.size() == v2::kP1EpochBundleBytes && info.seq == 5 && info.identity_kid == idkey.public_key().key_id()
           && info.not_after - info.not_before == v2::kEpochMaxLifetime, "issued bundle");
    EXPECT(ek.identity.is_epoch() && ek.identity.recipient_kid() == idkey.public_key().key_id(), "epoch identity");

    v2::EpochPolicy policy;
    policy.pinned = {idkey.public_key()};
    v2::Recipient er = v2::epoch_recipient(ek.bundle, policy);
    EXPECT(er.epoch_identity_kid() == std::optional<v2::Kid>(idkey.public_key().key_id()), "epoch recipient kid");
    EXPECT(er.to_bytes() == info.epoch_public_key, "epoch recipient key");
    v2::EpochPolicy wrong;
    wrong.pinned = {other.public_key()};
    EXPECT(kind_of([&] { (void)v2::epoch_recipient(ek.bundle, wrong); }) == "BAD_KEY", "unpinned identity");
    v2::EpochPolicy floor = policy;
    floor.min_seq = 6;
    EXPECT(kind_of([&] { (void)v2::epoch_recipient(ek.bundle, floor); }) == "BAD_KEY", "SEQ floor");

    Bytes msg = text("epoch"), ad = text("e");
    v2::SealOptions so;
    so.signer = &idkey;
    Bytes env = v2::seal(msg, {er}, ad, so);
    v2::OpenOptions tr;
    tr.trusted_signers = {idkey.public_key()};
    v2::Opened got = v2::open(env, {ek.identity}, ad, tr);
    EXPECT(got.message == msg && got.result.recipient_kid == idkey.public_key().key_id()
           && got.result.signer == v2::SignerStatus::Verified, "epoch open");

    // An opener rebuilds the epoch identity from the seed and its bundle.
    auto again = v2::Identity::from_epoch_seed(ek.identity.seed(), ek.bundle, {idkey.public_key()});
    EXPECT(v2::open(env, {again}, ad, tr).message == msg, "epoch identity from seed");
    EXPECT(kind_of([&] { (void)v2::Identity::from_epoch_seed(ek.identity.seed(), ek.bundle, {other.public_key()}); })
           == "BAD_KEY", "epoch identity, unpinned");
    v2::OpenOptions kid = tr;
    kid.recipient_kid = Bytes(48, 0);
    EXPECT(kind_of([&] { (void)v2::open(env, {again}, ad, kid); }) == "INVALID_FORMAT", "supplied kid with an epoch identity");

    // An epoch custodian over the same key.
    v2::SecretBytes eseed = ek.identity.seed();
    auto inner = v2::Identity::from_seed(v2::kProfileMLKEM1024, eseed);
    auto ed = v2::Identity::from_epoch_decapsulator(
        er, [&](std::span<const std::uint8_t>) -> v2::SecretBytes { throw Boom(); }, ek.bundle, {idkey.public_key()});
    EXPECT(ed.is_epoch() && ed.recipient_kid() == idkey.public_key().key_id(), "epoch decapsulator identity");
    EXPECT(kind_of([&] { (void)v2::open(env, {ed}, ad, tr); }) == "CUSTODY_ERROR", "epoch custodian failure");
    EXPECT(kind_of([&] {
        (void)v2::Identity::from_epoch_decapsulator(inner.public_key(), [](std::span<const std::uint8_t>) {
            return v2::SecretBytes(32);
        }, ek.bundle, {other.public_key()});
    }) == "BAD_KEY", "epoch decapsulator, unpinned");

    // Archive path: rewrap to an archive key, open with the recorded kid.
    auto archive = v2::Identity::generate();
    Bytes arch = v2::rewrap(env, {ek.identity}, {archive.public_key()});
    v2::OpenOptions ao = tr;
    v2::Kid record = ek.identity.recipient_kid();
    ao.recipient_kid = Bytes(record.begin(), record.end());
    ao.require_signer = true;
    EXPECT(v2::open(arch, {archive}, ad, ao).result.signer == v2::SignerStatus::Verified, "archive open with record");

    // The seal-time window check reads the (test) clock.
    v2::test_set_epoch_now(info.not_after + 1);
    EXPECT(kind_of([&] { (void)v2::seal(msg, {er}, ad); }) == "BAD_KEY", "expired epoch key refused at seal");
    v2::test_set_epoch_now(v2::kNow);
    EXPECT(v2::open(v2::seal(msg, {er}, ad), {ek.identity}, ad).message == msg, "clock restored");
}

// Profile 0x02, MLKEM1024-P384 (TSEAL-00114): round trips, the 32-byte seed,
// profile/key mismatch, and a two-custodian identity (ML-KEM-1024 + P-384)
// whose keys this test derives from the seed itself, as draft-ietf-hpke-pq /
// Go's crypto/hpke define it (SHAKE-256: 64 bytes for ML-KEM-1024, then the
// first 48-byte P-384 scalar below n).
struct P2Keys {
    EVP_PKEY* mk = nullptr;
    EVP_PKEY* ek = nullptr;
    ~P2Keys() { EVP_PKEY_free(mk); EVP_PKEY_free(ek); }
};

static bool p2_keys(const v2::Identity& id, P2Keys& out) {
    v2::SecretBytes seed = id.seed();
    unsigned char s[64 + 48 * 4];
    EVP_MD_CTX* md = EVP_MD_CTX_new();
    bool ok = seed.size() == 32 && md && EVP_DigestInit_ex2(md, EVP_shake256(), nullptr) == 1
              && EVP_DigestUpdate(md, seed.data(), seed.size()) == 1 && EVP_DigestFinalXOF(md, s, sizeof(s)) == 1;
    EVP_MD_CTX_free(md);
    EVP_PKEY_CTX* kc = EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-1024", nullptr);
    OSSL_PARAM mp[] = {OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, s, 64), OSSL_PARAM_END};
    ok = ok && kc && EVP_PKEY_fromdata_init(kc) > 0 && EVP_PKEY_fromdata(kc, &out.mk, EVP_PKEY_KEYPAIR, mp) > 0;
    EVP_PKEY_CTX_free(kc);
    BIGNUM* n = nullptr;
    BIGNUM* k = nullptr;
    ok = ok && BN_hex2bn(&n, "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");
    bool found = false;
    for (int c = 0; ok && c < 4 && !found; c++) {
        k = BN_bin2bn(s + 64 + 48 * c, 48, k);
        found = k && !BN_is_zero(k) && BN_cmp(k, n) < 0;
    }
    ok = ok && found;
    Bytes pk = id.public_key().to_bytes();
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM* ep = nullptr;
    ok = ok && bld && OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "P-384", 0)
         && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, k)
         && OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pk.data() + 1568, 97)
         && (ep = OSSL_PARAM_BLD_to_param(bld)) != nullptr;
    EVP_PKEY_CTX* ec = ok ? EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr) : nullptr;
    ok = ok && ec && EVP_PKEY_fromdata_init(ec) > 0 && EVP_PKEY_fromdata(ec, &out.ek, EVP_PKEY_KEYPAIR, ep) > 0;
    EVP_PKEY_CTX_free(ec);
    OSSL_PARAM_clear_free(ep);
    OSSL_PARAM_BLD_free(bld);
    BN_free(n);
    BN_clear_free(k);
    OPENSSL_cleanse(s, sizeof(s));
    return ok;
}

static void test_profile_p2() {
    auto x = v2::Identity::generate(v2::kProfileMLKEM1024P384);
    auto y = v2::Identity::generate(v2::kProfileMLKEM1024P384);
    auto a = v2::Identity::generate();
    EXPECT(x.profile() == 0x02 && x.public_key().to_bytes().size() == v2::kP2PublicBytes, "p2 identity");
    v2::SecretBytes seed = x.seed();
    EXPECT(seed.size() == v2::kP2SeedBytes, "p2 seed is 32 bytes");
    auto x2 = v2::Identity::from_seed(v2::kProfileMLKEM1024P384, seed);
    EXPECT(x2.public_key().to_bytes() == x.public_key().to_bytes(), "p2 seed round trip");
    EXPECT(kind_of([&] { (void)v2::Identity::from_seed(v2::kProfileMLKEM1024P384, Bytes(64)); }) == "BAD_KEY",
           "p2 seed of 64 bytes");
    Bytes pk = x.public_key().to_bytes();
    pk[1568] = 0x02;
    EXPECT(kind_of([&] { (void)v2::Recipient::from_bytes(v2::kProfileMLKEM1024P384, pk); }) == "BAD_KEY",
           "p2 compressed point");

    Bytes msg = pattern(v2::kChunkBytes + 5), ad = text("p2");
    v2::SealOptions o;
    o.pad = true;
    Bytes env = v2::seal(msg, {x.public_key(), y.public_key()}, ad, o, v2::kProfileMLKEM1024P384);
    EXPECT(env.size() > 8 && env[7] == 0x02, "p2 PROFILE byte");
    EXPECT(v2::open(env, {y}, ad).message == msg, "p2 round trip");
    EXPECT(kind_of([&] { (void)v2::open(env, {a}, ad); }) == "BAD_KEY", "p1 identity, p2 envelope");
    EXPECT(kind_of([&] { (void)v2::seal(msg, {x.public_key()}, ad); }) == "BAD_KEY", "p2 key under p1");
    EXPECT(kind_of([&] { (void)v2::seal(msg, {a.public_key()}, ad, {}, v2::kProfileMLKEM1024P384); }) == "BAD_KEY",
           "p1 key under p2");

    P2Keys keys;
    EXPECT(p2_keys(x, keys), "p2 custodian keys");
    int mode = 0, decaps = 0, exchanges = 0;
    auto decap = [&](std::span<const std::uint8_t> enc) -> v2::SecretBytes {
        ++decaps;
        EVP_PKEY_CTX* dc = EVP_PKEY_CTX_new_from_pkey(nullptr, keys.mk, nullptr);
        v2::SecretBytes ss(32);
        std::size_t l = ss.size();
        bool ok = dc && EVP_PKEY_decapsulate_init(dc, nullptr) > 0
                  && EVP_PKEY_decapsulate(dc, ss.data(), &l, enc.data(), enc.size()) > 0;
        EVP_PKEY_CTX_free(dc);
        if (!ok) throw std::runtime_error("decapsulate");
        return ss;
    };
    auto exchange = [&](std::span<const std::uint8_t> point) -> v2::SecretBytes {
        ++exchanges;
        if (mode == 1) throw Boom();
        EVP_PKEY_CTX* pc = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
        EVP_PKEY* peer = nullptr;
        OSSL_PARAM pp[] = {
            OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, const_cast<char*>("P-384"), 0),
            OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, const_cast<std::uint8_t*>(point.data()), point.size()),
            OSSL_PARAM_END};
        bool ok = pc && EVP_PKEY_fromdata_init(pc) > 0 && EVP_PKEY_fromdata(pc, &peer, EVP_PKEY_PUBLIC_KEY, pp) > 0;
        EVP_PKEY_CTX_free(pc);
        EVP_PKEY_CTX* dc = ok ? EVP_PKEY_CTX_new_from_pkey(nullptr, keys.ek, nullptr) : nullptr;
        v2::SecretBytes ss(48);
        std::size_t l = ss.size();
        ok = ok && dc && EVP_PKEY_derive_init(dc) > 0 && EVP_PKEY_derive_set_peer(dc, peer) > 0
             && EVP_PKEY_derive(dc, ss.data(), &l) > 0;
        EVP_PKEY_CTX_free(dc);
        EVP_PKEY_free(peer);
        if (!ok) throw std::runtime_error("exchange");
        if (mode == 2) ss.resize(32);   // the ML-KEM length, not the P-384 one
        return ss;
    };
    auto d = v2::Identity::from_decapsulator(x.public_key(), decap, exchange);
    v2::Opened got = v2::open(env, {d}, ad);
    EXPECT(got.message == msg && decaps >= 1 && decaps == exchanges, "p2 custodians open (%d, %d)", decaps, exchanges);
    EXPECT(got.result.recipient_kid == x.public_key().key_id(), "p2 custodian recipient kid");
    mode = 1;
    EXPECT(kind_of([&] { (void)v2::open(env, {d}, ad); }) == "CUSTODY_ERROR", "throwing P-384 custodian");
    mode = 2;
    EXPECT(kind_of([&] { (void)v2::open(env, {d}, ad); }) == "CUSTODY_ERROR", "32-byte P-384 reply");
    mode = 0;
    EXPECT(kind_of([&] { (void)v2::Identity::from_decapsulator(x.public_key(), decap); }) == "BAD_KEY",
           "p2 key needs the P-384 custodian");
    EXPECT(kind_of([&] { (void)v2::Identity::from_decapsulator(a.public_key(), decap, exchange); }) == "BAD_KEY",
           "p1 key with a P-384 custodian");
    EXPECT(kind_of([&] { (void)v2::Identity::from_decapsulator(x.public_key(), decap, nullptr); }) == "BAD_KEY",
           "empty P-384 custodian");
    // Issue I2: an invalid P-384 point in the only stanza is a failed
    // candidate, decided before any custodian call (never CustodyError).
    auto z = v2::Identity::generate(v2::kProfileMLKEM1024P384);
    v2::SealOptions an;
    an.anonymous = true;
    Bytes one = v2::seal(msg, {x.public_key()}, ad, an, v2::kProfileMLKEM1024P384);
    one[v2::kFixedBytes + v2::kTagBytes + 1568 + 96] ^= 0x01;
    decaps = exchanges = 0;
    EXPECT(kind_of([&] { (void)v2::open(one, {d}, ad); }) == "DECRYPT_FAILED" && decaps == 0 && exchanges == 0,
           "I2: invalid point, no custodian call");
    OPENSSL_cleanse(seed.data(), seed.size());
}

int main() {
    test_draft_vectors();
    test_roundtrip_and_flags();
    test_error_mapping();
    test_streaming_and_callback_exceptions();
    test_decapsulator();
    test_random_access();
    test_move_semantics();
    test_moved_from();
    test_epoch();
    test_profile_p2();
    std::printf("ostrakon_seal_v2.hpp: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
