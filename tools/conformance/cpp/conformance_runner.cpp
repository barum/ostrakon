// SPDX-License-Identifier: Apache-2.0

// C++ conformance runner for OstrakonID and OstrakonHash (report-only).
//
// Usage:
//   python3 tools/conformance/judge.py feed X.json |
//     conformance_runner - | python3 tools/conformance/judge.py records X.json
//
// The runner does not read JSON (TESS-00068, remediation T7.1,
// harness-core-12). judge.py feed hands it one pre-parsed line per record,
// `<name> <op> key=value ...`, with s:<hex of UTF-8 bytes>, i:<decimal>,
// true/false/null values, dotted keys for nested objects and no expected
// value. For every line the runner calls the library and prints one report
// line: `<name> ok <value>...`, `<name> err <CLASS> [detail]` or
// `<name> unsupported <why>`; judge.py decides. A missing input field is
// `err HARNESS` (a FAIL), never a skipped comparison. Binary inputs of any
// length go to the library's own entry points (ostrakon_id::from_bytes,
// ostrakon_hash::from_bytes): the runner decides no reject itself
// (harness-core-0).
//
// Exit status: 0 once every line was reported, 2 on a usage or read error.

#include "ostrakon_id.hpp"
#include "ostrakon_hash.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

// A problem with the vector record itself; reported as err HARNESS.
struct HarnessError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct Rec {
    std::string name, op;
    std::map<std::string, std::string> fields;

    bool has(const std::string& key) const { return fields.count(key) != 0; }

    const std::string& raw(const std::string& key) const {
        auto it = fields.find(key);
        if (it == fields.end()) throw HarnessError("no " + key);
        return it->second;
    }

    // The string value of key, as its exact UTF-8 bytes.
    std::string str(const std::string& key) const {
        const auto& v = raw(key);
        if (v.rfind("s:", 0) != 0) throw HarnessError(key + " is not a string");
        return unhex(v.substr(2), key + ": bad feed hex");
    }

    // A string field that is itself hex in the vector (input_hex, content_hex).
    std::vector<std::uint8_t> hex(const std::string& key) const {
        auto s = unhex(str(key), key + ": bad hex");
        return {s.begin(), s.end()};
    }

    std::int64_t integer(const std::string& key) const {
        const auto& v = raw(key);
        if (v.rfind("i:", 0) != 0) throw HarnessError(key + " is not an integer");
        try {
            std::size_t used = 0;
            auto n = std::stoll(v.substr(2), &used);
            if (used != v.size() - 2) throw HarnessError(key + " is not an integer");
            return n;
        } catch (const std::logic_error&) {
            throw HarnessError(key + " is not an integer");
        }
    }

    static std::string unhex(const std::string& h, const std::string& what) {
        auto nib = [&](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            throw HarnessError(what);
        };
        if (h.size() % 2) throw HarnessError(what);
        std::string out(h.size() / 2, '\0');
        for (std::size_t i = 0; i < out.size(); ++i)
            out[i] = static_cast<char>((nib(h[2 * i]) << 4) | nib(h[2 * i + 1]));
        return out;
    }
};

bool parse_line(const std::string& line, Rec& r) {
    std::istringstream ss(line);
    if (!(ss >> r.name >> r.op)) return false;
    std::string tok;
    while (ss >> tok) {
        auto eq = tok.find('=');
        if (eq == std::string::npos) return false;
        r.fields[tok.substr(0, eq)] = tok.substr(eq + 1);
    }
    return true;
}

std::string to_hex(const std::uint8_t* p, std::size_t n) {
    static const char d[] = "0123456789abcdef";
    std::string out(n * 2, '\0');
    for (std::size_t i = 0; i < n; ++i) {
        out[2 * i] = d[p[i] >> 4];
        out[2 * i + 1] = d[p[i] & 0xF];
    }
    return out;
}

std::string ok_hex(const std::uint8_t* p, std::size_t n) { return "ok " + to_hex(p, n); }

std::string ok_bool(bool b) { return b ? "ok true" : "ok false"; }

std::string flat(std::string s) {
    for (auto& c : s)
        if (c == '\n' || c == '\r') c = ' ';
    return s;
}

// ---- OstrakonID ----

ostrakon_id::OstrakonId fixed_id(const std::vector<std::uint8_t>& raw) {
    if (raw.size() != ostrakon_id::kSize)
        throw HarnessError("input is " + std::to_string(raw.size()) + " bytes, the encoder takes 41");
    ostrakon_id::OstrakonId p;
    std::memcpy(p.bytes.data(), raw.data(), ostrakon_id::kSize);
    return p;
}

std::string report_decode(const Rec& r) {
    auto raw = r.hex("input_hex");
    auto p = ostrakon_id::from_bytes(raw.data(), raw.size());
    std::ostringstream o;
    o << "ok " << unsigned(p.bytes[ostrakon_id::kVariantOffset]) << ' '
      << ostrakon_id::detail::get_be48(p.bytes.data()) << ' '
      << ((unsigned(p.bytes[ostrakon_id::kCounterOffset]) << 8) | p.bytes[ostrakon_id::kCounterOffset + 1]) << ' '
      << to_hex(p.bytes.data() + ostrakon_id::kRandomOffset, ostrakon_id::kRandomBytes);
    return o.str();
}

std::string report_id_text(const std::string& s, bool crockford) {
    auto p = crockford ? ostrakon_id::decode_crockford(s) : ostrakon_id::decode_b64url(s);
    return ok_hex(p.bytes.data(), ostrakon_id::kSize);
}

// A reject record goes to the one entry point its input_kind names; a text
// decoder is never chained into from_bytes (harness-core-7).
std::string report_validate_invalid(const Rec& r) {
    auto kind = r.str("input_kind");
    if (kind == "binary_hex") {
        auto raw = r.hex("input_hex");
        (void)ostrakon_id::from_bytes(raw.data(), raw.size());
        return "ok accepted";
    }
    if (kind == "b64" || kind == "crockford") return report_id_text(r.str("input_str"), kind == "crockford");
    throw HarnessError("unknown input_kind " + kind);
}

// One HLC step from (start, clock, observation); the judge checks variant
// 0x02, l and c, or the HLC_DRIFT refusal. The C++ observation is a bare
// (l, c) pair with no variant byte.
std::string report_hlc(const Rec& r) {
    auto l_old = r.integer("start.l_old");
    auto c_old = r.integer("start.c_old");
    auto pt = r.integer("physical_time_ms");
    bool observe;
    if (r.has("observe") && r.raw("observe") == "null") observe = false;
    else if (r.has("observe.l_msg") || r.has("observe.c_msg")) observe = true;
    else throw HarnessError("no observe (null or {l_msg, c_msg})");
    ostrakon_id::HLCObservation obs{};
    if (observe)
        obs = {static_cast<std::uint64_t>(r.integer("observe.l_msg")),
               static_cast<std::uint16_t>(r.integer("observe.c_msg"))};

    ostrakon_id::HLCGenerator g;
    g.set_state_for_testing(static_cast<std::uint64_t>(l_old), static_cast<std::uint16_t>(c_old));
    ostrakon_id::set_now_ms_for_testing(static_cast<std::uint64_t>(pt));
    struct Restore {
        ~Restore() { ostrakon_id::set_now_ms_for_testing(UINT64_MAX); }
    } restore;
    auto out = observe ? g.next(&obs) : g.next();
    return ok_hex(out.bytes.data(), ostrakon_id::kSize);
}

// ---- OstrakonHash ----

ostrakon_hash::OstrakonHash fixed_hash(const std::vector<std::uint8_t>& raw) {
    if (raw.size() != ostrakon_hash::kSize)
        throw HarnessError("input is " + std::to_string(raw.size()) + " bytes, the API takes 73");
    ostrakon_hash::OstrakonHash p;
    std::memcpy(p.bytes.data(), raw.data(), ostrakon_hash::kSize);
    return p;
}

ostrakon_hash::OstrakonHash hash_from_bytes(const std::vector<std::uint8_t>& raw) {
    return ostrakon_hash::from_bytes(
        std::string_view(reinterpret_cast<const char*>(raw.data()), raw.size()));
}

std::string report_hash_decode(const Rec& r) {
    auto d = ostrakon_hash::decode(hash_from_bytes(r.hex("input_hex")));
    std::ostringstream o;
    o << "ok " << unsigned(d.variant) << ' ' << d.timestamp_ms << ' ' << d.counter << ' '
      << to_hex(d.tail.data(), d.tail.size());
    return o.str();
}

std::string report_hash_text(const std::string& s, bool crockford) {
    auto p = crockford ? ostrakon_hash::decode_crockford(s) : ostrakon_hash::decode_b64url(s);
    return ok_hex(p.bytes.data(), ostrakon_hash::kSize);
}

std::string report_hash_validate_invalid(const Rec& r) {
    auto kind = r.str("input_kind");
    if (kind == "binary_hex") {
        (void)hash_from_bytes(r.hex("input_hex"));
        return "ok accepted";
    }
    if (kind == "b64" || kind == "crockford") return report_hash_text(r.str("input_str"), kind == "crockford");
    throw HarnessError("unknown input_kind " + kind);
}

std::string report(const Rec& r) {
    namespace id = ostrakon_id;
    namespace hs = ostrakon_hash;
    const auto& op = r.op;
    if (r.name == "doc") return "unsupported doc pseudo-record";
    if (op == "-") return "unsupported no op field";
    try {
        if (op == "decode") return report_decode(r);
        if (op == "encode_b64") return "ok " + id::encode_b64url(fixed_id(r.hex("input_hex")));
        if (op == "decode_b64") return report_id_text(r.str("input_str"), false);
        if (op == "encode_crockford") return "ok " + id::encode_crockford(fixed_id(r.hex("input_hex")));
        if (op == "decode_crockford") return report_id_text(r.str("input_str"), true);
        if (op == "validate_invalid") return report_validate_invalid(r);
        if (op == "hlc_overflow") return report_hlc(r);
        if (op == "validate_min_timestamp") return ok_bool(id::validate_min_timestamp(fixed_id(r.hex("input_hex"))));
        if (op == "tessera_hash_hash_only") {
            auto c = r.hex("input_hex");
            auto tail = hs::hash_only(c.data(), c.size());
            return ok_hex(tail.data(), tail.size());
        }
        if (op == "tessera_hash_decode") return report_hash_decode(r);
        if (op == "tessera_hash_encode_b64") return "ok " + hs::encode_b64url(fixed_hash(r.hex("input_hex")));
        if (op == "tessera_hash_decode_b64") return report_hash_text(r.str("input_str"), false);
        if (op == "tessera_hash_encode_crockford") return "ok " + hs::encode_crockford(fixed_hash(r.hex("input_hex")));
        if (op == "tessera_hash_decode_crockford") return report_hash_text(r.str("input_str"), true);
        if (op == "tessera_hash_validate_invalid") return report_hash_validate_invalid(r);
        if (op == "tessera_hash_verify") {
            auto c = r.hex("content_hex");
            return ok_bool(hs::verify(fixed_hash(r.hex("input_hex")), c.data(), c.size()));
        }
    } catch (const HarnessError& e) {
        return "err HARNESS " + flat(e.what());
    } catch (const id::HLCDriftError&) {
        return "err HLC_DRIFT";
    } catch (const id::InvalidEncodingError&) {
        return "err INVALID_ENCODING";
    } catch (const id::UnknownVariantError&) {
        return "err UNKNOWN_VARIANT";
    } catch (const hs::InvalidEncodingError&) {
        return "err INVALID_ENCODING";
    } catch (const hs::UnknownVariantError&) {
        return "err UNKNOWN_VARIANT";
    } catch (const std::exception& e) {
        return "err UNMAPPED " + flat(e.what());
    }
    return "unsupported unknown op " + op;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: judge.py feed X.json | conformance_runner - | judge.py records X.json\n"
                             "       (or conformance_runner <feed-file>)\n");
        return 2;
    }
    std::ifstream file;
    std::istream* in = &std::cin;
    if (std::string(argv[1]) != "-") {
        file.open(argv[1]);
        if (!file) { std::perror(argv[1]); return 2; }
        in = &file;
    }
    std::string line;
    while (std::getline(*in, line)) {
        if (line.empty()) continue;
        Rec r;
        if (!parse_line(line, r)) {
            std::fprintf(stderr, "conformance_runner: malformed feed line\n");
            return 2;
        }
        std::cout << r.name << ' ' << report(r) << '\n';
    }
    if (in->bad()) { std::perror("read"); return 2; }
    return 0;
}
