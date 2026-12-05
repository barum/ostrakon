// C++ conformance runner. Usage: conformance_runner <vectors.json>
//
// Uses a tiny string-search JSON reader (records have a fixed schema, so a
// real parser is overkill). The C runner uses the same approach.

#include "ostrakon_id.hpp"
#include "ostrakon_hash.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <optional>
#include <regex>
#include <sstream>
#include <string>
#include <string_view>

using namespace ostrakon_id;

static std::string slurp(const char* path) {
    std::ifstream f(path, std::ios::binary);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// Find next top-level JSON object in `s` starting at `pos`. Returns
// (begin, end) indices into s with end exclusive past the closing '}'.
// Returns std::nullopt if no more objects.
static std::optional<std::pair<size_t, size_t>> next_record(const std::string& s, size_t& pos) {
    while (pos < s.size() && s[pos] != '{' && s[pos] != ']') ++pos;
    if (pos >= s.size() || s[pos] == ']') return std::nullopt;
    size_t begin = pos;
    int depth = 0; bool in_str = false; bool escape = false;
    for (; pos < s.size(); ++pos) {
        char c = s[pos];
        if (escape) { escape = false; continue; }
        if (in_str) {
            if (c == '\\') escape = true;
            else if (c == '"') in_str = false;
        } else {
            if (c == '"') in_str = true;
            else if (c == '{') ++depth;
            else if (c == '}') {
                --depth;
                if (depth == 0) { ++pos; return std::make_pair(begin, pos); }
            }
        }
    }
    return std::nullopt;
}

static std::optional<std::string> get_str(const std::string& rec, const std::string& key) {
    std::regex re("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"");
    std::smatch m;
    if (std::regex_search(rec, m, re)) return m[1].str();
    return std::nullopt;
}

// Like get_str, but scans the JSON string honouring escapes and decodes
// them, including \uXXXX (and surrogate pairs) to UTF-8, so text-form
// invalid vectors carrying non-ASCII characters (THASH-00009) reach the
// library as the real UTF-8 bytes. nullopt on missing or malformed input.
static std::optional<std::string> get_str_json(const std::string& rec, const std::string& key) {
    std::regex re("\"" + key + "\"\\s*:\\s*\"");
    std::smatch m;
    if (!std::regex_search(rec, m, re)) return std::nullopt;
    size_t i = static_cast<size_t>(m.position(0) + m.length(0));
    auto hex4 = [&](size_t at, unsigned& v) -> bool {
        if (at + 4 > rec.size()) return false;
        v = 0;
        for (size_t k = 0; k < 4; ++k) {
            char c = rec[at + k];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= unsigned(c - '0');
            else if (c >= 'a' && c <= 'f') v |= unsigned(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= unsigned(c - 'A' + 10);
            else return false;
        }
        return true;
    };
    std::string out;
    while (i < rec.size() && rec[i] != '"') {
        if (rec[i] != '\\') { out.push_back(rec[i++]); continue; }
        if (++i >= rec.size()) return std::nullopt;
        unsigned cp = 0;
        switch (rec[i]) {
            case '"': cp = '"'; break;
            case '\\': cp = '\\'; break;
            case '/': cp = '/'; break;
            case 'b': cp = '\b'; break;
            case 'f': cp = '\f'; break;
            case 'n': cp = '\n'; break;
            case 'r': cp = '\r'; break;
            case 't': cp = '\t'; break;
            case 'u':
                if (!hex4(i + 1, cp)) return std::nullopt;
                i += 4;
                if (cp >= 0xD800 && cp < 0xDC00 && i + 2 < rec.size() &&
                    rec[i + 1] == '\\' && rec[i + 2] == 'u') {
                    unsigned lo = 0;
                    if (!hex4(i + 3, lo) || lo < 0xDC00 || lo > 0xDFFF) return std::nullopt;
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    i += 6;
                }
                break;
            default: return std::nullopt;
        }
        ++i;
        if (cp < 0x80) {
            out.push_back(char(cp));
        } else if (cp < 0x800) {
            out.push_back(char(0xC0 | (cp >> 6)));
            out.push_back(char(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back(char(0xE0 | (cp >> 12)));
            out.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(char(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(char(0xF0 | (cp >> 18)));
            out.push_back(char(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(char(0x80 | (cp & 0x3F)));
        }
    }
    if (i >= rec.size()) return std::nullopt;
    return out;
}

static std::optional<int64_t> get_int(const std::string& rec, const std::string& key) {
    std::regex re("\"" + key + "\"\\s*:\\s*(-?\\d+)");
    std::smatch m;
    if (std::regex_search(rec, m, re)) return std::stoll(m[1].str());
    return std::nullopt;
}

// Extract a nested field from "obj_key": { ..., "int_key": N, ... }
static std::optional<int64_t> get_nested_int(const std::string& rec,
                                             const std::string& obj_key,
                                             const std::string& int_key) {
    std::regex outer("\"" + obj_key + "\"\\s*:\\s*\\{([^{}]*)\\}");
    std::smatch m;
    if (!std::regex_search(rec, m, outer)) return std::nullopt;
    return get_int(m[1].str(), int_key);
}

static std::optional<std::string> get_nested_str(const std::string& rec,
                                                 const std::string& obj_key,
                                                 const std::string& str_key) {
    std::regex outer("\"" + obj_key + "\"\\s*:\\s*\\{([^{}]*)\\}");
    std::smatch m;
    if (!std::regex_search(rec, m, outer)) return std::nullopt;
    return get_str(m[1].str(), str_key);
}

static bool has_null_field(const std::string& rec, const std::string& key) {
    std::regex re("\"" + key + "\"\\s*:\\s*null");
    return std::regex_search(rec, re);
}

static std::vector<uint8_t> hex_to_bytes(const std::string& h) {
    if (h.size() % 2 != 0) throw std::invalid_argument("odd-length hex");
    std::vector<uint8_t> out(h.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>(std::stoul(h.substr(2 * i, 2), nullptr, 16));
    }
    return out;
}

static std::string bytes_to_hex(const uint8_t* p, size_t n) {
    std::string out(n * 2, '\0');
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        out[2 * i] = d[p[i] >> 4];
        out[2 * i + 1] = d[p[i] & 0xF];
    }
    return out;
}

struct Result { bool ok; std::string detail; };

static Result op_decode(const std::string& rec) {
    auto hex = get_str(rec, "input_hex");
    if (!hex) return {false, "no input_hex"};
    auto raw = hex_to_bytes(*hex);
    // Missing expected keys are a FAIL, never a skipped comparison (TESS-00058).
    auto want_variant_o = get_nested_int(rec, "expected", "variant");
    auto want_ts_o      = get_nested_int(rec, "expected", "timestamp_ms");
    auto want_ctr_o     = get_nested_int(rec, "expected", "counter");
    auto want_rand_o    = get_nested_str(rec, "expected", "random_hex");
    if (!want_variant_o || !want_ts_o || !want_ctr_o || !want_rand_o)
        return {false, "missing expected fields"};
    auto want_variant = *want_variant_o, want_ts = *want_ts_o, want_ctr = *want_ctr_o;
    auto want_rand = *want_rand_o;
    OstrakonId p;
    try {
        p = from_bytes(raw.data(), raw.size());
    } catch (const std::exception& e) {
        return {false, std::string("error: ") + e.what()};
    }
    if (p.bytes[kVariantOffset] != want_variant)
        return {false, "variant mismatch"};
    int64_t ts = (int64_t)detail::get_be48(p.bytes.data());
    if (ts != want_ts) return {false, "ts mismatch"};
    int64_t ctr = ((int64_t)p.bytes[kCounterOffset] << 8) | p.bytes[kCounterOffset + 1];
    if (ctr != want_ctr) return {false, "counter mismatch"};
    auto got_rand = bytes_to_hex(p.bytes.data() + kRandomOffset, kRandomBytes);
    if (got_rand != want_rand) return {false, "random got=" + got_rand + " want=" + want_rand};
    return {true, ""};
}

static Result op_encode_b64(const std::string& rec) {
    auto hex = get_str(rec, "input_hex");
    auto want = get_str(rec, "expected_str");
    if (!hex || !want) return {false, "missing fields"};
    auto raw = hex_to_bytes(*hex);
    if (raw.size() != kSize) return {false, "input_hex is not 41 bytes"};
    OstrakonId p; std::memcpy(p.bytes.data(), raw.data(), kSize);
    auto s = encode_b64url(p);
    if (s != *want) return {false, "got=" + s + " want=" + *want};
    return {true, ""};
}

static Result op_decode_b64(const std::string& rec) {
    auto in = get_str(rec, "input_str");
    auto want = get_str(rec, "expected_hex");
    if (!in || !want) return {false, "missing fields"};
    try {
        auto p = decode_b64url(*in);
        auto got = bytes_to_hex(p.bytes.data(), kSize);
        if (got != *want) return {false, "got=" + got + " want=" + *want};
    } catch (const std::exception& e) {
        return {false, std::string("error: ") + e.what()};
    }
    return {true, ""};
}

static Result op_encode_crockford(const std::string& rec) {
    auto hex = get_str(rec, "input_hex");
    auto want = get_str(rec, "expected_str");
    if (!hex || !want) return {false, "missing fields"};
    auto raw = hex_to_bytes(*hex);
    if (raw.size() != kSize) return {false, "input_hex is not 41 bytes"};
    OstrakonId p; std::memcpy(p.bytes.data(), raw.data(), kSize);
    auto s = encode_crockford(p);
    if (s != *want) return {false, "got=" + s + " want=" + *want};
    return {true, ""};
}

static Result op_decode_crockford(const std::string& rec) {
    auto in = get_str(rec, "input_str");
    auto want = get_str(rec, "expected_hex");
    if (!in || !want) return {false, "missing fields"};
    try {
        auto p = decode_crockford(*in);
        auto got = bytes_to_hex(p.bytes.data(), kSize);
        if (got != *want) return {false, "got=" + got + " want=" + *want};
    } catch (const std::exception& e) {
        return {false, std::string("error: ") + e.what()};
    }
    return {true, ""};
}

static Result op_validate_invalid(const std::string& rec) {
    auto kind_opt = get_str(rec, "input_kind");
    if (!kind_opt) return {false, "no input_kind"};
    auto kind = *kind_opt;
    try {
        if (kind == "binary_hex") {
            // The library decides length and variant (TESS-00058,
            // harness-core-0); the runner never pre-decides a reject.
            auto hex = get_str(rec, "input_hex");
            if (!hex) return {false, "no input_hex"};
            auto raw = hex_to_bytes(*hex);
            (void)from_bytes(raw.data(), raw.size());
            return {false, "expected error, got success"};
        } else if (kind == "b64") {
            auto s = get_str_json(rec, "input_str");
            if (!s) return {false, "no input_str"};
            (void)decode_b64url(*s);
            return {false, "expected error, got success"};
        } else if (kind == "crockford") {
            auto s = get_str_json(rec, "input_str");
            if (!s) return {false, "no input_str"};
            (void)decode_crockford(*s);
            return {false, "expected error, got success"};
        }
    } catch (const std::exception&) {
        return {true, ""};
    }
    return {false, "unknown input_kind " + kind};
}

static Result op_validate_min_timestamp(const std::string& rec) {
    auto hex = get_str(rec, "input_hex");
    if (!hex) return {false, "no input_hex"};
    auto raw = hex_to_bytes(*hex);
    if (raw.size() != kSize) return {false, "input_hex is not 41 bytes"};
    OstrakonId p; std::memcpy(p.bytes.data(), raw.data(), kSize);
    bool got = validate_min_timestamp(p);
    std::regex re("\"expected\"\\s*:\\s*(true|false)");
    std::smatch m;
    if (!std::regex_search(rec, m, re)) return {false, "no expected"};
    bool want = (m[1] == "true");
    if (got != want) return {false, "got=" + std::to_string(got) + " want=" + std::to_string(want)};
    return {true, ""};
}

// ---- OstrakonHash ops ----

static Result op_ostrakon_hash_hash_only(const std::string& rec) {
    auto hex = get_str(rec, "input_hex");
    auto want = get_str(rec, "expected_tail_hex");
    if (!hex || !want) return {false, "missing fields"};
    auto content = hex_to_bytes(*hex);
    auto want_bytes = hex_to_bytes(*want);
    if (want_bytes.size() != 64) return {false, "expected_tail_hex bad size"};
    auto tail = ostrakon_hash::hash_only(content.data(), content.size());
    if (std::memcmp(tail.data(), want_bytes.data(), 64) != 0) return {false, "tail mismatch"};
    return {true, ""};
}

static Result op_ostrakon_hash_decode(const std::string& rec) {
    auto hex = get_str(rec, "input_hex");
    if (!hex) return {false, "no input_hex"};
    auto raw = hex_to_bytes(*hex);
    // Missing expected keys are a FAIL, never a skipped comparison (TESS-00058).
    auto want_variant_o = get_nested_int(rec, "expected", "variant");
    auto want_ts_o      = get_nested_int(rec, "expected", "timestamp_ms");
    auto want_ctr_o     = get_nested_int(rec, "expected", "counter");
    auto want_tail_o    = get_nested_str(rec, "expected", "tail_hex");
    if (!want_variant_o || !want_ts_o || !want_ctr_o || !want_tail_o)
        return {false, "missing expected fields"};
    auto want_variant = *want_variant_o, want_ts = *want_ts_o, want_ctr = *want_ctr_o;
    auto want_tail = *want_tail_o;
    try {
        auto p = ostrakon_hash::from_bytes(std::string_view(
            reinterpret_cast<const char*>(raw.data()), raw.size()));
        auto d = ostrakon_hash::decode(p);
        if (d.variant != want_variant) return {false, "variant"};
        if ((int64_t)d.timestamp_ms != want_ts) return {false, "ts"};
        if ((int64_t)d.counter != want_ctr) return {false, "counter"};
        auto got_tail = bytes_to_hex(d.tail.data(), 64);
        if (got_tail != want_tail) return {false, "tail got=" + got_tail + " want=" + want_tail};
    } catch (const std::exception& e) {
        return {false, std::string("exception: ") + e.what()};
    }
    return {true, ""};
}

static Result op_ostrakon_hash_encode_b64(const std::string& rec) {
    auto hex = get_str(rec, "input_hex");
    auto want = get_str(rec, "expected_str");
    if (!hex || !want) return {false, "missing fields"};
    auto raw = hex_to_bytes(*hex);
    ostrakon_hash::OstrakonHash p;
    if (raw.size() != ostrakon_hash::kSize) return {false, "input_hex is not 73 bytes"};
    std::memcpy(p.bytes.data(), raw.data(), ostrakon_hash::kSize);
    auto s = ostrakon_hash::encode_b64url(p);
    if (s != *want) return {false, "got=" + s + " want=" + *want};
    return {true, ""};
}

static Result op_ostrakon_hash_decode_b64(const std::string& rec) {
    auto in = get_str(rec, "input_str");
    auto want = get_str(rec, "expected_hex");
    if (!in || !want) return {false, "missing fields"};
    try {
        auto p = ostrakon_hash::decode_b64url(*in);
        auto got = bytes_to_hex(p.bytes.data(), ostrakon_hash::kSize);
        if (got != *want) return {false, "got=" + got + " want=" + *want};
    } catch (const std::exception& e) {
        return {false, std::string("error: ") + e.what()};
    }
    return {true, ""};
}

static Result op_ostrakon_hash_encode_crockford(const std::string& rec) {
    auto hex = get_str(rec, "input_hex");
    auto want = get_str(rec, "expected_str");
    if (!hex || !want) return {false, "missing fields"};
    auto raw = hex_to_bytes(*hex);
    ostrakon_hash::OstrakonHash p;
    if (raw.size() != ostrakon_hash::kSize) return {false, "input_hex is not 73 bytes"};
    std::memcpy(p.bytes.data(), raw.data(), ostrakon_hash::kSize);
    auto s = ostrakon_hash::encode_crockford(p);
    if (s != *want) return {false, "got=" + s + " want=" + *want};
    return {true, ""};
}

static Result op_ostrakon_hash_decode_crockford(const std::string& rec) {
    auto in = get_str(rec, "input_str");
    auto want = get_str(rec, "expected_hex");
    if (!in || !want) return {false, "missing fields"};
    try {
        auto p = ostrakon_hash::decode_crockford(*in);
        auto got = bytes_to_hex(p.bytes.data(), ostrakon_hash::kSize);
        if (got != *want) return {false, "got=" + got + " want=" + *want};
    } catch (const std::exception& e) {
        return {false, std::string("error: ") + e.what()};
    }
    return {true, ""};
}

static Result op_ostrakon_hash_validate_invalid(const std::string& rec) {
    auto kind_opt = get_str(rec, "input_kind");
    if (!kind_opt) return {false, "no input_kind"};
    auto kind = *kind_opt;
    try {
        if (kind == "binary_hex") {
            auto hex = get_str(rec, "input_hex");
            if (!hex) return {false, "no input_hex"};
            auto raw = hex_to_bytes(*hex);
            (void)ostrakon_hash::from_bytes(std::string_view(
                reinterpret_cast<const char*>(raw.data()), raw.size()));
            return {false, "expected error, got success"};
        } else if (kind == "b64") {
            auto js = get_str_json(rec, "input_str");
            if (!js) return {false, "no input_str"};
            (void)ostrakon_hash::decode_b64url(*js);
            return {false, "expected error, got success"};
        } else if (kind == "crockford") {
            auto js = get_str_json(rec, "input_str");
            if (!js) return {false, "no input_str"};
            (void)ostrakon_hash::decode_crockford(*js);
            return {false, "expected error, got success"};
        }
    } catch (const std::exception&) {
        return {true, ""};
    }
    return {false, "unknown input_kind " + kind};
}

static Result op_ostrakon_hash_verify(const std::string& rec) {
    auto hex = get_str(rec, "input_hex");
    auto content_hex = get_str(rec, "content_hex");
    if (!hex || !content_hex) return {false, "missing fields"};
    auto raw = hex_to_bytes(*hex);
    auto content = hex_to_bytes(*content_hex);
    ostrakon_hash::OstrakonHash p;
    if (raw.size() != ostrakon_hash::kSize) return {false, "input_hex is not 73 bytes"};
    std::memcpy(p.bytes.data(), raw.data(), ostrakon_hash::kSize);
    bool got = ostrakon_hash::verify(p, content.data(), content.size());
    std::regex re("\"expected\"\\s*:\\s*(true|false)");
    std::smatch m;
    if (!std::regex_search(rec, m, re)) return {false, "no expected"};
    bool want = (m[1] == "true");
    if (got != want) return {false, "got=" + std::to_string(got) + " want=" + std::to_string(want)};
    return {true, ""};
}

// Two record shapes share this op (hlc_overflow.json and hlc_drift.json,
// TESS-00009 / TP-043): records with "expected" assert the resulting
// (l_new, c_new); records with "expects_error": "HLC_DRIFT" assert that the
// generator throws HLCDriftError and produces no output — success is a FAIL.
static Result op_hlc_overflow(const std::string& rec) {
    auto l_old = get_nested_int(rec, "start", "l_old");
    auto c_old = get_nested_int(rec, "start", "c_old");
    auto pt = get_int(rec, "physical_time_ms");
    auto expects_error = get_str(rec, "expects_error");
    auto exp_l = get_nested_int(rec, "expected", "l_new");
    auto exp_c = get_nested_int(rec, "expected", "c_new");
    if (!l_old || !c_old || !pt)
        return {false, "missing fields"};
    if (expects_error) {
        if (*expects_error != "HLC_DRIFT")
            return {false, "unsupported expects_error " + *expects_error};
    } else if (!exp_l || !exp_c) {
        return {false, "missing fields"};
    }

    HLCGenerator g;
    g.set_state_for_testing(*l_old, static_cast<uint16_t>(*c_old));
    set_now_ms_for_testing(*pt);

    OstrakonId out;
    try {
        if (has_null_field(rec, "observe")) {
            out = g.next();
        } else {
            auto l_msg = get_nested_int(rec, "observe", "l_msg");
            auto c_msg = get_nested_int(rec, "observe", "c_msg");
            if (!l_msg || !c_msg) {
                set_now_ms_for_testing(UINT64_MAX);
                return {false, "no observe.l_msg/c_msg"};
            }
            HLCObservation obs{static_cast<uint64_t>(*l_msg),
                               static_cast<uint16_t>(*c_msg)};
            out = g.next(&obs);
        }
    } catch (const HLCDriftError&) {
        set_now_ms_for_testing(UINT64_MAX);
        if (expects_error) return {true, ""};
        return {false, "threw HLCDriftError unexpectedly"};
    } catch (const std::exception& e) {
        set_now_ms_for_testing(UINT64_MAX);
        return {false, std::string("exception: ") + e.what()};
    }
    set_now_ms_for_testing(UINT64_MAX);
    if (expects_error)
        return {false, "expected HLC_DRIFT error, got success"};
    // TID-00026: an HLC generator emits variant 0x02, never 0x01.
    if (out.bytes[kVariantOffset] != 0x02) {
        std::ostringstream e;
        e << "HLC output variant 0x" << std::hex << (int)out.bytes[kVariantOffset] << ", want 0x02";
        return {false, e.str()};
    }
    int64_t got_l = (int64_t)detail::get_be48(out.bytes.data());
    int64_t got_c = ((int64_t)out.bytes[kCounterOffset] << 8) | out.bytes[kCounterOffset + 1];
    if (got_l != *exp_l || got_c != *exp_c) {
        std::ostringstream e;
        e << "got=(l=" << got_l << ", c=" << got_c << ") want=(l=" << *exp_l << ", c=" << *exp_c << ")";
        return {false, e.str()};
    }
    return {true, ""};
}

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: conformance_runner <vectors.json>\n");
        return 2;
    }
    auto data = slurp(argv[1]);
    if (data.empty()) { std::perror("slurp"); return 2; }

    size_t pos = data.find('[');
    if (pos == std::string::npos) { std::fprintf(stderr, "no array\n"); return 2; }

    int failures = 0;
    while (auto range = next_record(data, pos)) {
        std::string rec = data.substr(range->first, range->second - range->first);
        auto name = get_str(rec, "name").value_or("?");
        auto op = get_str(rec, "op").value_or("?");
        // 'doc' pseudo-records are documentation, not executable tests. Emit an
        // explicit SKIP line so the harness can reconcile record counts (TP-021).
        if (name == "doc") { std::printf("SKIP %s (doc pseudo-record)\n", name.c_str()); continue; }

        Result r{false, "unknown op " + op};
        try {
        if      (op == "decode")            r = op_decode(rec);
        else if (op == "encode_b64")        r = op_encode_b64(rec);
        else if (op == "decode_b64")        r = op_decode_b64(rec);
        else if (op == "encode_crockford")  r = op_encode_crockford(rec);
        else if (op == "decode_crockford")  r = op_decode_crockford(rec);
        else if (op == "validate_invalid")  r = op_validate_invalid(rec);
        else if (op == "hlc_overflow")      r = op_hlc_overflow(rec);
        else if (op == "validate_min_timestamp") r = op_validate_min_timestamp(rec);
        else if (op == "tessera_hash_hash_only")       r = op_ostrakon_hash_hash_only(rec);
        else if (op == "tessera_hash_decode")          r = op_ostrakon_hash_decode(rec);
        else if (op == "tessera_hash_encode_b64")      r = op_ostrakon_hash_encode_b64(rec);
        else if (op == "tessera_hash_decode_b64")      r = op_ostrakon_hash_decode_b64(rec);
        else if (op == "tessera_hash_encode_crockford") r = op_ostrakon_hash_encode_crockford(rec);
        else if (op == "tessera_hash_decode_crockford") r = op_ostrakon_hash_decode_crockford(rec);
        else if (op == "tessera_hash_validate_invalid") r = op_ostrakon_hash_validate_invalid(rec);
        else if (op == "tessera_hash_verify")          r = op_ostrakon_hash_verify(rec);
        } catch (const std::exception& e) {
            // A malformed record (e.g. odd-length hex) is a FAIL, not a crash.
            r = {false, std::string("harness exception: ") + e.what()};
        }

        if (r.ok) std::printf("PASS %s\n", name.c_str());
        else { std::printf("FAIL %s %s\n", name.c_str(), r.detail.c_str()); ++failures; }
    }
    return failures > 0 ? 1 : 0;
}
