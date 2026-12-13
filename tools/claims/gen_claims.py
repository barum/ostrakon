#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Build tools/claims/claims.json (TESS-00091 claim inventory)."""
import json
import sys

OUT = sys.argv[1]

U, I, H, S, K = ("latex/", "ostrakon-id/latex/", "ostrakon-hash/latex/",
                 "ostrakon-seal/latex/", "ostrakon-mark/latex/")


def R(path, line):
    return f"{path}@68c67f8^:{line}"


def M(path, line):
    return f"{path}@main:{line}"


ALL4 = ["rust", "go", "python", "java"]
TIER1_SEAL = ["rust", "go", "python"]  # hybrid 0x06, decapsulator: no Java
MARK3 = ["rust", "go", "python"]       # OstrakonMark has no Java port
MATH = ["python", "go"]                 # two independent exact recomputations
NONE = []

claims = []
counters = {}
PREFIX = {"id": "C-ID", "hash": "C-HASH", "seal": "C-SEAL", "mark": "C-MARK", "umbrella": "C-UMB"}


def C(project, sources, quote, kind, errata, testable_by, languages, test_plan, expected, rewrite=None):
    counters[project] = counters.get(project, 0) + 1
    assert kind in {"quantitative", "comparative", "security-property", "interop", "standard-fact", "opinion"}, kind
    assert testable_by in {"code", "math", "citation", "none"}, testable_by
    if testable_by in {"none", "citation"}:
        assert rewrite is not None or testable_by == "citation", quote
    if testable_by == "code":
        assert languages, quote
    claims.append({
        "id": f"{PREFIX[project]}-{counters[project]:03d}",
        "project": project,
        "source": sources,
        "quote": quote,
        "kind": kind,
        "errata": errata,
        "testable_by": testable_by,
        "languages": languages,
        "test_plan": test_plan,
        "expected": expected,
        "rewrite": rewrite,
    })


# ============================================================================ OstrakonID
C("id",
  [R(U + "sec02_three_projects.tex", 10), R(U + "sec01_tldr.tex", 7), R(U + "sec09_appendices.tex", 13),
   R(U + "sec04_canonical_patterns.tex", 119), M(I + "sec01_tldr_summary.tex", 7)],
  "OstrakonID is a 41-byte, lexicographically-sortable identifier. Layout: TS(6) || VARIANT(1) || COUNTER(2) || RANDOM(32), big-endian. ... The 16-bit per-millisecond counter and 48-bit timestamp make the format sortable and traceable without coordination.",
  "quantitative", None, "code", ALL4,
  "Generate 10^4 IDs from each of the Standard and HLC generators; assert length 41, bytes 0-5 a big-endian ms timestamp within [clock before, clock after], byte 6 = 0x01 / 0x02, bytes 7-8 a big-endian counter, bytes 9-40 the tail; decode every decode.json record and compare the fields.",
  "41 bytes; TS at offset 0 (6 B), VARIANT at 6, COUNTER at 7 (2 B), RANDOM at 9 (32 B)")

C("id",
  [M(I + "sec01_tldr_summary.tex", 7), R(U + "sec01_tldr.tex", 7), R(U + "sec09_appendices.tex", 14)],
  "It pairs a 48-bit millisecond timestamp with 256 bits of cryptographically-strong randomness, which makes identifiers unguessable and puts collisions between independent generators out of reach at any plausible rate.",
  "security-property", None, "code", ALL4,
  "Generate 10^6 IDs (one generate call each) and check the 32-byte tails: no duplicate tail, per-bit frequency within 5 sigma of 0.5, per-byte chi-square (255 dof) p > 1e-4. In a test build, inject known bytes through the port's CSPRNG test seam and assert the tail equals them verbatim (no post-processing, no userspace PRNG).",
  "tails uniform and distinct; tail == OS-CSPRNG output")

C("id",
  [M(I + "sec01_tldr_summary.tex", 9), R(U + "sec02_three_projects.tex", 18), R(U + "sec09_appendices.tex", 18),
   R(I + "sec11_part10_migration.tex", 14)],
  "OstrakonID encodes to 55 characters of canonical Base64URL or 66 characters of human-typable Crockford Base32. Both encodings round-trip to identical 41-byte binary values.",
  "quantitative", None, "code", ALL4,
  "For 10^5 generated IDs and every decode.json / encode_decode vector, encode to Base64URL (no padding) and Crockford; assert lengths 55 and 66 and decode(encode(x)) == x byte for byte.",
  "55 and 66 characters; byte-identical round trip")

C("id",
  [R(U + "sec02_three_projects.tex", 18)],
  "66-character Crockford Base32 (case-insensitive on decode, I/L -> 1 and O -> 0 confusables accepted). Both round-trip byte-identical with the binary.",
  "interop", None, "code", ALL4,
  "For 10^4 IDs: decode(lower(crockford)) == decode(crockford); replacing every '1' by 'I', 'i', 'L' or 'l' and every '0' by 'O'/'o' decodes to the same 41 bytes; encode() only ever emits the canonical uppercase alphabet. (Corrected form of ERRATA #10: text->binary is many-to-one, binary->text->binary is the identity.)",
  "aliases accepted; encode canonical; binary round trip exact")

C("id",
  [R(U + "sec03_shared_namespace.tex", 69)],
  "OstrakonID (41 bytes = 328 bits): the 55-character Base64URL form ends with a character carrying 4 bits of value plus 2 zero pad bits, and the 66-character Crockford form ends with 3 bits of value plus 2 zero pad bits --- in both encodings the final character's low 2 bits MUST be zero.",
  "security-property", None, "code", ALL4,
  "Take 1,000 valid encodings in each alphabet; for each, replace the final character by every character of the alphabet that differs only in the low 2 bits; assert decode rejects all three variants (INVALID_ENCODING) at the Base64URL and Crockford surfaces.",
  "every non-zero pad pattern rejected")

C("id",
  [M(I + "sec01_tldr_summary.tex", 9), R(U + "sec02_three_projects.tex", 18)],
  "Binary sort and Crockford ASCII sort both reflect generation time. (Canonical Base64URL preserves byte order only when compared as bytes --- its alphabet ordering does not match ASCII codepoint order, so consumers that need a textual column to sort by time should use Crockford or sort the underlying bytes.)",
  "quantitative", None, "code", ALL4,
  "Generate 10^5 IDs from one generator (each variant) across >= 100 ms boundaries; sort the binary values and the Crockford strings (bytewise ASCII) and compare to generation order; then exhibit a pair whose Base64URL strings sort opposite to their bytes (e.g. tails differing at a position that encodes to '-' vs 'A').",
  "binary and Crockford order == generation order (100%); at least one Base64URL inversion exists")

C("id",
  [M(I + "sec01_tldr_summary.tex", 11), R(I + "sec09_part8_compare.tex", 120)],
  "Time-sortedness across consecutive IDs is 100% by construction, matching ULID and beating UUIDv4, UUIDv7, and KSUID.",
  "comparative", None, "code", ALL4,
  "Generate 10^6 consecutive values per format in a tight loop and report the fraction of consecutive pairs with a < b bytewise: OstrakonID (both variants); UUIDv4 (stdlib or 16 CSPRNG bytes with RFC 9562 version/variant bits); KSUID (4-byte BE seconds since 1400000000 || 16 CSPRNG bytes); UUIDv7 from the language's standard library where it exists (CPython >= 3.14 uuid.uuid7) and from a spec-minimal RFC 9562 generator that uses none of the section 6.2 methods. Pass if OstrakonID == 1.0 exactly and UUIDv4, KSUID and minimal UUIDv7 are within 0.02 of 0.5.",
  "OstrakonID 1.0; UUIDv4 ~0.5; KSUID ~0.5; minimal UUIDv7 ~0.5",
  "Consecutive OstrakonIDs from one generator are 100% time-sorted by construction; UUIDv4 and KSUID (within a second) are ~50%; UUIDv7 depends on the generator (CPython's uuid.uuid7, which uses a counter, measured 100% on 3.15).")

C("id",
  [R(I + "sec09_part8_compare.tex", 35), R(I + "sec09_part8_compare.tex", 48), R(I + "sec12_part11_ai.tex", 77),
   M(I + "sec01_tldr_summary.tex", 16)],
  "Intra-ms monotonic order: UUIDv7 implementation-defined (RFC 6.2); OstrakonID guaranteed (counter). ... Any conformant OstrakonID generator produces strictly-monotonic IDs within a millisecond, by construction.",
  "comparative", None, "code", ALL4,
  "With the test-build clock hook frozen at one millisecond, generate 70,000 IDs from each generator (more than the 65,536 counter values); assert strictly increasing bytes, counter +1 per call, and on counter exhaustion timestamp = last_ts + 1 with no stall (TESS-00054); repeat for HLC.",
  "strictly increasing within and across the exhausted millisecond; no stall")

C("id",
  [M(I + "sec01_tldr_summary.tex", 11)],
  "The native reference implementations generate on the order of a million IDs per second per thread (0.9 to 5.6 million in the current captures); the cost is dominated by the path to the OS CSPRNG, not by OstrakonID's own logic.",
  "quantitative", None, "code", ALL4,
  "Measure process CPU time for 10^6 Standard generate() calls and for 10^6 32-byte reads through the same OS-CSPRNG API the port uses, 5 repetitions, median. Pass if CPU-time ratio generate/CSPRNG <= 1.5 in every language, and for Rust, Go and Java CPU time per ID <= 2.2 us (the 0.9 M/s capture with a 2x tolerance for the loaded host). Python is not a native port: report only.",
  "ratio close to 1; native ports >= ~0.45 M IDs per CPU-second")

C("id",
  [R(U + "sec02_three_projects.tex", 15), R(I + "sec12_part11_ai.tex", 85)],
  "0x02 (HLC): ... 60-second drift bound: a peer HLC strictly more than 60000 ms ahead of local physical time is a hard error, never clamped. The bound is normative; an implementation MAY expose a stricter-only local override (smaller than 60000 ms) and MUST reject any attempt to configure a larger one.",
  "security-property", None, "code", ALL4,
  "With the test clock at T, observe a peer HLC at T+60000 (accepted) and T+60001 (HLCDriftError); assert the generator state is unchanged after the error and the next ID is not clamped. If the port exposes an override, 30000 is accepted and enforced, 60001 is rejected at configuration.",
  "T+60000 accepted; T+60001 hard error; larger override rejected")

C("id",
  [R(I + "sec01b_why.tex", 8), R(I + "sec01b_why.tex", 16), R(I + "sec01b_why.tex", 17), R(I + "sec01b_why.tex", 18),
   R(U + "sec01b_why.tex", 8), R(U + "sec01b_why.tex", 16), R(U + "sec01b_why.tex", 17), R(U + "sec01b_why.tex", 18),
   R(S + "sec01b_why.tex", 6)],
  "For b random bits, the probability that n identifiers drawn into one space contain at least one collision is P ~ n^2 / 2^(b+1). For a fleet that mints on the order of 10^18 identifiers over its lifetime: ULID 80 bits ~1 (effectively certain); UUIDv4 122 bits ~9%; OstrakonID 256 bits ~10^-41 (never). (the ULID row ignores ULID's millisecond buckets ...; spread over 32 years at 10^9 IDs/s its expected collision count is ~0.4)",
  "quantitative", "E8/seed_id-3", "math", MATH,
  "Recompute n^2/2^(b+1) exactly (rational arithmetic) for n = 10^18 and b = 80, 122, 256; recompute the bucketed ULID figure E = M * k(k-1)/(2*2^80) with k = 10^6 per ms and M = 32 years of milliseconds (365.25-day year); compare with ostrakon-id/benchmarks/collision.py output.",
  "whole-stream: UUIDv4 0.094, OstrakonID 4.3e-42 (ULID bound > 1, meaningless); bucketed ULID ~0.42",
  "At 10^9 IDs/s sustained for 32 years (~10^18 IDs), ULID's expected collision count is ~0.4 (time-bucketed); UUIDv4 has ~9% at 10^18 IDs; OstrakonID ~4e-42. (collision.py)")

C("id",
  [R(I + "sec01b_why.tex", 6), R(U + "sec01b_why.tex", 6)],
  "A worker-ID scheme (Snowflake's 10-bit worker field tops out at 1,024 workers) cannot even enumerate such a fleet.",
  "standard-fact", None, "citation", NONE,
  "Check the original Twitter Snowflake layout (41-bit timestamp, 10-bit worker id, 12-bit sequence) in the archived twitter/snowflake README; 2^10 = 1024.",
  "10-bit worker field, 1,024 workers",
  "Twitter's original Snowflake layout has a 10-bit worker field, so one ID space holds at most 1,024 concurrent generators.")

C("id",
  [R(I + "sec01b_why.tex", 6), R(U + "sec01b_why.tex", 6), R(S + "sec01b_why.tex", 6)],
  "Distributed systems --- and machine-learning training clusters in particular, now pushing past one million accelerators --- mint identifiers on every node with no central allocator in the hot path.",
  "opinion", None, "none", NONE,
  "Not testable as written; would need a dated, cited deployment.",
  "n/a",
  "Drop, or cite one dated public deployment figure.")

C("id",
  [R(I + "sec01b_why.tex", 23), R(U + "sec01b_why.tex", 23), R(I + "sec09_part8_compare.tex", 13)],
  "OstrakonID keeps a 48-bit millisecond prefix so identifiers remain time-sortable --- index locality on append-heavy checkpoint and sample stores, exactly what UUIDv4 destroys. ... UUIDv4 is randomly ordered, which destroys B-tree performance.",
  "comparative", None, "code", ALL4,
  "Insert 10^6 keys in generation order into an ordered map (BTreeMap / TreeMap / sorted list / Go sorted slice with binary search) and count inserts that land after every existing key (right-most append) and the mean insertion rank; OstrakonID vs UUIDv4.",
  "OstrakonID 100% right-most appends; UUIDv4 ~0% (mean rank ~n/2)",
  "Inserted in generation order, OstrakonIDs from one generator always append at the right-most key; UUIDv4 keys land at uniformly random positions.")

C("id",
  [R(I + "sec01b_why.tex", 23), R(U + "sec01b_why.tex", 23), R(I + "sec09_part8_compare.tex", 61),
   R(I + "sec09_part8_compare.tex", 67), R(I + "sec12_part11_ai.tex", 128), R(I + "sec02_part1_why.tex", 40)],
  "... and spends a full 256 bits on the random tail, putting collisions permanently out of reach regardless of fleet size. ... OstrakonID's 256 bits remove the question at any rate.",
  "quantitative", None, "math", MATH,
  "Evaluate the bucketed expectation E = M*k(k-1)/(2*2^256) for an extreme bound: 10^15 IDs/s (k = 10^12 per ms) sustained for 100 years.",
  "E ~ 1.4e-41 at 10^15 IDs/s for a century",
  "At any aggregate rate up to 10^15 IDs/s sustained for a century, the expected number of OstrakonID collisions stays below 10^-40.")

C("id",
  [R(I + "sec01b_why.tex", 23), R(U + "sec01b_why.tex", 23)],
  "UUIDv7 and ULID already brought sortability to random identifiers; OstrakonID's difference is the field width plus a Hybrid-Logical-Clock variant for causal ordering across nodes.",
  "comparative", None, "citation", NONE,
  "Check RFC 9562 section 5.7 (UUIDv7: 74 random bits, no logical clock) and the ULID spec (80 random bits, wall clock only).",
  "UUIDv7 74 bits, ULID 80 bits, neither has a logical-clock mode",
  None)

C("id",
  [R(I + "sec01b_why.tex", 25), R(I + "sec09_part8_compare.tex", 59), M(I + "sec01_tldr_summary.tex", 7)],
  "A OstrakonID's random tail is not a key and not the output of any function, so quantum search has nothing to attack; its 256 bits buy unguessability and collision margin, not a post-quantum property, and an identifier proves nothing about when or by whom a record was made.",
  "security-property", "E9/pq-claims-3", "none", NONE,
  "An argument, not a measurable property; it is the corrected form of ERRATA #9.",
  "n/a",
  "OstrakonID makes no post-quantum claim: its tail is a random value, not a function output, so Grover and BHT do not apply.")

C("id",
  [R(U + "sec01_tldr.tex", 7), R(U + "sec02_three_projects.tex", 10), R(U + "sec01b_why.tex", 25),
   R(U + "sec07_threat_model_overview.tex", 16), R(U + "sec09_appendices.tex", 16)],
  "256 bits of CSPRNG-supplied randomness; the smallest random field that retains 128-bit second-preimage security against Grover's algorithm. ... The 32-byte random tail is the security claim: 2^128 second-preimage even against an attacker running Grover's algorithm --- the same security target NIST uses for ML-KEM-1024.",
  "security-property", "E9/pq-claims-3", "none", NONE,
  "Retracted: Grover needs an oracle and a random identifier is not the output of any function. Nothing to test; see the corrected form in the previous claim.",
  "retracted",
  "OstrakonID's 256-bit tail is drawn from the OS CSPRNG; guessing a specific ID's tail succeeds with probability 2^-256 per guess. No post-quantum claim is made.")

C("id",
  [R(I + "sec12_part11_ai.tex", 116), R(U + "sec04_canonical_patterns.tex", 15), R(U + "sec04_canonical_patterns.tex", 110),
   R(I + "sec05_part4_when.tex", 14)],
  "An OstrakonID proves nothing about when, or by whom, a record was made. Anyone with a CSPRNG --- including the system operator --- can mint a fresh, valid OstrakonID carrying any timestamp, copy an existing one, or back-date a record ... (An earlier revision claimed that an audit log indexed by OstrakonIDs 'cannot be forged after the fact, even by the system operator'. That claim was false and is withdrawn.)",
  "security-property", "E5/pq-claims-1", "code", ALL4,
  "Construct by hand a 41-byte value with timestamp 1_700_000_000_000 (back-dated), variant 0x01, counter 0x1234 and 32 CSPRNG bytes, and a byte copy of a generated ID; assert every decode surface (binary, Base64URL, Crockford) accepts both and reports the forged timestamp.",
  "forged and copied IDs accepted: no authenticity")

C("id",
  [R(I + "sec09_part8_compare.tex", 11), R(I + "sec09_part8_compare.tex", 118), R(I + "sec09_part8_compare.tex", 119),
   R(I + "sec09_part8_compare.tex", 122), R(I + "sec09_part8_compare.tex", 123)],
  "UUIDv4 ... is 16 bytes, 22 characters Base64URL or 36 characters hyphenated. It has 122 random bits and no timestamp, so every UUIDv4 ever generated shares one collision space.",
  "standard-fact", None, "code", ALL4,
  "Produce UUIDv4s (Python uuid.uuid4, Java UUID.randomUUID, Go/Rust: 16 CSPRNG bytes with version 4 and variant 10 set per RFC 9562 section 5.4); assert 16 bytes, unpadded Base64URL length 22, canonical string length 36; over 10^5 samples count bit positions that ever vary.",
  "16 B / 22 / 36 chars; exactly 122 varying bits")

C("id",
  [R(I + "sec09_part8_compare.tex", 13)],
  "at a sustained 10^9 IDs/s UUIDv4 reaches an expected collision in about a century",
  "quantitative", None, "math", MATH,
  "Solve N^2/2^123 = 1 (whole-stream, no buckets: UUIDv4 has no timestamp) for N, divide by 10^9 IDs/s, convert to years.",
  "~103 years")

C("id",
  [R(I + "sec09_part8_compare.tex", 15), R(I + "sec09_part8_compare.tex", 91), R(I + "sec02_part1_why.tex", 44)],
  "UUIDv4 is 2.5x smaller ... bytes are at an absolute premium (8 vs 41 is 5x smaller) ... OstrakonID is roughly 2.5x the size of UUIDv4.",
  "quantitative", None, "math", MATH,
  "Compute 41/16 and 41/8.",
  "2.56 and 5.1")

C("id",
  [R(I + "sec09_part8_compare.tex", 75)],
  "ULID wins when: byte cost matters (ULID is 39% smaller than OstrakonID)",
  "quantitative", None, "math", MATH,
  "Compute 1 - 16/41 and 16/41.",
  "39% smaller (claim)",
  "ULID is 61% smaller than OstrakonID (16 vs 41 bytes; a ULID is 39% of the size).")

C("id",
  [R(I + "sec09_part8_compare.tex", 19)],
  "UUIDv7 is the IETF's 2024 response to the demand for time-ordered UUIDs ... it is the only RFC-standardized time-sortable UUID variant and ... it is the format that ships in the language standard libraries published in 2024 and 2025.",
  "standard-fact", None, "citation", NONE,
  "Check RFC 9562 (May 2024): it defines both UUIDv6 and UUIDv7 as time-ordered; check which standard libraries ship v7 (CPython 3.14 uuid.uuid7, .NET 9 Guid.CreateVersion7, ...).",
  "only RFC time-sortable variant (claim)",
  "UUIDv7 (RFC 9562, 2024) is the time-ordered UUID version the RFC recommends for new systems; UUIDv6 is also time-ordered but exists for v1 compatibility.")

C("id",
  [R(I + "sec09_part8_compare.tex", 23), R(I + "sec12_part11_ai.tex", 28)],
  "UUIDv7 packs into 16 bytes: 48 bits of millisecond timestamp, 4 bits fixed to the value 7 (version), 12 bits of 'rand_a', 2 bits fixed to UUID's standard variant marker, and 62 bits of 'rand_b' --- 74 random bits total, distributed across two non-contiguous fields.",
  "standard-fact", None, "citation", NONE,
  "Check the RFC 9562 section 5.7 field diagram; 128 - 48 - 4 - 2 = 74.",
  "74 random bits (48/4/12/2/62)",
  None)

C("id",
  [R(I + "sec09_part8_compare.tex", 33), R(I + "sec09_part8_compare.tex", 61), R(I + "sec09_part8_compare.tex", 67),
   R(I + "sec07_part6_security.tex", 68)],
  "Years to E[coll.] = 1 @ 10^9/s: UUIDv7 1.2; OstrakonID 7.3 x 10^54. ... at a sustained 10^9 IDs/s it reaches 1 in about 1.2 years.",
  "quantitative", "E7/seed_id-3", "math", MATH,
  "Bucketed model: per-ms expectation k(k-1)/(2*2^b) with k = 10^6; years = 1 / (per-ms E * ms per year). b = 74 and b = 256. Cross-check against collision.py. (Corrected form of ERRATA #7.)",
  "UUIDv7 ~1.2 y; OstrakonID ~7.3e54 y")

C("id",
  [R(I + "sec09_part8_compare.tex", 61), R(I + "sec12_part11_ai.tex", 69), R(I + "sec12_part11_ai.tex", 128),
   R(I + "sec07_part6_security.tex", 68), M(I + "sec01_tldr_summary.tex", 16)],
  "at 10^8 aggregate IDs/s the expected number of collisions over a year is about 8 x 10^-3 ... below ~10^8 IDs/s the expected count over a year stays below 10^-2. ... Its collision margin is ample below roughly 10^8 aggregate IDs/s.",
  "quantitative", None, "math", MATH,
  "Bucketed expectation for b = 74, k = 10^5 per ms, one 365.25-day year.",
  "~8.4e-3 per year")

C("id",
  [R(I + "sec09_part8_compare.tex", 43), R(I + "sec01_tldr_summary.tex", 16)],
  "RFC 9562 6.2 lays out three permissible methods ... Method 1 (use the 12 rand_a bits as a counter) and Method 3 (use 12 bits of monotonic counter that re-randomizes per ms) ... Method 1 gives only 4,096 counter values per ms ... Method 2 (just use random bits with no counter) is permitted by the spec and produces UUIDs that are NOT monotonically ordered within a single millisecond. ... (RFC 9562 6.2 permits implementations that randomize within a ms)",
  "standard-fact", None, "citation", NONE,
  "Read RFC 9562 section 6.2. It names Method 1 'Fixed Bit-Length Dedicated Counter' (12 to 42 bits, may extend into rand_b), Method 2 'Monotonic Random' (increment the random field by a random amount, monotonic), Method 3 'Replace Leftmost Random Bits with Increased Clock Precision' (sub-ms timestamp fraction).",
  "the three methods as described (claim)",
  "RFC 9562 section 6.2 describes three optional methods for monotonicity within a millisecond (a dedicated counter of 12-42 bits, a monotonic random increment, extra clock precision); a generator that uses none of them orders IDs within a millisecond at random.")

C("id",
  [R(I + "sec09_part8_compare.tex", 45)],
  "In benchmarks against the Python uuid stdlib (which uses a Method-1-like approach), UUIDv7 sortedness measured 50.18% --- statistically indistinguishable from random ordering of consecutive IDs.",
  "comparative", None, "code", ["python"],
  "On CPython >= 3.14, generate 10^6 consecutive uuid.uuid7() values in a loop and measure the fraction of consecutive pairs with a < b (bytes).",
  "50.18% (claim)",
  "CPython's uuid.uuid7() (3.14+) uses a counter and orders consecutive IDs 100% in one process; a UUIDv7 generator that uses no section 6.2 method orders them ~50% within a millisecond.")

C("id",
  [R(I + "sec09_part8_compare.tex", 45)],
  "PostgreSQL's uuidv7() function (added in v18) uses Method 3 and produces fully-sorted IDs. Java's java-uuid-generator library defaults closer to Method 1. Go's standard library does not have v7 at all (third-party only).",
  "standard-fact", None, "citation", NONE,
  "Check PostgreSQL 18 release notes and source (uuidv7: 12-bit sub-millisecond fraction in rand_a, monotonic per backend), the java-uuid-generator README, and the current Go standard library package list.",
  "as stated",
  "PostgreSQL 18's uuidv7() fills rand_a with extra clock precision (RFC 9562 Method 3) and is monotonic within one backend. [Re-check the Go and Java facts at the date of publication.]")

C("id",
  [R(I + "sec09_part8_compare.tex", 45), R(I + "sec09_part8_compare.tex", 48), R(I + "sec12_part11_ai.tex", 73)],
  "The implementation choice is invisible from the wire format: a UUIDv7 produced by Method 1 looks identical to one produced by Method 3, and a system that mixes generators across languages cannot recover the ordering guarantee from inspection alone.",
  "comparative", None, "none", NONE,
  "Not testable by code: the claim is that no field records the method, which is a reading of RFC 9562 section 5.7.",
  "n/a",
  "A UUIDv7 carries no field that records which section 6.2 method, if any, produced it.")

C("id",
  [R(I + "sec09_part8_compare.tex", 53), R(I + "sec09_part8_compare.tex", 55)],
  "UUIDv7's timestamp is wall-clock milliseconds since the Unix epoch. There is no provision for logical-clock semantics, no field for capturing causal observations from peers, and no drift bound. Two UUIDv7s generated on different nodes whose clocks differ by 50 ms --- a routine cross-data-center NTP skew --- sort according to wall-clock time.",
  "comparative", None, "citation", NONE,
  "Check RFC 9562 section 5.7/6.1 for any logical-clock or drift provision; '50 ms routine skew' needs a measurement source or should go.",
  "no logical-clock provision in RFC 9562",
  "RFC 9562 defines no logical-clock mode and no drift bound for UUIDv7; IDs from nodes with skewed clocks sort by each node's wall clock.")

C("id",
  [R(I + "sec12_part11_ai.tex", 81), R(I + "sec12_part11_ai.tex", 85), R(I + "sec09_part8_compare.tex", 55)],
  "The HLC variant captures this causal sequence in the identifiers themselves --- step 5's identifier has an HLC value greater than step 4's, which is greater than step 3's, etc. --- regardless of wall-clock skew between A and B. ... The Hybrid Logical Clock preserves causal ordering across nodes that exchange clock values in their messages.",
  "comparative", None, "code", ALL4,
  "Two HLC generators with test clocks: A at T, B at T - 5000 ms (then B at T + 59000 ms). A mints x1; B observes x1 and mints x2, x3; A observes x3 and mints x4; repeat 10^4 rounds with random message delays. Assert every send-before-receive pair is ordered bytewise. Control: the Standard variant with the same clocks violates at least one pair.",
  "all causal pairs ordered for HLC; Standard variant violates ordering under skew")

C("id",
  [R(I + "sec12_part11_ai.tex", 85)],
  "at million-node scale, every meaningful operation already involves message exchange, so the cost of carrying HLC observations is essentially zero. The 60-second drift bound is well-tuned for this regime: cross-region NTP skew is reliably under that.",
  "opinion", None, "none", NONE,
  "Unmeasured deployment assumptions.",
  "n/a",
  "Carrying an HLC observation costs 41 bytes per message; the 60 s drift bound rejects any peer more than 60,000 ms ahead.")

C("id",
  [R(I + "sec09_part8_compare.tex", 71), R(I + "sec09_part8_compare.tex", 120)],
  "ULID is a popular community standard: 48 bits of ms timestamp + 80 bits of randomness, 16 bytes total. ULID guarantees lexicographic time ordering and provides a Crockford Base32 encoding.",
  "standard-fact", None, "citation", NONE,
  "Check the ULID spec (github.com/ulid/spec): 48+80 bits, 26-char Crockford; ordering within a millisecond only in the optional monotonic mode.",
  "48+80 bits, 16 B, Crockford",
  "ULID (community spec) is 48-bit ms time + 80 random bits in 16 bytes, Crockford-encoded; it sorts by millisecond, and within a millisecond only when the optional monotonic mode is used.")

C("id",
  [R(I + "sec09_part8_compare.tex", 73), R(I + "sec12_part11_ai.tex", 128)],
  "the collision margin must hold at the highest aggregate rates (ULID reaches an expected collision in about 77 years at a sustained 10^9 IDs/s)",
  "quantitative", None, "math", MATH,
  "Bucketed expectation for b = 80, k = 10^6 per ms; years until E = 1.",
  "~77 years")

C("id",
  [R(I + "sec09_part8_compare.tex", 79), R(I + "sec09_part8_compare.tex", 118), R(I + "sec09_part8_compare.tex", 122),
   R(I + "sec09_part8_compare.tex", 123), R(I + "sec12_part11_ai.tex", 128)],
  "KSUID: 32-bit second timestamp + 128 random bits, 20 bytes total. Time-ordered, but only at second granularity, which means many KSUIDs generated within a single second are ordered randomly relative to each other.",
  "comparative", None, "code", ALL4,
  "Build KSUIDs per the segmentio/ksuid layout (4-byte BE seconds since epoch 1400000000 || 16 CSPRNG bytes); assert 20 bytes, base62 length 27, unpadded Base64URL length 27; generate 10^5 within one second and measure consecutive sortedness.",
  "20 B, 27 chars; ~50% sorted within a second")

C("id",
  [R(I + "sec09_part8_compare.tex", 83)],
  "KSUID's 128-bit random field is the largest in the under-32-byte category",
  "comparative", None, "citation", NONE,
  "Compare random-field widths of the formats in the summary table; configurable formats (NanoID) can exceed 128 bits under 32 bytes.",
  "largest (claim)",
  "Among the fixed-layout formats compared here, KSUID has the widest random field under 32 bytes (128 bits).")

C("id",
  [R(I + "sec09_part8_compare.tex", 87), R(I + "sec09_part8_compare.tex", 89), R(I + "sec09_part8_compare.tex", 118),
   R(I + "sec09_part8_compare.tex", 119)],
  "Twitter's Snowflake: 41-bit ms timestamp + 10-bit machine ID + 12-bit sequence, packed into a 64-bit integer. Eight bytes total ... Requires coordinated machine-ID assignment. ... Snowflake has zero random bits and zero collision resistance.",
  "standard-fact", None, "citation", NONE,
  "Check the archived twitter/snowflake README.",
  "41+10+12 (+1 sign) = 64 bits, 0 random bits",
  None)

C("id",
  [R(I + "sec09_part8_compare.tex", 95), R(I + "sec09_part8_compare.tex", 97), R(I + "sec09_part8_compare.tex", 123)],
  "TSID (Time-Sorted ID) is a Snowflake-shape compact identifier with a configurable random portion: 42-bit ms timestamp + 22-bit random/sequence, packed into a 64-bit integer. Eight bytes total. ... time-sortable lexicographically when serialized as Crockford Base32 (13 chars).",
  "standard-fact", None, "citation", NONE,
  "Check the tsid-creator README (f4b6a3/tsid-creator); ceil(64/5) = 13.",
  "42+22 bits, 8 B, 13 Crockford chars",
  None)

C("id",
  [R(I + "sec09_part8_compare.tex", 103), R(I + "sec09_part8_compare.tex", 105), R(I + "sec09_part8_compare.tex", 118)],
  "NanoID: ... Default 21 characters of a custom 64-character alphabet (URL-safe), which carries 126 bits of randomness. ... matching OstrakonID's 256 requires NanoID at 43 characters.",
  "quantitative", None, "math", MATH,
  "21 * log2(64); ceil(256 / 6).",
  "126 bits; 43 characters")

C("id",
  [R(I + "sec09_part8_compare.tex", 118), R(I + "sec09_part8_compare.tex", 122), R(I + "sec09_part8_compare.tex", 123)],
  "Summary table: Total bits 128/128/128/160/64/64/126/328; Bytes 16/16/16/20/8/8/~16/41; B64 / encoded len 22/22/22/27/11/13/21/55 (UUIDv4, UUIDv7, ULID, KSUID, Snowflake, TSID, NanoID, OstrakonID).",
  "quantitative", None, "code", ALL4,
  "Encode random byte strings of 16, 20, 8 and 41 bytes with the standard library's unpadded Base64URL and assert lengths 22, 27, 11, 55; Crockford-encode 64 bits (13 chars); assert NanoID default length 21. Note the NanoID 'Bytes ~16' cell: 126 bits is 15.75 bytes of entropy but the ASCII form is 21 bytes.",
  "lengths as tabulated")

C("id",
  [R(I + "sec02_part1_why.tex", 44)],
  "OstrakonID's distinguishing properties are the 256-bit random field --- the widest of the formats compared here --- and the dual-variant design.",
  "comparative", None, "math", MATH,
  "Take the random-bit row of the comparison table (122, 74, 80, 128, 0, 22, 126) and confirm 256 exceeds every entry.",
  "256 > 128 (widest)")

C("id",
  [R(I + "sec09_part8_compare.tex", 15), R(I + "sec09_part8_compare.tex", 65), R(I + "sec09_part8_compare.tex", 67),
   R(I + "sec09_part8_compare.tex", 73), R(I + "sec09_part8_compare.tex", 83), R(I + "sec09_part8_compare.tex", 91),
   R(I + "sec09_part8_compare.tex", 99), R(I + "sec09_part8_compare.tex", 107)],
  "'X wins when' verdicts, e.g. 'OstrakonID's design is essentially ULID with more entropy and a distributed-systems variant; if you like ULID, OstrakonID is the natural upgrade path.' / 'For these cases, UUIDv7 is well-designed and OstrakonID is overkill.' / 'For purely intra-database identifiers in a coordinated cluster, Snowflake's compactness is unbeatable.'",
  "opinion", None, "none", NONE,
  "Positioning; each verdict reduces to the measurable rows above (size, random bits, sortedness, HLC).",
  "n/a",
  "Replace with the per-property table (bytes, random bits, consecutive sortedness, logical clock) whose cells are measured by the claims above; keep the 'use something else' guidance of sec05_part4_when.")

C("id",
  [R(I + "sec09_part8_compare.tex", 65)],
  "Standards compliance matters (UUIDv7 is an RFC, OstrakonID is not yet) ... Proposed.",
  "opinion", None, "none", NONE,
  "No standardization effort for OstrakonID exists; 'not yet' / 'Proposed' implies one.",
  "n/a",
  "UUIDv7 is an IETF RFC; OstrakonID is a project specification with no standardization effort.")

C("id",
  [R(I + "sec11_part10_migration.tex", 19), R(I + "sec11_part10_migration.tex", 36)],
  "The OstrakonID's random tail must always be fresh from the CSPRNG --- deriving it from the old identifier preserves only the old identifier's entropy (e.g., 122 bits for UUIDv4), not 256. ... (and makes the new ID computable by anyone who knows the old one).",
  "security-property", None, "math", MATH,
  "Information-theoretic: H(f(X)) <= H(X) = 122 bits for any deterministic f; show with a toy f (SHAKE-256 of the UUID) that the tail is recomputable from the old ID.",
  "derived tail entropy <= 122 bits; recomputable")

C("id",
  [R(I + "sec11_part10_migration.tex", 21)],
  "The random tail is fresh per row, so backfilled OstrakonIDs are guaranteed unique even when synthesized timestamps collide.",
  "quantitative", None, "math", MATH,
  "Birthday bound for n = 10^12 backfilled rows all sharing one timestamp and counter: n^2/2^257.",
  "~4.3e-54",
  "With a fresh 256-bit tail per row, 10^12 backfilled IDs sharing one timestamp collide with probability below 10^-53.")

C("id",
  [R(I + "sec11_part10_migration.tex", 23), R(I + "sec11_part10_migration.tex", 40)],
  "Update read paths to accept either the old identifier or the OstrakonID (length and format disambiguate). ... Accept both encodings on input.",
  "interop", None, "code", ALL4,
  "Feed the OstrakonID text decoders a UUID (36 chars, 32 hex, 22 Base64URL), a ULID (26), a KSUID (27) and a Snowflake decimal; all must be rejected; 55-char Base64URL and 66-char Crockford OstrakonIDs accepted.",
  "foreign formats rejected; both OstrakonID encodings accepted")

C("id",
  [R(I + "sec11_part10_migration.tex", 39), R(U + "sec03_shared_namespace.tex", 32), R(U + "sec03_shared_namespace.tex", 37)],
  "OstrakonID decoders accept 0x01 and 0x02 only. Bytes 0x03 (OstrakonHash), 0x04 (OstrakonSeal), and every reserved-future byte produce UnknownVariant / OSTRAKON_ID_E_UNKNOWN_VARIANT. ... the Base64URL and Crockford text decoders MUST validate the variant byte at decode time.",
  "security-property", None, "code", ALL4,
  "Sweep byte 6 over all 256 values in an otherwise valid ID at the binary, Base64URL and Crockford decode surfaces.",
  "only 0x01/0x02 accepted; 254 values UNKNOWN_VARIANT at all three surfaces")

C("id",
  [R(I + "sec12_part11_ai.tex", 14), R(I + "sec12_part11_ai.tex", 15), R(I + "sec12_part11_ai.tex", 16),
   R(I + "sec12_part11_ai.tex", 17)],
  "A frontier model training run in late 2026 has the following operational characteristics: Training cluster size: 100,000 to 1,000,000 GPUs ... Identifier production rate: 10^9 to 10^12 identifiers per training run ... at least 3--5 data centers ... retained for at least 10 years.",
  "opinion", "E21/pq-claims-2", "none", NONE,
  "Uncited scale narrative (retracted with the chapter).",
  "retracted",
  "Drop; state workloads as parameters (rate, duration) and let collision.py compute the figures.")

C("id",
  [R(I + "sec12_part11_ai.tex", 28), R(I + "sec12_part11_ai.tex", 34)],
  "E[collisions] = M * k(k-1)/(2 * 2^b), P(>=1) = 1 - e^(-E[collisions]). Applying the whole-run birthday bound N^2/2^(b+1) to a time-prefixed format ... ignores the timestamp and overstates the risk by many orders of magnitude.",
  "quantitative", None, "math", MATH,
  "For the 5e11-ID six-month run, compute both the bucketed E and the whole-run N^2/2^(b+1) for b = 74 and report the ratio; additionally Monte-Carlo the bucketed model with b = 16 to validate the formula.",
  "whole-run / bucketed ratio ~ 1.6e10 (= M) for UUIDv7; Monte-Carlo matches formula")

C("id",
  [R(I + "sec12_part11_ai.tex", 36), R(I + "sec12_part11_ai.tex", 44), R(I + "sec12_part11_ai.tex", 45),
   R(I + "sec12_part11_ai.tex", 46), R(I + "sec12_part11_ai.tex", 51), R(I + "sec07_part6_security.tex", 68)],
  "A 6-month run producing 5 x 10^11 identifiers (~3.2 x 10^4 IDs/s, ~32 IDs per millisecond): UUIDv7 4.1 x 10^-10; ULID 6.4 x 10^-12; OstrakonID 6.7 x 10^-65. ... (An earlier revision stated a 33% probability, 'one in three frontier training runs'; that figure was wrong by about nine orders of magnitude and is withdrawn.)",
  "quantitative", "E6/pq-claims-2", "math", MATH,
  "Bucketed E and P for N = 5e11 over 182.5 days (state the day count used), b = 74, 80, 256.",
  "UUIDv7 4.1e-10; ULID 6.4e-12; OstrakonID 6.7e-65")

C("id",
  [R(I + "sec12_part11_ai.tex", 53), R(I + "sec12_part11_ai.tex", 61), R(I + "sec12_part11_ai.tex", 62),
   R(I + "sec12_part11_ai.tex", 63), R(I + "sec12_part11_ai.tex", 64)],
  "A sustained 10^9 IDs/s for 180 days (~1.6 x 10^16 identifiers, 10^6 per millisecond): UUIDv7 E 4.1 x 10^-1, P 3.4 x 10^-1; ULID 6.4 x 10^-3; UUIDv4 2.3 x 10^-5; OstrakonID 6.7 x 10^-56.",
  "quantitative", None, "math", MATH,
  "Bucketed E for b = 74, 80, 256 with M = 180 days of ms, k = 10^6; whole-stream N^2/2^123 for UUIDv4; P = 1 - exp(-E).",
  "as tabulated")

C("id",
  [R(I + "sec12_part11_ai.tex", 75)],
  "A consumer that assumes UUIDv7s are sortable will be wrong roughly half the time within a millisecond on a Method-2 generator. At 10^9 IDs/sec across the cluster, hundreds of millions of pairs of IDs share a millisecond per second, and roughly half of them are out of order by spec.",
  "comparative", "E21/pq-claims-2", "code", ALL4,
  "Implement a spec-minimal UUIDv7 generator with random rand_a/rand_b (no section 6.2 method) and an RFC Method 2 (monotonic random) generator; with a frozen millisecond, generate 10^6 each and measure consecutive sortedness.",
  "no-method ~0.5; RFC Method 2 1.0 (so the attribution to Method 2 is wrong)",
  "A UUIDv7 generator that uses none of RFC 9562's section 6.2 methods orders IDs within a millisecond about half the time.")

C("id",
  [R(I + "sec12_part11_ai.tex", 89), R(I + "sec12_part11_ai.tex", 97), R(I + "sec12_part11_ai.tex", 98),
   R(I + "sec12_part11_ai.tex", 99), R(I + "sec12_part11_ai.tex", 100)],
  "At 10^12 identifiers stored once, the difference is 25 TB ((41-16) x 10^12 bytes). A typical training run stores identifiers in roughly three places ..., so OstrakonID adds roughly 75 TB. Table: 10^10 -> 250 GB; 10^11 -> 2.5 TB; 10^12 -> 25 TB; 10^13 -> 250 TB.",
  "quantitative", "E21/pq-claims-2", "math", MATH,
  "(41 - 16) * n bytes for n = 10^10..10^13 (decimal units); x3 for the 10^12 case.",
  "250 GB, 2.5 TB, 25 TB, 250 TB; 75 TB")

C("id",
  [R(I + "sec12_part11_ai.tex", 105)],
  "For a moderate scenario (frontier pretraining run plus its inference deployment over a year), the storage delta is approximately 390 PB extra over the model lifetime, costing roughly $7.8M/yr at typical archival storage prices. Compared to total training infrastructure costs (typically $100M--$1B for frontier runs), this is a rounding error.",
  "quantitative", "E21/pq-claims-2", "math", MATH,
  "Recompute from the table above: 10^12 + 10^13 IDs x 25 B x 3 copies = 0.8 PB; find the ID count that 390 PB would need.",
  "390 PB (claim); table implies < 1 PB",
  "Drop. At 25 extra bytes per ID, 10^13 IDs stored three times add 0.75 PB.")

C("id",
  [R(I + "sec12_part11_ai.tex", 109)],
  "OstrakonID generation runs at 2.3M ops/sec single-threaded in C and 4.6M ops/sec in Go. A million-node cluster generating 10^9 IDs/sec cluster-wide is producing 1,000 IDs/sec per node on average ... At 4.6M ops/sec/thread the cluster needs ~217 threads for raw generation; ... roughly 640 threads cluster-wide, or about 0.06% of a million-node cluster's CPU.",
  "quantitative", "E21/pq-claims-2", "code", ALL4,
  "Measure CPU time per Standard generate() (10^6 calls, median of 5) in each language; report Go/Rust/Java throughput per CPU-second and the Go:Rust:Java ratios against the current captures in ostrakon-id/benchmarks/*.txt (tolerance 2x). Recompute 10^9/4.6e6 and 640/10^6 (note: assumes one core per node).",
  "Go ~4.6 M/s per CPU-second (claim); 217 threads; 0.064%",
  "Generating 10^9 IDs/s needs about 1e9 / (measured per-thread rate) threads; see ostrakon-id/benchmarks for the per-language rate.")

C("id",
  [R(I + "sec12_part11_ai.tex", 114)],
  "The EU AI Act, NIST AI RMF, and various national frameworks are converging on requirements that AI training and inference systems maintain auditable logs of what data was used, what decisions were made, and when.",
  "standard-fact", None, "citation", NONE,
  "Check the record-keeping articles of Regulation (EU) 2024/1689 (Art. 12) and NIST AI 100-1.",
  "as stated",
  "Drop from an identifier paper; OstrakonID provides no audit property (see the 'identifiers are not evidence' claim).")

C("id",
  [R(I + "sec12_part11_ai.tex", 122), R(I + "sec12_part11_ai.tex", 124)],
  "The Common Crawl from 2014 is still in active use for some research; ... model weights and training-data lineage records may need to be retrieved for litigation or regulatory review through 2050 and beyond. ... GDPR and CCPA additionally require that identifiers used in personal-data records support deletion ... OstrakonID supports this trivially.",
  "opinion", "E21/pq-claims-2", "none", NONE,
  "Narrative.",
  "n/a",
  "Drop.")

C("id",
  [R(I + "sec12_part11_ai.tex", 128), R(I + "sec01_tldr_summary.tex", 16), R(I + "sec01_tldr_summary.tex", 7)],
  "For the regime emerging in frontier-AI training and inference, OstrakonID combines ... Snowflake fails on coordination requirements. The cost of OstrakonID --- storage and CPU overhead well under 1% of total infrastructure cost --- is trivial compared to the cost of the failure modes the existing formats accept. / designed to be useful for the next thirty years of distributed systems.",
  "opinion", "E21/pq-claims-2", "none", NONE,
  "Retracted narrative.",
  "retracted",
  "Use the current TL;DR callout: 'Most systems should use UUIDv7 ... Reach for OstrakonID only when you need one of its specific properties.'")

C("id",
  [M(I + "sec01_tldr_summary.tex", 16)],
  "UUIDv7 is standardized, 16 bytes, time-sortable and supported by every major database and language.",
  "standard-fact", None, "citation", NONE,
  "Check native UUIDv7 support per major database and standard library at the date of publication (e.g. PostgreSQL 18 yes; Go standard library?).",
  "supported everywhere (claim)",
  "UUIDv7 is standardized (RFC 9562), 16 bytes and time-sortable, and stored by any database with a UUID or 16-byte binary column; native generators exist in a growing set of databases and standard libraries.")

# ============================================================================ OstrakonHash
C("hash",
  [R(U + "sec02_three_projects.tex", 24), R(U + "sec01_tldr.tex", 8), M(H + "sec01_tldr.tex", 4), M(H + "sec01_tldr.tex", 8),
   R(U + "sec09_appendices.tex", 13), R(U + "sec09_appendices.tex", 14), R(H + "sec10_monorepo.tex", 15),
   R(H + "sec09_comparison.tex", 46)],
  "OstrakonHash is a 73-byte content identifier. Layout: TS(6) || VARIANT(1) || COUNTER(2) || TAIL(64), big-endian. The 64-byte tail is SHAKE-256(content, 64 bytes).",
  "quantitative", None, "code", ALL4,
  "Hash 1,000 random contents (0 B to 64 KiB, including empty) per port; assert length 73, byte 6 = 0x03, bytes 9-72 equal SHAKE-256(content, 64) from an independent source (Python hashlib, Go golang.org/x/crypto/sha3, Rust sha3, Java: compare against Python-produced hash_only.json); replay hash_only.json.",
  "73 bytes; tail == SHAKE-256(content, 64)")

C("hash",
  [M(H + "sec01_tldr.tex", 18), R(U + "sec02_three_projects.tex", 26), R(U + "sec09_appendices.tex", 18),
   R(H + "sec09_comparison.tex", 59)],
  "73 bytes encode to 98 characters of canonical Base64URL (no padding) or 117 characters of Crockford Base32. Both encodings round-trip to identical 73-byte binary.",
  "quantitative", None, "code", ALL4,
  "For 10^4 generated hashes and every encode/decode vector: lengths 98 and 117, decode(encode(x)) == x.",
  "98 and 117 characters; exact round trip")

C("hash",
  [R(U + "sec03_shared_namespace.tex", 69)],
  "OstrakonHash (73 bytes = 584 bits): the 98-character Base64URL form ends with 2 bits of value plus 4 zero pad bits (the final character's low 4 bits MUST be zero, so it is always one of A/Q/g/w), and the 117-character Crockford form ends with 4 bits of value plus 1 zero pad bit (the final character's low bit MUST be zero).",
  "security-property", None, "code", ALL4,
  "For 1,000 valid encodings, substitute every final character whose pad bits are non-zero (15 per Base64URL string, 1 per Crockford string) and assert rejection; collect the set of final Base64URL characters over 10^4 valid hashes.",
  "all non-zero pads rejected; final Base64URL char in {A,Q,g,w}")

C("hash",
  [M(H + "sec01_tldr.tex", 18)],
  "The Crockford form preserves case-insensitive transcription and accepts the standard I/L -> 1 and O -> 0 confusable foldings on decode; encode emits the canonical alphabet only.",
  "interop", None, "code", ALL4,
  "As for OstrakonID: lowercase and alias-substituted strings decode to the same 73 bytes; encode output only uses the canonical alphabet.",
  "aliases accepted; encode canonical")

C("hash",
  [M(H + "sec01_tldr.tex", 4), M(H + "sec01_tldr.tex", 18), R(H + "sec01b_why.tex", 8), R(H + "sec09_comparison.tex", 57),
   R(H + "sec09_comparison.tex", 59)],
  "OstrakonHash is a 73-byte, lexicographically-sortable content identifier ... binary sort and Crockford ASCII sort both reflect generation time ... sortable by generation time, traceable to a single generator's counter sequence.",
  "quantitative", None, "code", ALL4,
  "One generator hashes 10^5 contents across >= 100 ms; assert binary order and Crockford string order equal generation order, the counter increments within a millisecond and resets/continues per spec across milliseconds.",
  "100% generation order; counter sequence visible")

C("hash",
  [M(H + "sec01_tldr.tex", 20), M(H + "sec01_tldr.tex", 24), R(U + "sec02_three_projects.tex", 26), R(H + "sec01b_why.tex", 6),
   R(H + "sec10_monorepo.tex", 79), R(U + "sec04_canonical_patterns.tex", 16), R(U + "sec07_threat_model_overview.tex", 32)],
  "Identity is the tail: two OstrakonHashes name the same content iff their 64-byte tails are equal, and only the tail may be used to deduplicate. ... Two callers hashing the same content produce identifiers that share the 64-byte tail and differ only in the 9-byte header. ... Deduplicate with same_content(a, b), never with whole-value equality.",
  "security-property", "E13/pq-claims-10", "code", ALL4,
  "Hash the same content in two generators at different (test-clock) times and in two languages; assert tails equal, headers differ, whole values differ, and the port's same-content check (Python same_content; the equivalent in Go/Rust/Java, or tail comparison) returns true; hash different content and assert false. (Corrected form of ERRATA #13.)",
  "tails equal, headers differ; same_content true only for equal content")

C("hash",
  [M(H + "sec01_tldr.tex", 20), R(H + "sec09_comparison.tex", 14), R(H + "sec09_comparison.tex", 15),
   R(H + "sec09_comparison.tex", 16), R(H + "sec09_comparison.tex", 17), R(H + "sec09_comparison.tex", 18),
   R(H + "sec09_comparison.tex", 20), R(H + "sec09_comparison.tex", 22), R(U + "sec02_three_projects.tex", 24)],
  "the tail is SHAKE-256 with 512-bit output, for which FIPS 202 claims 256-bit collision and 256-bit preimage and second-preimage strength (the 512-bit sponge capacity caps the preimage-class claim; SHA3-512 would claim 512 bits there). Table: SHA-256 128/256; SHA3-512 256/512; SHAKE-256 min(d/2,256)/min(d,256); BLAKE3 128/256; BLAKE2b-512 256/512; Git SHA-256 128/256; OstrakonHash v1 256/256.",
  "standard-fact", None, "citation", NONE,
  "FIPS 202 Table 4 (SHA3-512, SHAKE256 with d = 512), FIPS 180-4 / NIST SP 800-107 for SHA-256, RFC 7693 for BLAKE2b, the BLAKE3 paper. Optionally assert output sizes with stdlib digests (sha256 32 B, sha3_512 64 B, blake2b 64 B).",
  "as tabulated",
  None)

C("hash",
  [R(U + "sec01_tldr.tex", 8), R(U + "sec02_three_projects.tex", 24), R(U + "sec07_threat_model_overview.tex", 17),
   R(U + "sec09_appendices.tex", 16)],
  "2^256 classical collision, ~2^170 BHT quantum collision. ... 2^256 Grover second-preimage. ... The 512-bit SHAKE-256 tail retains 256-bit Grover second-preimage and ~170-bit BHT collision.",
  "security-property", "E12/seed_hash-1", "math", MATH,
  "Recompute 512/3 (BHT query count exponent) and 512/2 (Grover); then state that the retraction stands: the figures mix cost models (BHT ignores memory) and are estimates, not bounds.",
  "2^170.7 BHT queries, 2^256 Grover queries; retracted as security claims",
  "Generic quantum collision search on a 512-bit output needs at least ~2^170 queries in the BHT model, which ignores memory cost; this is an estimate under one cost model, not a bound and not a post-quantum property.")

C("hash",
  [R(H + "sec01b_why.tex", 6)],
  "with the birthday estimate P ~ n^2/2^(b+1), even 10^18 distinct contents give a collision probability of about 4 x 10^-119.",
  "quantitative", None, "math", MATH,
  "Exact (10^18)^2 / 2^513.",
  "3.7e-119")

C("hash",
  [R(H + "sec01b_why.tex", 6), R(H + "sec09_comparison.tex", 56), M(H + "sec01_tldr.tex", 20)],
  "The 512-bit tail width is classical safety margin, not a post-quantum property. ... The 256-bit collision claim of SHAKE-256 at 512-bit output doubles the exponent of what SHA-256-based formats (Git, Docker, IPFS-default) claim (128 bits). ... the preimage-class claim stays at 256 bits, the same as SHA-256's preimage claim.",
  "comparative", None, "math", MATH,
  "Generic birthday exponents: 512/2 = 256 vs 256/2 = 128; preimage min(512, 256) = 256 vs 256.",
  "256 = 2 x 128; preimage 256 = 256")

C("hash",
  [R(H + "sec09_comparison.tex", 27)],
  "None of these hashes has a quantum-specific weakness, and a 256-bit hash's collision resistance is NIST's reference for post-quantum security Category 2; the table compares classical margin, not post-quantum readiness.",
  "standard-fact", None, "citation", NONE,
  "NIST PQC Call for Proposals (2016), section 4.A.5: Category 2 = collision search on a 256-bit hash (SHA-256/SHA3-256).",
  "Category 2 = SHA-256 collision",
  None)

C("hash",
  [R(H + "sec09_comparison.tex", 19), R(H + "sec09_comparison.tex", 39), R(H + "sec09_comparison.tex", 40),
   R(H + "sec09_comparison.tex", 41), R(H + "sec09_comparison.tex", 42), R(H + "sec09_comparison.tex", 43),
   R(H + "sec09_comparison.tex", 44), R(H + "sec09_comparison.tex", 45)],
  "Git SHA-1 160 broken (practical collisions since 2017); Git commit hash (SHA-256) 32 bytes; IPFS CID (default) 36 bytes, SHA-256 + codec + version; Docker image digest 32; Subresource Integrity (SHA-512) 64 bytes, Inline data-URI; ULID 16 bytes; OstrakonID 41 bytes.",
  "standard-fact", None, "citation", NONE,
  "SHAttered (2017); Git hash-function-transition doc; CIDv1 spec (version 0x01 + codec varint + multihash 0x12 0x20 + 32 = 36 bytes for dag-pb/raw); OCI image spec; W3C SRI (an 'integrity' attribute value, base64 of the digest).",
  "as tabulated",
  "SRI carries a base64 SHA-512 digest in an HTML 'integrity' attribute (64 raw bytes), not a data URI; other rows as tabulated.")

C("hash",
  [R(H + "sec09_comparison.tex", 57), M(H + "sec01_tldr.tex", 20)],
  "Provenance built in. The 9-byte header carries enough metadata to make an OstrakonHash sortable by generation time, traceable to a single generator's counter sequence, and decode-rejectable from cross-project siblings. Bare hash digests carry none of this. The header is an unauthenticated receipt, not evidence.",
  "security-property", None, "code", ALL4,
  "Build a 73-byte value by hand with an arbitrary back-dated timestamp and counter over a real tail; assert every decode surface accepts it (header unauthenticated) and verify(raw, content) is still true.",
  "forged header accepted; verify true")

C("hash",
  [R(U + "sec03_shared_namespace.tex", 33), R(U + "sec03_shared_namespace.tex", 37), R(H + "sec10_monorepo.tex", 21)],
  "OstrakonHash decoders accept 0x03 only. Bytes 0x01, 0x02, 0x04, and reserved-future bytes produce OSTRAKON_HASH_E_UNKNOWN_VAR.",
  "security-property", None, "code", ALL4,
  "Sweep byte 6 over 256 values at the binary, Base64URL and Crockford decode surfaces.",
  "only 0x03 accepted")

C("hash",
  [R(H + "sec09_comparison.tex", 58), R(U + "sec01_tldr.tex", 12), R(U + "sec09_appendices.tex", 119)],
  "One primitive across the monorepo. The same SHAKE-256 implementation that produces OstrakonHash tails is reused inside OstrakonSeal's HKDF schedule; two primitives audited, one used everywhere. / one Keccak/SHAKE-256 implementation under common/.",
  "standard-fact", "E14/seed_hash-3", "none", NONE,
  "Retracted: no audit exists; Python, Go and Rust use their own pinned SHAKE-256 sources; HKDF-SHA3-256 uses SHA3-256, not SHAKE-256.",
  "retracted",
  "The C, C++ and Java ports share one Keccak-f[1600] permutation under common/ (THASH-00017); Python, Go and Rust use their pinned SHAKE-256 sources. None has been externally audited.")

C("hash",
  [R(H + "sec09_comparison.tex", 59)],
  "The same 73 bytes in bare hex --- the default presentation for SHA-512-class digests in most ecosystems --- would be 146 characters; the Base64URL form is ~33% shorter and the Crockford form ~20% shorter, and the Crockford form sorts by generation time.",
  "quantitative", None, "math", MATH,
  "1 - 98/146 and 1 - 117/146.",
  "32.9% and 19.9%")

C("hash",
  [R(H + "sec09_comparison.tex", 66), R(U + "sec04_canonical_patterns.tex", 58)],
  "The protocol expects 32 bytes; OstrakonHash emits 73. Use hash_only(content) (64-byte tail only) and drop the provenance.",
  "interop", None, "code", ALL4,
  "Assert hash_only(x) is 64 bytes, equals SHAKE-256(x, 64), and equals bytes 9-72 of the full value for the same content.",
  "64 bytes; equal to the tail")

C("hash",
  [R(H + "sec09_comparison.tex", 67)],
  "Its tail does have a fixed multihash form, 0x19 0x40 || TAIL, for interoperating with multihash and CID systems.",
  "interop", None, "code", ["rust", "go", "python"],
  "Where the port exposes the multihash form, assert it is [0x19, 0x40] || tail (66 bytes); check in the multiformats multicodec table that 0x19 is shake-256 and that 0x40 is the one-byte varint 64. (Java has no multihash API.)",
  "0x19 0x40 || 64-byte tail")

C("hash",
  [R(H + "sec09_comparison.tex", 68), R(H + "sec10_monorepo.tex", 80), R(U + "sec04_canonical_patterns.tex", 118),
   R(H + "sec02_threat_model.tex", 18)],
  "OstrakonHash reveals the content to anyone who can guess it. ... OstrakonHash has no work factor and no salt; it is a fast keyless hash. ... for low-entropy content, an attacker who can guess the input can verify it by recomputing the tail.",
  "security-property", None, "code", ALL4,
  "Hash a 4-digit PIN; recover it by recomputing the tail for all 10^4 candidates; assert the same content hashed in two processes yields the same tail (no salt).",
  "PIN recovered; tails identical across processes")

C("hash",
  [R(U + "sec02_three_projects.tex", 26), M(H + "sec01_tldr.tex", 26), R(U + "sec07_threat_model_overview.tex", 23),
   R(H + "sec09_comparison.tex", 65)],
  "OstrakonHash is keyless; it provides no authentication, no confidentiality, and no producer non-repudiation.",
  "security-property", None, "code", ALL4,
  "Show that any party computes a valid OstrakonHash for any chosen content with no secret input (the API takes none) and that verify() accepts it.",
  "anyone can produce valid hashes; no key parameter")

C("hash",
  [R(H + "sec09_comparison.tex", 29), R(H + "sec09_comparison.tex", 4)],
  "The right way to think about OstrakonHash is 'IPFS CIDv1 if CIDv1 had committed to one hash and one provenance shape and skipped the multihash codec table.' ... a hash strong enough to outlive deployments.",
  "opinion", None, "none", NONE,
  "Analogy.",
  "n/a",
  "OstrakonHash fixes one hash (SHAKE-256, 64-byte output) and one 9-byte unauthenticated header; it has no codec table.")

# ============================================================================ OstrakonSeal
C("seal",
  [R(U + "sec02_three_projects.tex", 32), R(U + "sec09_appendices.tex", 13), R(U + "sec09_appendices.tex", 14),
   R(U + "sec04_canonical_patterns.tex", 119), R(S + "sec13_comparison.tex", 27)],
  "OstrakonSeal is a 16-byte-header variable-body encryption envelope. Header layout: TS(6) || VARIANT(1) || SUITE(1) || COUNTER(2) || KEM_CT_LEN(2) || AD_LEN(4); body: KEM_CT || AD || NONCE(12) || AEAD_CT || AEAD_TAG(16) || COMMIT(32).",
  "quantitative", None, "code", ALL4,
  "Encrypt plaintexts of 0, 1 and 1024 bytes with AD of 0, 41 and 65,536 bytes under each suite the port supports; parse the header; assert total = 16 + KEM_CT_LEN + AD_LEN + 12 + |pt| + 16 + 32, KEM_CT_LEN = 1568 (0x01/0x02) or 1600 (0x06), byte 6 = 0x04.",
  "fixed overhead 1644 B + AD (+32 B for 0x06)")

C("seal",
  [R(U + "sec02_three_projects.tex", 36), R(U + "sec02_three_projects.tex", 37), R(U + "sec02_three_projects.tex", 38),
   R(U + "sec09_appendices.tex", 55), R(U + "sec09_appendices.tex", 56), R(U + "sec09_appendices.tex", 57),
   R(U + "sec01_tldr.tex", 9), M(S + "sec01_tldr.tex", 9), M(S + "sec01_tldr.tex", 10), M(S + "sec01_tldr.tex", 11)],
  "0x01 (mandatory, pure PQ): ML-KEM-1024 + AES-256-GCM + 32-byte UtC commitment tag + HKDF-SHA3-256. 0x02 (optional, pure PQ): ML-KEM-1024 + ChaCha20-Poly1305 + UtC + HKDF-SHA3-256. 0x06 (optional, hybrid): X25519 + ML-KEM-1024 + AES-256-GCM + UtC + HKDF-SHA3-256.",
  "interop", None, "code", ALL4,
  "Independent re-derivation: for each decrypt.json record, decapsulate KEM_CT with the language's pinned ML-KEM-1024 (not the port), derive K_aead/NONCE/K_commit with a stdlib HKDF-SHA3-256 using the spec labels, open AEAD_CT with the stdlib AES-256-GCM or ChaCha20-Poly1305, and compare to the vector plaintext. Hybrid (0x06) in Rust, Go, Python only; Java covers 0x01/0x02.",
  "plaintext reproduced from primitives alone")

C("seal",
  [R(U + "sec09_appendices.tex", 58), R(U + "sec08_roadmap.tex", 38), M(S + "sec01_tldr.tex", 22)],
  "0x00, 0x03--0x05, 0x07--0xFF: Reserved-future, MUST reject. ... Suite 0x07 (HQC contingency) is reserved on the registry but not allocated; v1.x decoders MUST reject it. ... No agility within a suite, no negotiation, no downgrade.",
  "security-property", None, "code", ALL4,
  "Sweep byte 7 of a valid envelope over 256 values; assert UNKNOWN_SUITE for every unassigned byte (Java also for 0x06), and that no suite byte other than the envelope's own decrypts.",
  "only 0x01, 0x02, 0x06 (Java: 0x01, 0x02) accepted")

C("seal",
  [R(U + "sec03_shared_namespace.tex", 34)],
  "OstrakonSeal decoders accept 0x04 only. Bytes 0x01, 0x02, 0x03, and reserved-future bytes produce UnknownVariant / OSTRAKON_SEAL_E_UNKNOWN_VARIANT.",
  "security-property", None, "code", ALL4,
  "Sweep byte 6 of a valid envelope over 256 values through decrypt and peek_header.",
  "only 0x04 accepted (0x06, the v2 draft byte, rejected by v1)")

C("seal",
  [R(S + "sec05b_hybrid.tex", 44), R(S + "sec13_comparison.tex", 98)],
  "One additional X25519 keygen plus one X25519 ECDH per envelope on encrypt; one X25519 ECDH per envelope on decrypt. On Apple M4 Max with the Go stdlib crypto/ecdh, the per-envelope amortized cost is approximately 50 us on top of the ML-KEM-1024 baseline. KEM_CT grows by 32 bytes per envelope. ... Hybrid encrypt is roughly 2x slower than the AES-only path ...; hybrid decrypt adds only one DH.",
  "comparative", None, "code", TIER1_SEAL,
  "KEM_CT_LEN 1600 vs 1568. Measure CPU time of 2,000 encrypt and decrypt calls (1 KiB) for suites 0x01 and 0x06; report encrypt ratio 0x06/0x01 and decrypt ratio. Pass for Go and Rust if encrypt ratio in [1.5, 2.6] and decrypt ratio in [1.0, 1.6]; Python report only (table shows 1.12). Express the 50 us as (t_0x06 - t_0x01) / t_0x01 rather than an absolute time.",
  "+32 B; encrypt ~2x, decrypt ~1.2-1.5x")

C("seal",
  [R(S + "sec13_comparison.tex", 86), R(S + "sec13_comparison.tex", 88), R(S + "sec13_comparison.tex", 90),
   R(S + "sec13_comparison.tex", 92), R(S + "sec13_comparison.tex", 98)],
  "Reference benchmarks (Apple M4 Max, ops/sec, v1.3): keygen 398 / 24,921 / 24,666 / 11,530; encrypt 1 KiB 342 / 20,966 / 20,788 / 9,372; decrypt 1 KiB 259 / 8,689 / 20,232 / 17,686; encrypt 1 MiB 232 / 447 / 685 / 131 (Python / C / Go / Rust). ... Go's OstrakonSeal port is the fastest.",
  "comparative", None, "code", TIER1_SEAL,
  "Measure CPU time per op for the same operations in Python, Go, Rust (suite 0x01) and compare the cross-language ratios, not absolute rates: Go/Rust encrypt-1KiB (claim 2.2), Rust/Go decrypt-1KiB (0.87), Go/Python encrypt-1KiB (61); tolerance x/2..2x. Note the table itself has C ahead of Go on keygen and encrypt 1 KiB.",
  "ratios as tabulated",
  "Per-operation CPU-time ratios between the ports (measured by the bench harness on a named host) replace the ops/s table; 'fastest' only per operation.")

C("seal",
  [R(S + "sec13_comparison.tex", 98), R(U + "sec08_roadmap.tex", 37)],
  "Rust's 1 MiB throughput is regressed because aes-gcm 0.10 does not enable ARMv8 AES intrinsics on stable Rust without a nightly target_feature cfg; ... expected to recover to C-class throughput once aes-gcm 0.11 ships.",
  "comparative", None, "code", ["rust", "go"],
  "aes-gcm is now pinned at 0.11: measure CPU time for encrypt and decrypt of 1 MiB (suite 0x01, 200 iterations) in Rust and Go on x86-64 and, if available, arm64. Pass if Rust/Go throughput ratio >= 0.5.",
  "Rust 1 MiB recovered (ratio >= 0.5 of Go)",
  "Report the measured Rust 1 MiB throughput with aes-gcm 0.11 instead of the forecast.")

C("seal",
  [R(S + "sec13_comparison.tex", 98)],
  "C trails Go on decrypt 1 KiB because the OpenSSL EVP_KEM Decaps path performs an additional dispatch step.",
  "opinion", None, "none", NONE,
  "Unprofiled causal explanation, C port only (not in the tester languages).",
  "n/a",
  "Drop, or replace with a profile of the C decrypt path.")

C("seal",
  [R(U + "sec02_three_projects.tex", 38), R(S + "sec13_comparison.tex", 20), M(S + "sec01_tldr.tex", 11)],
  "uses an X-Wing--style SHAKE-256 combiner over both shared secrets ... X25519 + ML-KEM-1024 (own combiner, not X-Wing).",
  "interop", None, "code", TIER1_SEAL,
  "For every hybrid_*.json record, recompute K_session = SHAKE-256('pqcrypt v1 hybrid combiner' framing per the whitepaper section 5b, ss_mlkem || x_ss || ml_kem_ct || x_eph_pk) with an independent SHAKE-256 and the pinned ML-KEM-1024 / X25519, then decrypt; also confirm the recipient X25519 public key is not an input (differs from X-Wing, TSEAL-00086).",
  "byte-identical K_session and plaintext; recipient X25519 key not hashed")

C("seal",
  [R(U + "sec07_threat_model_overview.tex", 25), R(S + "sec02_threat_model.tex", 27)],
  "Suite 0x06 makes a hybrid promise (an attacker must break both ML-KEM-1024 and X25519 to recover the session key). ... (or, for suite 0x06, at least one of ML-KEM-1024 and X25519)",
  "security-property", None, "citation", NONE,
  "Check the combiner argument in the whitepaper section 5b against the X-Wing paper and Giacon-Heuer-Poettering KEM combiners; note that the 0x06 combiner omits the recipient X25519 public key (frozen legacy, TSEAL-00086 decision record).",
  "IND-CCA if either component is (claim)",
  "Suite 0x06 is designed so that recovering the session key requires breaking both ML-KEM-1024 and X25519; its combiner omits the recipient X25519 key, so it is frozen legacy and v2 profile 0x02 supersedes it.")

C("seal",
  [R(U + "sec02_three_projects.tex", 41), R(U + "sec07_threat_model_overview.tex", 25), M(S + "sec01_tldr.tex", 14),
   R(U + "sec08_roadmap.tex", 53)],
  "The wire byte at header offset 7 records which promise the envelope makes; a single envelope never makes both. ... Suite 0x06 ... is a separate suite-byte allocation, never an in-place modification of 0x01/0x02.",
  "security-property", None, "code", ALL4,
  "Take a valid 0x01 envelope and rewrite byte 7 to 0x02 and 0x06 (and a 0x06 envelope to 0x01): assert a structural or BadKey-class error or DecryptionError, never a successful decrypt; assert decrypt rejects a private key of another suite (suite/key mismatch).",
  "rewritten suite byte never decrypts")

C("seal",
  [R(U + "sec01_tldr.tex", 9), R(U + "sec07_threat_model_overview.tex", 18), R(S + "sec01b_why.tex", 8),
   M(S + "sec01_tldr.tex", 23), R(S + "sec13_comparison.tex", 27), R(S + "sec06_aead_commitment.tex", 6),
   R(U + "sec09_appendices.tex", 16)],
  "Every envelope carries a 32-byte UtC commitment tag (HMAC-SHA3-256) --- one envelope cannot open to two different plaintexts under two different keys. ... UtC closes multi-recipient key confusion.",
  "security-property", None, "code", ALL4,
  "(a) Recompute COMMIT with stdlib HMAC-SHA3-256 under K_commit (HKDF label 'pqcrypt v1 commit') over the spec's input for every decrypt.json record; (b) flip each COMMIT byte -> DecryptionError; (c) decrypt every envelope under an unrelated private key of the same suite -> DecryptionError; (d) replay commitment.json. A Len-Grubbs-Ristenpart style key-multi-collision is out of scope for this test.",
  "COMMIT recomputed exactly; all tamper cases DecryptionError")

C("seal",
  [M(S + "sec01_tldr.tex", 23)],
  "Its strength is 128-bit collision resistance (NIST category 2), below ML-KEM-1024's category 5.",
  "security-property", None, "citation", NONE,
  "256-bit HMAC-SHA3-256 output -> 128-bit generic collision; NIST PQC CfP categories (2 = SHA-256 collision, 5 = AES-256 key search); FIPS 203 assigns ML-KEM-1024 category 5.",
  "category 2 vs 5",
  None)

C("seal",
  [R(S + "sec06_aead_commitment.tex", 6)],
  "AES-256-GCM and ChaCha20-Poly1305 are confidentiality-and-integrity AEADs but not key-committing: an attacker with two different keys can produce a single ciphertext that decrypts correctly under both. ... Formats that bind the content key some other way (for example, age binds the file key with its header HMAC) are not exposed in the same way.",
  "standard-fact", None, "citation", NONE,
  "Grubbs-Lu-Ristenpart 2017, Albertini et al. 2020, Len-Grubbs-Ristenpart 2021 (partitioning oracles); age spec (C2SP age.md) header MAC.",
  "as stated",
  None)

C("seal",
  [M(S + "sec01_tldr.tex", 24)],
  "Deterministic AEAD nonce derived from a per-envelope-fresh session key. No CSPRNG dependency on the encrypt path beyond ML-KEM's internal Encaps randomness (and the X25519 ephemeral keygen in hybrid).",
  "security-property", None, "code", ALL4,
  "For each decrypt.json record, recompute NONCE = HKDF-Expand(PRK, nonce label, 12) from the decapsulated secret with a stdlib HKDF-SHA3-256 and compare with the envelope's NONCE bytes; where the port has a test-only encapsulation-randomness seam, replay the encrypt records and assert byte-identical envelopes (no other randomness consumed).",
  "nonce recomputed exactly; encrypt reproducible from Encaps randomness alone")

C("seal",
  [R(U + "sec07_threat_model_overview.tex", 42), M(S + "sec01_tldr.tex", 25), R(S + "sec13_comparison.tex", 27)],
  "Single DecryptionError for every authentication-class failure. No distinguishing oracle. Structural errors (truncation, unknown variant/suite, suite/key mismatch) are distinguishable safely.",
  "security-property", None, "code", ALL4,
  "Produce wrong key, flipped KEM_CT, AD mismatch, flipped NONCE, flipped AEAD_CT, flipped tag, flipped COMMIT; assert identical error type and identical message text for all; assert truncation, unknown variant, unknown suite and suite/key mismatch raise distinct structural classes.",
  "one auth error class; distinct structural classes")

C("seal",
  [R(U + "sec04_canonical_patterns.tex", 92), R(H + "sec10_monorepo.tex", 52), R(U + "sec09_appendices.tex", 19)],
  "OstrakonSeal envelopes are deterministic in their inputs (plaintext, recipient key, AD, sender randomness): two envelopes with the same input randomness are byte-identical ... With different sender randomness, two envelopes for the same plaintext differ. ... Hybrid 0x06: encryption draws fresh X25519 ephemerals from the OS CSPRNG.",
  "security-property", None, "code", ALL4,
  "Encrypt the same (pt, key, AD) twice with production randomness: envelopes differ (KEM_CT, NONCE, COMMIT all differ). Where a test-only randomness seam exists, fixed randomness reproduces the encrypt vector byte-identically. For 0x06 (Rust/Go/Python) the X25519 ephemeral differs between calls.",
  "fresh randomness -> distinct envelopes; fixed randomness -> identical")

C("seal",
  [R(U + "sec04_canonical_patterns.tex", 40), R(U + "sec04_canonical_patterns.tex", 42), R(U + "sec04_canonical_patterns.tex", 38)],
  "The AD is carried in cleartext on the wire, so it also reveals the OstrakonID (and its timestamp) to every observer. ... the AEAD AD field has a 64 KiB cap (OstrakonSeal AD_LEN <= 65,536). ... peek_ad returns the AD the sender chose.",
  "security-property", None, "code", ALL4,
  "Encrypt with AD = a generated OstrakonID; find the 41 AD bytes verbatim at offset 16 + KEM_CT_LEN; peek_ad (or equivalent) returns them without a key; AD of 65,536 bytes accepted, 65,537 rejected as a length error.",
  "AD in clear; cap 65,536 exactly")

C("seal",
  [R(U + "sec01b_why.tex", 25), R(S + "sec01b_why.tex", 8), M(S + "sec01_tldr.tex", 29), R(U + "sec07_threat_model_overview.tex", 48),
   R(U + "sec04_canonical_patterns.tex", 8)],
  "OstrakonSeal v1 has no forward secrecy (one compromised recipient key opens every envelope ever sealed to it) and no sender authentication (anyone holding the recipient's public key can produce a valid envelope). ... harvest-now, decrypt-later fails against what is sealed today --- conditionally: only while ML-KEM-1024 (Module-LWE) stays unbroken and the recipient's static private key is never exposed.",
  "security-property", "E16/pq-claims-4", "code", ALL4,
  "(a) A party holding only the public key seals an arbitrary plaintext and AD; the recipient decrypts it successfully (no sender authentication). (b) Seal 100 envelopes at different times, then use the one private key to open all of them (no forward secrecy). The HNDL condition itself is an argument, not tested. (Corrected form of ERRATA #16.)",
  "both non-properties demonstrated")

C("seal",
  [M(S + "sec01_tldr.tex", 27)],
  "One custody contract: the decapsulator. A KMS, HSM or local key opens suite 0x01/0x02 envelopes through one function, KEM ciphertext in, 32-byte secret out, with a distinct CUSTODY_FAILED error. A remote custodian caps harvest resistance at its channel, so back ends fail closed without a post-quantum TLS group.",
  "security-property", None, "code", TIER1_SEAL,
  "Implement three decapsulators over a local key: correct (decrypt OK), raising (CustodyError / ErrCustody / Error::CustodyFailed, not DecryptionError), wrong 32 bytes (DecryptionError); call with a 0x06 envelope (BadKey). The TLS-group fail-closed part is exercised by ostrakon-seal/examples/kms against its fake.",
  "distinct custody error; wrong secret is DecryptionError; 0x06 BadKey")

C("seal",
  [M(S + "sec01_tldr.tex", 30), R(U + "sec06_conformance_and_ci.tex", 41), R(U + "sec08_roadmap.tex", 16)],
  "Polyglot status: all eight ports ship suites 0x01/0x02. Hybrid 0x06 is a 4-way harness-enforced byte-identical KAT contract across Python, Rust, Go, and C ... Java rejects 0x06; its hybrid port (TSEAL-00033) is not planned.",
  "interop", None, "code", ALL4,
  "Each language decrypts every decrypt.json, ad_binding.json and commitment.json record byte-identically; Python, Go and Rust decrypt every hybrid_*.json record; Java returns UNKNOWN_SUITE for every hybrid record. Cross-produce: envelopes sealed by each language decrypt in the other three.",
  "all four interoperate on 0x01/0x02; 0x06 in three; Java rejects 0x06")

C("seal",
  [R(U + "sec06_conformance_and_ci.tex", 41)],
  "update the language's conformance runner to accept 96-byte hybrid seeds (the standard runners hard-coded len(seed) != 64)",
  "quantitative", None, "code", ALL4,
  "Export/import private keys: 64-byte seed for 0x01/0x02 in all four languages; 96-byte seed (64 ML-KEM + 32 X25519) for 0x06 in Rust, Go, Python; Java rejects a 96-byte seed.",
  "64 B and 96 B seeds")

C("seal",
  [R(S + "sec13_comparison.tex", 46), R(S + "sec13_comparison.tex", 47), R(S + "sec13_comparison.tex", 48)],
  "ML-KEM-512 NIST 1, pk 800, sk 1,632, ct 768; ML-KEM-768 3, 1,184, 2,400, 1,088; ML-KEM-1024 (OstrakonSeal v1) 5, 1,568, 3,168, 1,568.",
  "standard-fact", None, "code", ALL4,
  "With each language's pinned ML-KEM (Rust ml-kem, Go crypto/mlkem (768/1024 only), Python cryptography, Java SunJCE), generate keys and encapsulate; assert encoded public key and ciphertext sizes, and the expanded decapsulation-key size where the API exposes it (the project stores the 64-byte seed). Categories: FIPS 203 section 8 (citation).",
  "sizes as tabulated")

C("seal",
  [R(S + "sec13_comparison.tex", 46), R(S + "sec13_comparison.tex", 47), R(S + "sec13_comparison.tex", 48)],
  "KEM cost (Zen 4, cycles): ML-KEM-512 18,800 / 22,400 / 18,200; ML-KEM-768 30,100 / 35,900 / 29,400; ML-KEM-1024 46,200 / 54,800 / 45,300 (keygen / encaps / decaps).",
  "quantitative", None, "code", ALL4,
  "Measure CPU time of 10^4 keygen, encaps, decaps for ML-KEM-768 and ML-KEM-1024 with the pinned library; compare the 1024/768 ratios with the table's (1.53, 1.53, 1.54). Pass if each ratio is in [1.2, 2.0].",
  "1024/768 cost ratio ~1.5")

C("seal",
  [R(S + "sec13_comparison.tex", 49), R(S + "sec13_comparison.tex", 50)],
  "HQC-128 NIST 1: 142,000 / 256,000 / 384,000 cycles, pk 2,249, sk 2,305, ct 4,433. Classic McEliece 348864: 1.4 x 10^8 / 73,000 / 132,000, pk 261,120, sk 6,492, ct 96.",
  "standard-fact", None, "citation", NONE,
  "Check the HQC and Classic McEliece round-4 specifications and the cited benchmark pages; note HQC was selected by NIST in March 2025 and its parameter set sizes may have changed in the draft FIPS.",
  "as tabulated",
  None)

C("seal",
  [R(S + "sec13_comparison.tex", 63), R(S + "sec13_comparison.tex", 65), R(U + "sec02_three_projects.tex", 37)],
  "AEAD throughput (1 MiB, single thread, GB/s): AES-256-GCM 10.3 / 9.7 / 6.8 (Sapphire Rapids / Zen 4 / Apple M3); ChaCha20-Poly1305 5.8 / 3.4 / 3.1. ... 0x02 ... For software-only callers without AES hardware.",
  "comparative", None, "code", ALL4,
  "With the port's pinned AEAD sources (Rust aes-gcm / chacha20poly1305, Go crypto/aes + x/crypto/chacha20poly1305, Python cryptography, Java SunJCE), seal 1 MiB 200 times each and compare CPU time; record CPU model and AES flags. Pass if ChaCha20-Poly1305 / AES-256-GCM CPU-time ratio >= 1.2 on a CPU with AES instructions.",
  "AES-256-GCM faster by ~1.8-2.9x with AES hardware")

C("seal",
  [R(S + "sec13_comparison.tex", 64), R(S + "sec13_comparison.tex", 66), R(S + "sec13_comparison.tex", 67),
   R(S + "sec13_comparison.tex", 68), R(S + "sec13_comparison.tex", 73)],
  "AES-256-GCM-SIV 6.1 / 5.4 / 3.9 (Extra GHASH pass); AEGIS-128L 28.4 / 26.1 / 14.7 (RFC 9678 Sep 2025); AEGIS-256 18.9 / 17.2 / 10.4; Ascon-128a (FIPS 232 final, Aug 2025) 0.55 / 0.52 / 0.61. ... AEGIS is 2--3x faster than AES-256-GCM.",
  "standard-fact", None, "citation", NONE,
  "Check eBACS and the AEGIS document status (IRTF CFRG draft-irtf-cfrg-aegis-aead vs an RFC number); check NIST SP 800-232 (Ascon, August 2025). From the table itself: AEGIS-256 / AES-256-GCM = 1.8 on Sapphire Rapids, so '2-3x' holds only for AEGIS-128L.",
  "as tabulated",
  "Ascon-AEAD128 is standardized in NIST SP 800-232 (August 2025); AEGIS-128L is ~2.5-2.8x and AEGIS-256 ~1.6-1.8x AES-256-GCM in the cited measurements.")

C("seal",
  [R(S + "sec13_comparison.tex", 73)],
  "It was evaluated for v1.2 at suite 0x03 (PQCK-00020) and deferred: as of the v1.2 evaluation (2026-05-21) verified AEGIS implementations are not yet polyglot-ready across Python, Go, Java, and OpenSSL.",
  "standard-fact", None, "citation", NONE,
  "Check AEGIS availability in Python cryptography, the Go standard library / x/crypto, the JDK and OpenSSL at the evaluation date.",
  "not available in all four (claim)",
  None)

C("seal",
  [R(S + "sec13_comparison.tex", 15)],
  "age v1.4.0: X25519 + ML-KEM-768 hybrid recipients, the default since v1.4.0 (2026-12-01); native since v1.3.0. Stable file format, widely packaged; C2SP spec. File key bound by the header HMAC; no separate payload commitment claim. Sender auth: None. Forward secrecy: None (static recipient keys).",
  "standard-fact", "E18/pq-claims-7", "citation", NONE,
  "Check the age v1.3.0 and v1.4.0 release notes and C2SP age.md.",
  "as stated",
  None)

C("seal",
  [R(S + "sec13_comparison.tex", 16)],
  "HPKE-PQ, draft-ietf-hpke-pq-05: ML-KEM-512/768/1024 (0x0040--0x0042); hybrids MLKEM768-P256 (0x0050), MLKEM1024-P384 (0x0051), MLKEM768-X25519 / X-Wing (0x647A). IETF Internet-Draft (not yet an RFC) ... None (registered AEADs are non-committing). Not via the KEM: the PQ KEMs have no AuthEncap; use PSK mode or a signature. None for a static recipient key.",
  "standard-fact", None, "citation", NONE,
  "Check draft-ietf-hpke-pq-05 IANA considerations; the KEM 0x0051 vector is pinned in tools/upstream-vectors/manifest.json.",
  "as stated",
  None)

C("seal",
  [R(S + "sec13_comparison.tex", 17)],
  "CMS with ML-KEM, RFC 9936: ML-KEM-512/768/1024 via KEMRecipientInfo. IETF Standards Track RFC (March 2026) ... None (AES-GCM / AES-CBC content encryption). Yes, when wrapped in SignedData (e.g. with ML-DSA). None.",
  "standard-fact", None, "citation", NONE,
  "Check RFC 9936 header and sections; RFC 9629 for KEMRecipientInfo.",
  "as stated",
  None)

C("seal",
  [R(S + "sec13_comparison.tex", 18)],
  "MLS, RFC 9420 + draft-ietf-mls-pq-ciphersuites-06: ML-KEM-768/1024 and hybrid cipher suites in the draft; RFC 9420 itself defines none ... Not a design goal. Yes (member signatures). Yes, plus post-compromise security.",
  "standard-fact", None, "citation", NONE,
  "Check RFC 9420 section 17.1 and draft-ietf-mls-pq-ciphersuites-06.",
  "as stated",
  None)

C("seal",
  [R(S + "sec13_comparison.tex", 4), R(S + "sec13_comparison.tex", 27)],
  "What OstrakonSeal v1 actually adds. A fixed 16-byte header with one interpretation per suite byte, a 32-byte UtC key commitment on every suite, a single DecryptionError class as a spec rule, and a cross-language KAT contract. It lacks ... standardization, external review, multiple recipients per envelope, streaming, sender authentication, and forward secrecy. Pure ML-KEM is not unique to it ... and an application can layer key commitment onto HPKE or CMS.",
  "comparative", "E18/pq-claims-7", "citation", NONE,
  "The 'adds' half is covered by the header, commitment and DecryptionError claims above; the 'lacks' and 'not unique' halves are checked against the age / HPKE-PQ / CMS / MLS rows. (Corrected form of ERRATA #18.)",
  "as stated",
  None)

C("seal",
  [R(S + "sec13_comparison.tex", 31), R(S + "sec13_comparison.tex", 33), R(S + "sec13_comparison.tex", 34),
   R(S + "sec13_comparison.tex", 35), M(S + "sec01_tldr.tex", 17)],
  "General-purpose file encryption: use age (v1.4.0 or later; post-quantum recipients by default). ... Protocol work and HPKE-consuming systems (TLS ECH, OHTTP, MLS): use HPKE-PQ once it is an RFC. Group messaging with forward secrecy: use MLS. OstrakonSeal v1: only where its specific conjunction ... is the requirement.",
  "opinion", None, "none", NONE,
  "Guidance; its factual premises are the comparison-row claims.",
  "n/a",
  "Keep as guidance (it is already in the current TL;DR), tied to the dated comparison table in ostrakon-seal/docs/hpke-pq-comparison.md.")

C("seal",
  [R(S + "sec13_comparison.tex", 32), R(U + "sec07_threat_model_overview.tex", 50), M(S + "sec01_tldr.tex", 17),
   M(S + "sec01_tldr.tex", 29)],
  "No OstrakonSeal v1 suite is CNSA 2.0-compliant: its HKDF and UtC commitment use SHA3-256, which is outside the CNSA 2.0 algorithm set.",
  "standard-fact", "E19/pq-claims-9", "citation", NONE,
  "Check the NSA CNSA 2.0 algorithm table (SHA-384/SHA-512; no SHA-3); confirm in code that the KDF and commit use SHA3-256 (covered by the commitment and nonce re-derivation claims).",
  "not CNSA 2.0",
  None)

C("seal",
  [R(U + "sec07_threat_model_overview.tex", 50)],
  "No OstrakonSeal implementation is a validated cryptographic module ... Only the OstrakonSeal C port (and its C++/CPython wrappers), linked against an OpenSSL build whose FIPS provider holds a FIPS 140-3 certificate and restricted to suite 0x01, can inherit validation; the Python reference (kyber-py) cannot.",
  "standard-fact", "E19/pq-claims-9", "citation", NONE,
  "Check the OpenSSL FIPS provider certificate scope (does any validated OpenSSL FIPS provider include ML-KEM and SHA3-based HKDF/HMAC in its approved mode?) and ostrakon-seal/docs/fips-deployment.md. The Python reference now uses cryptography >= 51, not kyber-py (generator-only).",
  "only C/OpenSSL-FIPS path could inherit (claim)",
  "No OstrakonSeal implementation is a FIPS 140-3 validated module; see ostrakon-seal/docs/fips-deployment.md for what a deployment on a validated OpenSSL provider would and would not inherit.")

C("seal",
  [R(U + "sec07_threat_model_overview.tex", 42)],
  "OstrakonSeal mitigates software-timing side channels by pinning verified constant-time ML-KEM-1024 and X25519 implementations per language and by collapsing every authentication-class decrypt failure into a single DecryptionError. ... explicitly does not mitigate power, electromagnetic, frequency-scaling (Hertzbleed), or prefetcher (GoFetch) side channels.",
  "security-property", "E20/seed_seal-3", "none", NONE,
  "Over-broad: Python, TypeScript and Java are not verified constant-time (side-channel-disclaimer.md); only the C family has failing evidence (tools/ct/memcheck.sh). Not a per-language code test.",
  "n/a",
  "The C family has constant-time evidence that can fail (tools/ct/memcheck.sh); Rust and Go follow the constant-time decrypt rule unmeasured; Python, TypeScript and Java are not verified constant-time. Power, EM, DVFS and prefetcher channels are out of scope.")

C("seal",
  [R(U + "sec07_threat_model_overview.tex", 18)],
  "ML-KEM-1024 is IND-CCA2-secure under Module-LWE; AES-256-GCM and ChaCha20-Poly1305 are confidentiality-and-integrity-secure under their standard assumptions; UtC closes multi-recipient key confusion.",
  "standard-fact", None, "citation", NONE,
  "FIPS 203 security statement; Bellare-Hoang 2022 for UtC.",
  "as stated",
  None)

C("seal",
  [R(S + "sec13_comparison.tex", 25)],
  "Signal PQXDH and its successor ratchet, Apple iMessage PQ3, TLS 1.3 X25519MLKEM768, and OpenSSH mlkem768x25519-sha256 all get forward secrecy from interactive or ratcheting key exchange, which a one-shot envelope to a static recipient key cannot provide. PASETO v4.local is symmetric only; it inspired OstrakonSeal's deterministic-nonce-plus-separate-MAC design.",
  "standard-fact", None, "citation", NONE,
  "Signal PQXDH spec, Apple PQ3 blog, RFC 8446 + draft-ietf-tls-ecdhe-mlkem, OpenSSH 10.0 release notes, PASETO v4 spec (v4.local: XChaCha20 + BLAKE2b-MAC with a random 32-byte nonce).",
  "as stated",
  "PASETO v4.local (symmetric) uses encrypt-then-MAC with keys derived per message, the pattern OstrakonSeal follows with a derived nonce.")

for line, q, plan in [
    (103, "Cloudflare Radar (Apr 2026): ~38% of outbound TLS 1.3 to origins uses X25519MLKEM768; ~32% of inbound from browsers.",
     "Cloudflare Radar post-quantum adoption page for April 2026."),
    (104, "Chrome: X25519MLKEM768 default-on Chrome 131 (Nov 2024); X25519Kyber768 fully removed in Chrome 141.",
     "Chrome release notes / chromestatus entries."),
    (105, "OpenSSH 10.0 (Apr 2025): mlkem768x25519-sha256 default key exchange.",
     "OpenSSH 10.0 release notes."),
    (106, "Apple iMessage PQ3: iOS 17.4 (Mar 2024), ~1B devices.",
     "Apple Security Research PQ3 post; the device count needs a source."),
    (107, "Signal PQXDH: mandatory client >= Sep 2023.",
     "Signal blog (PQXDH introduced September 2023); check when PQXDH became mandatory, not just available."),
    (108, "AWS KMS PQ TLS to endpoints: GA Oct 2024.",
     "AWS KMS post-quantum TLS announcements."),
    (109, "GCP Cloud KMS: PQ signing GA Feb 2026, PQ KEM preview.",
     "Google Cloud KMS release notes."),
]:
    C("seal", [R(S + "sec13_comparison.tex", line)], q, "standard-fact", None, "citation", NONE,
      "Primary source: " + plan, "as stated", None)

C("seal",
  [R(S + "sec13_comparison.tex", 112)],
  "The ecosystem reality: hybrid (X-Wing or TLS-style concat) has won the transport-protocol fight. OstrakonSeal is deliberately a counter-example for the envelope-format niche where unambiguous 'PQ-only' is a feature, not a bug.",
  "opinion", None, "none", NONE,
  "Positioning.",
  "n/a",
  "Suites 0x01/0x02 are pure ML-KEM-1024 by design; suite 0x06 offers the X25519 hybrid.")

# ============================================================================ OstrakonMark (current whitepaper)
C("mark",
  [M(K + "sec06_record_and_text.tex", 4), M(K + "sec06_record_and_text.tex", 9), M(K + "sec06_record_and_text.tex", 10),
   M(K + "sec01_status.tex", 55)],
  "Record wire format (16 bytes): ATAG (6) | VARIANT | PROFILE | MODE | EPOCH (2, BE) | CODE (5, big-endian). ATAG = SHAKE256('TesseraMark v1 asset tag' || encode_string(asset_OstrakonID), 48 bits). VARIANT = 0x05.",
  "quantitative", None, "code", MARK3,
  "encode_record for random fields; assert 16 bytes, offsets as stated, ATAG recomputed with an independent SHAKE-256 and SP 800-185 encode_string; replay record vectors.",
  "16 bytes; ATAG recomputed")

C("mark",
  [M(K + "sec06_record_and_text.tex", 25)],
  "Base64URL without padding (22 characters; the 4 trailing pad bits MUST be 0) or Crockford Base32 (26 characters; the 2 trailing pad bits MUST be 0). Non-zero pad bits are NONCANONICAL.",
  "security-property", None, "code", MARK3,
  "Round-trip 10^4 records through both string forms (lengths 22 and 26); set every non-zero pad pattern in the final character and assert NONCANONICAL.",
  "22 / 26 chars; NONCANONICAL on non-zero pad")

C("mark",
  [M(K + "sec06_record_and_text.tex", 31), M(K + "sec06_record_and_text.tex", 34), M(K + "sec06_record_and_text.tex", 36)],
  "<PROFILE name>-<13 Crockford Base32 characters>-<check symbol>. The body encodes the 64 bits MODE (8) || EPOCH (16) || CODE (40), most significant bit first, followed by one zero pad bit. The check symbol is Crockford's mod-37 symbol ... Example: MODE 0x01, epoch 1, code 0x123456789A under MS40 is MS40-040024HMASW9M-3.",
  "interop", None, "code", MARK3,
  "to_text(0x06, 0x01, 1, 0x123456789A) == 'MS40-040024HMASW9M-3'; recompute the mod-37 check independently; wrong check symbol -> BAD_CHECK; non-zero pad -> NONCANONICAL; lowercase and I/L/O aliases decode.",
  "MS40-040024HMASW9M-3")

C("mark",
  [M(K + "sec01_status.tex", 26), M(K + "sec04_construction.tex", 19), M(K + "sec05_attribution.tex", 138),
   M(K + "sec07_security_analysis.tex", 19)],
  "Each session is allocated a 40-bit code, a keyed permutation of a per-asset allocation index. Codes are unique per (asset, PROFILE, MODE, epoch) by construction ... Code collisions within an (asset, PROFILE, MODE, epoch): 0 (permutation); allocation capacity 2^40 ~ 1.1 x 10^12 sessions.",
  "quantitative", None, "code", MARK3,
  "For MODE 0x01 and 0x02: index_of(allocate(i)) == i for 10^6 random i; allocate over i in [0, 2^20) yields 2^20 distinct codes all < 2^40; inputs 2^40 and -1 raise INDEX_RANGE / CODE_RANGE. 2^40 = 1.0995e12.",
  "bijection on sampled domain; no collisions")

C("mark",
  [M(K + "sec04_construction.tex", 7), M(K + "sec04_construction.tex", 17)],
  "Balanced Feistel over n = 40 bits, R = 12 rounds, halves of h = 20 bits, B = 3 bytes ... The round output length is B = 3 bytes (L = 24 bits, the KMAC output-length input), then masked to h bits.",
  "interop", None, "code", MARK3,
  "Reimplement the Feistel from the text with an independent KMAC256 (Go crypto/sha3 cSHAKE256, Rust sha3 0.10, Python pycryptodome KMAC256 if installed) and compare with allocate.json and the port's allocate().",
  "independent implementation matches allocate.json")

C("mark",
  [M(K + "sec04_construction.tex", 24), M(K + "sec04_construction.tex", 29), M(K + "sec04_construction.tex", 30),
   M(K + "sec04_construction.tex", 31), M(K + "sec04_construction.tex", 33)],
  "The domain 2^40 satisfies the SP 800-38G Rev. 1 draft minimum radix^len >= 10^6. Any exported FF1 function MUST enforce: 2 <= radix <= 2^16; radix^minlen >= 1,000,000; 2 <= minlen <= len <= maxlen < 2^32; ... inside OstrakonMark, exactly radix 2, len = 40 and a 4-byte tweak.",
  "security-property", None, "code", MARK3,
  "Call each exported FF1 entry point with radix 2 and len 19 (2^19 < 10^6: rejected) and len 20 (accepted), radix 1 and 2^16 + 1 (rejected); replay ff1.json (NIST samples 7-9).",
  "limits enforced; NIST samples pass")

C("mark",
  [M(K + "sec04_construction.tex", 41), M(K + "sec04_construction.tex", 44), M(K + "sec04_construction.tex", 48),
   M(K + "sec05_attribution.tex", 138)],
  "One KMAC call yields 4096 segments of a session's pattern. ... Scoring costs one KMAC call per candidate per 4096 segments, so 10^6 live candidates over a 50-segment window is about 10^6 KMAC calls.",
  "quantitative", None, "code", MARK3,
  "Instrument (or count via a test seam / profiler) KMAC invocations in Mark.score: 3 candidates over 50 segments inside one block -> 3 calls; over a window spanning blocks b and b+1 -> 6 calls; pattern_block returns 512 bytes.",
  "calls = candidates x blocks touched")

C("mark",
  [M(K + "sec05_attribution.tex", 41), M(K + "sec05_attribution.tex", 44), M(K + "sec01_status.tex", 53)],
  "FM(N, L, j) = min(1, N * P[Bin(L, 1/2) >= j]) = min(1, N/2^L * sum_{i=j}^{L} C(L, i)), computed exactly ... The bound is floored at N/2^L ... Arguments with j > L, L < 0 or N < 1 are BAD_COUNT.",
  "quantitative", None, "code", MARK3,
  "Compare false_match_fraction (exact) with an independent big-rational computation for N in {1, 10^4, 10^6, 10^7}, L in 0..200, j in 0..L; assert the floor at j = L; assert BAD_COUNT for j = L+1, L = -1, N = 0.",
  "exact equality on the whole grid")

C("mark",
  [M(K + "sec05_attribution.tex", 46), M(K + "sec06_record_and_text.tex", 60)],
  "Every implementation evaluates the bound only for L <= L_max = 2^14 (16,384). ... with L > L_max ... are BAD_COUNT, raised before any work or allocation that depends on L.",
  "security-property", None, "code", MARK3,
  "Call false_match_probability, accusation_threshold and Mark.score with L = 16,384 (succeeds) and 16,385 / 10^9 (BAD_COUNT); measure that the 10^9 call returns in CPU time < 1% of the 16,384 call (no work before the check).",
  "BAD_COUNT above 2^14, raised early")

C("mark",
  [M(K + "sec05_attribution.tex", 46)],
  "the float form reaches the smallest subnormal, 2^-1074, at L ~ 1100 for a clean capture ... A clean capture needs L ~ 50 at N = 10^6, the largest figure in the coverage table is 348, and 2^14 segments at 2 s per segment is about 9 hours of content.",
  "quantitative", None, "math", MARK3,
  "Solve N/2^L = 2^-1074 for N = 1 and N = 10^7 (clean capture, j = L); 16,384 * 2 s in hours.",
  "L = 1074..1098; 9.1 h")

C("mark",
  [M(K + "sec05_attribution.tex", 46)],
  "Measured worst case at the limit (TMARK-00017, one shared x86-64 machine, CPU time of a single call): false_match_probability at j = 1 (the longest pass) 0.025 s in Go and Rust, 0.05 s in Python and TypeScript; at j = L/2 0.01--0.05 s; accusation_threshold 0.01--0.03 s; Mark.score over 2^14 distinct segments with 3 candidates 0.01--0.02 s compiled, 0.08 s TypeScript, 0.13 s Python.",
  "quantitative", None, "code", MARK3,
  "CPU time (median of 5) per call at L = 2^14 for the four cases. Pass if each is <= 4x the stated figure (shared host) and the Python/Go ratio for false_match_probability(j = 1) is within [1, 8] (claim 2) and for Mark.score within [3, 26] (claim 6.5-13).",
  "Python ~2x Go on the bound; ~6-13x on score")

C("mark",
  [M(K + "sec05_attribution.tex", 48)],
  "A score is accusable only if its bound is below alpha = 10^-9. Equivalently there is a threshold j*(N, L), fixed before scoring, and a candidate is accusable if and only if j_u >= j*. Implementations decide accusable on the exact rational value, never on a rounded floating-point number.",
  "security-property", None, "code", MARK3,
  "For N in {10^4, 10^6, 10^7} and L in 1..400, assert accusation_threshold == the smallest j with exact FM < 10^-9 (independent rational computation); construct (N, L, j) where the float bound rounds to exactly 1e-9 or across it and check accusable follows the exact value.",
  "threshold exact; no float-rounding decisions")

C("mark",
  [M(K + "sec05_attribution.tex", 131), M(K + "sec05_attribution.tex", 132), M(K + "sec05_attribution.tex", 133),
   M(K + "sec01_status.tex", 56), M(K + "sec03_profiles_and_keys.tex", 20), M(K + "sec07_security_analysis.tex", 68)],
  "Coverage table (bound below 10^-9, source reaches j* with probability >= 0.99): N = 10^4: clean 44/44 (88 s @2 s, 4.4 min @6 s), 5% err 82/73, 10% err 118/98, 2 colluders 288/206; N = 10^6: 50/50 (100 s, 5.0 min), 93/83, 130/109, 329/236; N = 10^7: 54/54, 97/87, 141/118, 348/250.",
  "quantitative", None, "math", MARK3,
  "Recompute each cell with exact binomials: clean L = min L with N/2^L < 1e-9; with error rate e, min L such that j* (from the exact bound) satisfies P[Bin(L, 1-e) >= j*] >= 0.99; two colluders via P[Bin(L, 1/2) >= 2j* - L] >= 0.99; compare with ostrakon-mark/python/analysis.py and each port's accusation_threshold.",
  "every cell as tabulated")

C("mark",
  [M(K + "sec05_attribution.tex", 138)],
  "At N = 10^6 a clean capture of 49 segments bounds at 1.8 x 10^-9 (not accusable) and 50 segments at 8.9 x 10^-10.",
  "quantitative", None, "math", MARK3,
  "10^6 / 2^49 and 10^6 / 2^50; and false_match_probability(10^6, 49, 49) / (10^6, 50, 50) in each port.",
  "1.78e-9 and 8.88e-10")

C("mark",
  [M(K + "sec05_attribution.tex", 87), M(K + "sec05_attribution.tex", 89), M(K + "sec05_attribution.tex", 96),
   M(K + "sec07_security_analysis.tex", 22)],
  "j_1 + j_2 = L + |A|, max(j_1, j_2) >= (L + |A|)/2, |A| ~ Bin(L, 1/2), and at least one colluder reaches the threshold j* with probability at least P[Bin(L, 1/2) >= 2j* - L].",
  "security-property", None, "code", MARK3,
  "Simulate 10^4 colluder pairs (random distinct codes, full-window capture L = 329 at N = 10^6, colluders mix variants on disagreeing segments by several strategies); assert the identity per trial, chi-square |A| against Bin(L, 1/2), and empirical P[max >= j*] >= the bound minus 3 sigma; no innocent among 10^3 random codes reaches j*.",
  "identity exact; tracing rate >= bound; no innocent accused")

C("mark",
  [M(K + "sec05_attribution.tex", 105), M(K + "sec07_security_analysis.tex", 25)],
  "three colluders who, on every segment where they disagree, output the minority variant leave each colluder with expected agreement 1/4 + 3/4 * 1/3 = 1/2, indistinguishable from an innocent.",
  "security-property", None, "code", MARK3,
  "Simulate the minority strategy for 10^3 triples over L = 1,000 segments; mean agreement fraction per colluder within 0.01 of 0.5; exact arithmetic 1/4 + 1/4 = 1/2.",
  "mean agreement 0.5")

C("mark",
  [M(K + "sec05_attribution.tex", 113), M(K + "sec05_attribution.tex", 114), M(K + "sec05_attribution.tex", 115)],
  "t = 1/(300 c0) ... k = ceil(ln(N/alpha)), length m = 100 c0^2 k, threshold Z = 20 c0 k. ... Cost at one bit per segment, alpha = 10^-9, N = 10^6 (k = 35): m = 31,500 segments for c0 = 3 (17.5 h at 2 s segments) and 56,000 for c0 = 4 (31 h).",
  "quantitative", None, "math", MARK3,
  "k = ceil(ln(10^15)); m for c0 = 3, 4; hours at 2 s; check the constants against Tardos 2008.",
  "k = 35; m = 31,500 / 56,000; 17.5 h / 31.1 h")

C("mark",
  [M(K + "sec01_status.tex", 14), M(K + "sec05_attribution.tex", 67), M(K + "sec07_security_analysis.tex", 21)],
  "The v0 accusation bound counted repeated cycles of the same 48-bit word as independent evidence; observing one cycle ten times turned a 4.2 x 10^-6 bound into 10^-104. ... Under the innocent bound the ten repetitions are one observation per segment, L = 48, and the bound cannot fall below N/2^48.",
  "quantitative", None, "code", ["python", "go"],
  "Run analysis.py --v0 and test_repeated_cycles_do_not_inflate_evidence (Python) and the Go reproduction; recompute the v0 figures exactly; assert v0.2 observation_set collapses ten repetitions to 48 observations and the bound >= N/2^48.",
  "v0: 4.2e-6 -> 1e-104; v0.2 floor N/2^48")

C("mark",
  [M(K + "sec01_status.tex", 15), M(K + "sec05_attribution.tex", 96), M(K + "sec07_security_analysis.tex", 20)],
  "The v0 whitening was shared by every session of an asset, so anyone who observed one cycle of a victim's stream could stamp the victim's mark onto other content (40 of 40 trials). ... re-stamp succeeds 0/40 against v0.2 ... v0 failed it because its inflated bound made innocents accusable (44 innocent accusations over 5 trials in the harness).",
  "quantitative", None, "code", ["python", "go"],
  "Run test_one_cycle_restamp_does_not_frame_victim and test_two_colluder_mix_traces_a_colluder_and_no_innocent against v0.2 (and the v0 reproduction where kept) with recorded seeds.",
  "v0 40/40, v0.2 0/40; v0 44 innocent accusations / 5 trials")

C("mark",
  [M(K + "sec07_security_analysis.tex", 67), M(K + "sec07_security_analysis.tex", 68)],
  "TM32 default, 'meets < 10^-9' (it gave 3.6 x 10^-9 at N = 10^6) ... '96 s' clean identification: dropped; recomputed as 100 s clean at N = 10^6, 3.1 min with 5% errors.",
  "quantitative", None, "math", ["python", "go"],
  "Recompute the v0 TM32 bound at N = 10^6 from spec-v0 section 5.2 (32-bit word + check) and the v0.2 figures (50 segments x 2 s; 93 x 2 s).",
  "3.6e-9; 100 s; 186 s = 3.1 min")

C("mark",
  [M(K + "sec03_profiles_and_keys.tex", 43)],
  "Its keyed check tag stayed at 12--16 bits, below the 32-bit minimum that NIST SP 800-185 8.4.2 sets for KMAC used as a MAC. Raising it to 32 bits would have lengthened every embedded cycle by 16--20 segments.",
  "standard-fact", None, "citation", NONE,
  "Check SP 800-185 section 8.4.2 for the minimum MAC output length; 32 - 16 = 16, 32 - 12 = 20.",
  "32-bit minimum; +16..20",
  None)

C("mark",
  [M(K + "sec04_construction.tex", 71), M(K + "sec04_construction.tex", 74), M(K + "sec07_security_analysis.tex", 29),
   M(K + "sec07_security_analysis.tex", 49), M(K + "sec01_status.tex", 29)],
  "bind = KMAC256(K_bind, ctx || I2OSP(code, 5) || encode_string(session_OstrakonID), 256, 'bind'). ... Verification MUST recompute the tag and compare it in constant time (verify_binding). A tag computed under a different PROFILE, MODE or epoch never verifies.",
  "security-property", None, "code", MARK3,
  "binding() returns 32 bytes equal to an independent KMAC256 recomputation; verify_binding true for the right tuple, false after flipping any one of 256 bits, for another session ID, another epoch or MODE; inspect that the comparison is Python hmac.compare_digest / Rust ct_eq / Go subtle.ConstantTimeCompare.",
  "32 B tag; only the exact tuple verifies; CT comparison used")

C("mark",
  [M(K + "sec03_profiles_and_keys.tex", 55), M(K + "sec03_profiles_and_keys.tex", 59), M(K + "sec03_profiles_and_keys.tex", 64),
   M(K + "sec06_record_and_text.tex", 48)],
  "K_master[e]: >= 32 bytes per tenant and key epoch e (0 <= e < 2^16) ... ctx = PROFILE || MODE || I2OSP(e, 2) (4 bytes) ... Keys shorter than 32 bytes MUST be rejected (SHORT_KEY).",
  "security-property", None, "code", MARK3,
  "derive_asset_key and Mark() with 31-byte keys -> SHORT_KEY, 32 accepted; epoch 65,535 accepted, 65,536 rejected; subkeys differ for every change of PROFILE, MODE or epoch (context.json).",
  "SHORT_KEY below 32 B; epoch 16-bit")

C("mark",
  [M(K + "sec06_record_and_text.tex", 41)],
  "The specification defines exactly 13 error codes.",
  "quantitative", None, "code", MARK3,
  "Enumerate the error enum/classes each port can return and compare with the 13 names; assert invalid.json has at least one record per code.",
  "13 codes in every port")

C("mark",
  [M(K + "sec03_profiles_and_keys.tex", 12), M(K + "sec03_profiles_and_keys.tex", 14), M(K + "sec03_profiles_and_keys.tex", 18),
   M(K + "sec03_profiles_and_keys.tex", 34), M(K + "sec06_record_and_text.tex", 17), M(K + "sec06_record_and_text.tex", 19)],
  "0x06 MS40 ... 0x01--0x05 TM24, TM32, TM40, TM48, TM64 ... retired: never reissued, never reinterpreted; v0.2 decoders reject them (UNKNOWN_PROFILE). ... 0x00 and 0xFF are permanently reserved; 0x03--0xFE are reserved-future (UNKNOWN_MODE). Decoding checks, in this order: length, VARIANT, PROFILE, MODE.",
  "security-property", None, "code", MARK3,
  "Sweep VARIANT, PROFILE and MODE bytes over 256 values in a valid record; assert the error code and the check order (a record with bad length and bad variant reports INVALID_LEN, etc.).",
  "only VARIANT 0x05, PROFILE 0x06, MODE 0x01/0x02 accepted; order as stated")

C("mark",
  [M(K + "sec04_construction.tex", 50), M(K + "sec07_security_analysis.tex", 40), M(K + "sec01_status.tex", 27)],
  "An adversary without K_pattern who has seen any set of segments of any set of sessions learns nothing about a victim's variant on a segment it has not seen; predicting it is a fair coin. ... guessing a victim's pattern on L unseen segments succeeds with probability 2^-L.",
  "security-property", None, "code", MARK3,
  "Statistical: for 10^3 random codes, pattern bits over 10^5 segments have frequency within 4 sigma of 0.5; agreement between two codes' patterns ~ Bin(n, 1/2); a predictor that sees segments [0, 4096) of a code does no better than 0.5 on [4096, 8192) (best of simple predictors: repeat block, XOR with own code's pattern).",
  "fair-coin statistics")

C("mark",
  [M(K + "sec05_attribution.tex", 54), M(K + "sec05_attribution.tex", 56), M(K + "sec07_security_analysis.tex", 21)],
  "P[j_u >= j] = P[Bin(L, 1/2) >= j], and the probability that any of the N hypotheses built on innocent sessions reaches j is at most FM(N, L, j).",
  "security-property", None, "code", MARK3,
  "Fix an observation set from one session's pattern (L = 60); score 10^5 random innocent codes; chi-square the agreement histogram against Bin(60, 1/2) and count innocents >= j*(10^5, 60). (Python runs this in the slow suite.)",
  "histogram ~ Bin(L, 1/2); no innocent >= j*")

C("mark",
  [M(K + "sec07_security_analysis.tex", 52)],
  "Every port computes the bound exactly (Python Fraction, Rust in-crate big integers, TypeScript bigint, Go math/big) and decides accusable on the exact value; the floating-point bound is rounded once, ties to even.",
  "interop", None, "code", MARK3,
  "For the grid of the FM claim, assert each port's float bound equals the correctly rounded (round-half-even) double of the exact rational, and that Python, Rust and Go agree bit for bit.",
  "bit-identical correctly-rounded floats")

C("mark",
  [M(K + "sec07_security_analysis.tex", 31), M(K + "sec07_security_analysis.tex", 39), M(K + "sec07_security_analysis.tex", 41)],
  "All keys are at least 256 bits; KMAC256 has 256-bit security classically and at least 128-bit security under Grover's algorithm. ... Key recovery from observed codes is a 256-bit key search (>= 2^128 quantum work).",
  "standard-fact", None, "citation", NONE,
  "SP 800-185 security strength of KMAC256; Grover square-root bound on key search.",
  "256 classical / 128 quantum",
  None)

# ============================================================================ Umbrella / cross-project
C("umbrella",
  [R(U + "sec03_shared_namespace.tex", 4), R(U + "sec03_shared_namespace.tex", 14), R(U + "sec03_shared_namespace.tex", 19),
   R(U + "sec03_shared_namespace.tex", 20), R(U + "sec03_shared_namespace.tex", 37), R(U + "sec09_appendices.tex", 33),
   R(U + "sec09_appendices.tex", 38), R(U + "sec01_tldr.tex", 12), R(U + "sec07_threat_model_overview.tex", 33),
   R(H + "sec10_monorepo.tex", 21), M(H + "sec01_tldr.tex", 6)],
  "The variant byte at offset 6 of every wire format names one of the three projects (or a permanent-reserved sentinel). Cross-project decoders reject every byte they do not own. ... 0x05--0xFE Reserved-future MUST reject ... As of 2026-06-10 all eight language ports of both text-encoded projects enforce this.",
  "security-property", None, "code", ALL4,
  "Sweep all 256 variant bytes through every decode entry point of every project in the language (ID and Hash binary/Base64URL/Crockford, Seal decrypt/peek_header, Mark decode_record where present) and compare with REGISTRY.md (the 2026-06 table is stale: 0x05 is now OstrakonMark, 0x06 the OstrakonSeal v2 draft).",
  "each decoder accepts exactly its own bytes per REGISTRY.md")

C("umbrella",
  [R(U + "sec03_shared_namespace.tex", 25)],
  "The reservation of 0x00 and 0xFF is defensive: zero-filled or all-ones buffers cannot pass validation as any project's wire form.",
  "security-property", None, "code", ALL4,
  "Feed all-0x00 and all-0xFF buffers of lengths 16, 41, 73 and 1,700 to every decoder (ID, Hash, Seal decrypt and peek, Mark record in Rust/Go/Python) and their text forms; all must be rejected.",
  "all rejected")

C("umbrella",
  [R(U + "sec01_tldr.tex", 12), R(U + "sec01b_why.tex", 63), R(U + "sec02_three_projects.tex", 32), R(U + "sec02_three_projects.tex", 49),
   R(U + "sec02_three_projects.tex", 113), R(U + "sec03_shared_namespace.tex", 53), R(U + "sec03_shared_namespace.tex", 61),
   R(U + "sec03_shared_namespace.tex", 63), R(H + "sec10_monorepo.tex", 21), R(H + "sec10_monorepo.tex", 60)],
  "The first 9 bytes of every project's wire format are layout-compatible: TS(6) || VARIANT(1) || COUNTER(2), big-endian. ... Code that just wants to read the timestamp from any ostrakon wire form parses the first 6 bytes without knowing or caring which project produced it.",
  "interop", "E15/namespace-architecture-0", "code", ALL4,
  "Show the counterexamples: an OstrakonSeal envelope's byte 7 is SUITE (so bytes 7-8 are not a counter); an OstrakonMark record's bytes 0-5 are ATAG, not a timestamp (Rust/Go/Python). Corrected form: ID and Hash produced by generators at the same test-clock instant share bytes 0-5 layout and the counter at 7-8; only byte 6 is shared by all formats.",
  "false for Seal and Mark; true for ID and Hash",
  "Only the variant byte at offset 6 is shared by every format; OstrakonID and OstrakonHash also share TS(6) and COUNTER(2).")

C("umbrella",
  [R(U + "sec03_shared_namespace.tex", 56)],
  "TS(6): 48-bit Unix millisecond timestamp. Every project uses the same constant MIN_TIMESTAMP_MS = 1_700_000_000_000 as a sanity-check lower bound.",
  "quantitative", None, "code", ALL4,
  "Read the constant from each ID, Hash and Seal port (and min_timestamp.json behaviour); note OstrakonMark has no timestamp.",
  "1,700,000,000,000 in ID, Hash, Seal; n/a for Mark",
  "OstrakonID, OstrakonHash and OstrakonSeal use MIN_TIMESTAMP_MS = 1_700_000_000_000 as a non-normative sanity bound.")

C("umbrella",
  [R(U + "sec02_three_projects.tex", 4)],
  "Each project under ostrakon is independent on the wire: a consumer can adopt one without adopting any other, and a downstream system that cares about only identifiers (OstrakonID) need not pull in SHAKE-256 (OstrakonHash) or ML-KEM-1024 (OstrakonSeal).",
  "interop", None, "code", ALL4,
  "Build the OstrakonID package alone (Cargo, go.mod, Maven, Python sdist) and list its resolved dependency closure: no SHAKE-256/Keccak and no ML-KEM dependency, and no import of another ostrakon project.",
  "OstrakonID closure free of SHAKE and ML-KEM")

C("umbrella",
  [R(U + "sec04_canonical_patterns.tex", 6), R(U + "sec04_canonical_patterns.tex", 44), R(H + "sec10_monorepo.tex", 25)],
  "No library in this repository composes the formats, and no gated test or conformance vector exercises a composition. The OstrakonSeal vector file ad_binding.json tests generic AD binding with 41-byte placeholder values (the byte sequences 00..28 and 01..29); those placeholders are not valid OstrakonIDs.",
  "interop", "E3/namespace-architecture-6", "code", ALL4,
  "Decode the two ad_binding.json AD values with the OstrakonID decoder: byte 6 is 0x06 / 0x07, so both must be UNKNOWN_VARIANT.",
  "both rejected as OstrakonIDs")

C("umbrella",
  [R(U + "sec01_tldr.tex", 15), R(U + "sec01b_why.tex", 27), R(U + "sec04_canonical_patterns.tex", 18), R(U + "sec04_canonical_patterns.tex", 38),
   R(U + "sec04_canonical_patterns.tex", 40), R(S + "sec01b_why.tex", 8), R(H + "sec09_comparison.tex", 51),
   R(H + "sec10_monorepo.tex", 44), R(I + "sec01b_why.tex", 25), M(S + "sec01_tldr.tex", 26)],
  "binding a OstrakonID as the AEAD associated data stops an envelope from being re-pointed at another record (it does not stop anyone holding the recipient's public key from minting a new envelope). ... decrypting it under another identifier yields a generic DecryptionError.",
  "security-property", "E2/pq-claims-0", "code", ALL4,
  "Seal with AD = id1 (a real OstrakonID); decrypt with expected AD = id2 -> DecryptionError (same class as other auth failures); then, holding only the public key, seal attacker content with AD = id1 and show the recipient accepts it (minting). (Corrected form of ERRATA #2.)",
  "re-pointing fails; minting succeeds")

C("umbrella",
  [R(U + "sec04_canonical_patterns.tex", 50), R(U + "sec01_tldr.tex", 15), R(U + "sec04_canonical_patterns.tex", 115),
   R(H + "sec10_monorepo.tex", 29), R(H + "sec01b_why.tex", 8)],
  "Withdrawn: OstrakonHash-as-AD. ... the AD is carried in cleartext on the wire, so the envelope publishes an unkeyed fingerprint of its own plaintext: anyone can confirm a guess of low-entropy content and link envelopes that carry the same content ... Second, it does not stop substitution.",
  "security-property", "E1/pq-claims-0", "code", ALL4,
  "Seal a 4-digit PIN with AD = hash_only(PIN); an observer recovers the PIN from the cleartext AD by trying 10^4 candidates; two envelopes of the same PIN are linkable by equal AD; an attacker with the public key seals other content with its own hash as AD and a receiver that takes the expected AD from the envelope (peek_ad) accepts it.",
  "PIN recovered; envelopes linked; substitution accepted")

C("umbrella",
  [R(U + "sec04_canonical_patterns.tex", 58), R(U + "sec04_canonical_patterns.tex", 62), R(U + "sec04_canonical_patterns.tex", 65),
   R(H + "sec10_monorepo.tex", 36), R(H + "sec10_monorepo.tex", 39), R(H + "sec10_monorepo.tex", 42)],
  "Pin the 64-byte tail, not the 73-byte value. An OstrakonHash's first nine bytes (timestamp, variant, counter) are producer-local metadata ... Compare the 64-byte SHAKE-256 tail (hash_only, or verify, which compares only the tail).",
  "interop", None, "code", ALL4,
  "Seal content; decrypt; compare hash_only(plaintext) with a tail pinned from an OstrakonHash produced earlier by another generator (different header) in constant time -> equal; verify(pinned_73_bytes, plaintext) true; flip one plaintext byte -> false. Form (b): hash_only(envelope) equals a pinned SHAKE-256(envelope, 64).",
  "tail comparison succeeds across headers; tamper detected")

C("umbrella",
  [R(U + "sec04_canonical_patterns.tex", 108), R(U + "sec07_threat_model_overview.tex", 48)],
  "Sign with one of: SSHSIG (ssh-keygen -Y sign with a dedicated namespace), CMS (detached SignedData), or OpenPGP (detached signature). Each gives domain separation, key identification and existing verification tooling ... ML-DSA where a post-quantum signature is required and the signer implements it, Ed25519 otherwise.",
  "standard-fact", "E4/pq-claims-0", "citation", NONE,
  "Check the SSHSIG (OpenSSH PROTOCOL.sshsig), RFC 5652 and RFC 9580 for namespace/domain separation and key identification. Note that 'Ed25519 otherwise' conflicts with the repository's post-quantum rule (CLAUDE.md invariant 9 rule 2: a classical signature only beside a post-quantum one).",
  "as stated (signers); Ed25519 fallback now against policy",
  "Sign provenance statements with an established signer (SSHSIG, CMS or OpenPGP) using ML-DSA, or a hybrid that includes ML-DSA.")

C("umbrella",
  [R(U + "sec04_canonical_patterns.tex", 119), R(U + "sec04_canonical_patterns.tex", 120)],
  "OstrakonID is exactly 41 bytes; OstrakonHash is exactly 73 bytes; OstrakonSeal's header is exactly 16 bytes. ... A 41-byte buffer whose variant byte is 0x03 is not a OstrakonID; it is a malformed input that the OstrakonID decoder rejects (and the OstrakonHash decoder also rejects, because the length is wrong).",
  "security-property", None, "code", ALL4,
  "Feed a 41-byte buffer with byte 6 = 0x03 to the ID decoder (UNKNOWN_VARIANT) and the Hash decoder (length error); feed 40/42-byte and 72/74-byte buffers to ID/Hash decoders (length errors); a 15-byte buffer to Seal peek_header (truncation).",
  "all rejected with the stated classes")

C("umbrella",
  [R(U + "sec05_polyglot_discipline.tex", 4), R(U + "sec05_polyglot_discipline.tex", 21), R(U + "sec06_conformance_and_ci.tex", 4),
   R(H + "sec10_monorepo.tex", 70), R(U + "sec08_roadmap.tex", 14), R(U + "sec08_roadmap.tex", 15)],
  "Every ostrakon project ships byte-identical reference implementations in eight languages, all consumed by the same cross-language KAT harness.",
  "interop", None, "code", ALL4,
  "Cross-production matrix within the four languages: each language generates 1,000 OstrakonIDs, 1,000 OstrakonHashes (fixed contents) and 100 OstrakonSeal envelopes; every other language decodes / verifies / decrypts them byte-identically (hash tails equal across languages for the same content). OstrakonMark records/text in Rust, Go, Python only; Seal 0x06 excludes Java.",
  "byte-identical across all pairs")

C("umbrella",
  [R(U + "sec05_polyglot_discipline.tex", 33), R(U + "sec07_threat_model_overview.tex", 34), R(U + "sec08_roadmap.tex", 52)],
  "Rust: #![forbid(unsafe_code)]; tests the safety story. ... No unsafe Rust, no cgo, no new FFI. Implementations are pure within their language.",
  "security-property", None, "code", ["rust", "go"],
  "Rust: assert every ostrakon crate root (lib.rs) carries #![forbid(unsafe_code)] and the workspace builds; Go: go list -f '{{.CgoFiles}}' is empty for every ostrakon package and CGO_ENABLED=0 go test ./... passes.",
  "forbid(unsafe_code) everywhere; no cgo")

C("umbrella",
  [R(U + "sec05_polyglot_discipline.tex", 32), R(U + "sec05_polyglot_discipline.tex", 33)],
  "Go: Stdlib-heavy port; tests that the spec is implementable using only stdlib + audited deps. Rust: Strongest constant-time toolchain.",
  "opinion", None, "none", NONE,
  "'audited deps' and 'strongest constant-time toolchain' are unsupported.",
  "n/a",
  "Go uses the standard library plus golang.org/x/crypto (pinned); Rust forbids unsafe code in the ostrakon crates.")

C("umbrella",
  [R(U + "sec01b_why.tex", 25), R(U + "sec07_threat_model_overview.tex", 16), R(U + "sec07_threat_model_overview.tex", 17),
   R(U + "sec07_threat_model_overview.tex", 23), R(U + "sec07_threat_model_overview.tex", 25), R(S + "sec01b_why.tex", 8),
   R(U + "sec08_roadmap.tex", 59)],
  "OstrakonID (256-bit tail) and OstrakonHash (512-bit SHAKE-256 tail) are sized for the same post-quantum horizon, so the identifier, the content address, and the ciphertext all remain hard targets together. ... ostrakon sizes every field for that horizon.",
  "security-property", "E11/pq-claims-13", "none", NONE,
  "Retracted: only OstrakonSeal's ML-KEM key transport answers a quantum threat.",
  "retracted",
  "Only OstrakonSeal answers a quantum threat (ML-KEM-1024 key transport, conditionally); OstrakonID and OstrakonHash are wider classical constructions, and OstrakonSeal is the only project that makes a confidentiality claim.")

C("umbrella",
  [R(U + "sec07_threat_model_overview.tex", 32)],
  "OS CSPRNG only. Where randomness is needed (OstrakonID's 32-byte tail; OstrakonSeal's ML-KEM Encaps randomness and X25519 ephemeral keygen for hybrid), it comes from the OS CSPRNG ... No userspace PRNG, no fallback. OstrakonHash has no random field and is exempt.",
  "security-property", None, "code", ALL4,
  "Run tools/invariants/check_csprng_apis.py; in test builds, route the CSPRNG seam to a recorder and assert every random byte in an OstrakonID tail and in a Seal encrypt call came through it; make the seam fail and assert an error with no output (no fallback). Note the Seal C family now uses OpenSSL's OS-seeded DRBG (TSEAL-00093).",
  "all randomness from the OS source; failure -> error, no output")

C("umbrella",
  [R(U + "sec07_threat_model_overview.tex", 41)],
  "OstrakonID and OstrakonHash are public artifacts with no secret-dependent control flow. Side-channel attacks on the generator recover, at most, content the attacker may already have submitted (OstrakonHash) or the rate of identifier generation (OstrakonID).",
  "security-property", None, "none", NONE,
  "Untested argument; the ID tail is secret until published, so timing of the generator is not obviously irrelevant.",
  "n/a",
  "OstrakonID and OstrakonHash hold no keys; their outputs are meant to be public.")

C("umbrella",
  [R(U + "sec08_roadmap.tex", 60)],
  "OstrakonSeal's KDF schedule would also need revision because HKDF-SHA3-256 depends on SHAKE-256.",
  "standard-fact", None, "citation", NONE,
  "FIPS 202: SHA3-256 and SHAKE256 are distinct functions (different padding/domain bits and capacity) that share the Keccak-f[1600] permutation.",
  "depends on SHAKE-256 (claim)",
  "OstrakonSeal's KDF (HKDF-SHA3-256) and OstrakonHash (SHAKE-256) share the Keccak-f[1600] permutation; a break of the permutation would affect both.")

C("umbrella",
  [R(U + "sec02_three_projects.tex", 48), R(U + "sec02_three_projects.tex", 50), R(H + "sec10_monorepo.tex", 59),
   R(H + "sec10_monorepo.tex", 61)],
  "common/c/keccak.{h,c} ...: SHAKE-256/Keccak. Used by OstrakonHash (tail computation) and OstrakonSeal (HKDF salt derivation; hybrid suite combiner). ... common/c/random.{h,c}: OS CSPRNG wrapper. Used by OstrakonID (random tail) and OstrakonSeal (ML-KEM Encaps randomness, X25519 ephemeral keygen).",
  "standard-fact", None, "citation", NONE,
  "Check the build files: per CLAUDE.md, keccak.c is used by OstrakonHash only (Seal's C HKDF uses hkdf_sha3.c over the shared keccak_f1600.h), and random.c by OstrakonID only (the Seal C family uses OpenSSL's DRBG, TSEAL-00093).",
  "stale",
  "common/c: keccak.c (OstrakonHash), random.c (OstrakonID), hkdf_sha3.c (OstrakonSeal); one Keccak-f[1600] permutation in keccak_f1600.h shared by keccak.c and hkdf_sha3.c.")

C("umbrella",
  [R(U + "sec07_threat_model_overview.tex", 56), R(U + "sec08_roadmap.tex", 14), R(U + "sec08_roadmap.tex", 15), R(U + "sec08_roadmap.tex", 16),
   R(U + "sec08_roadmap.tex", 45), R(U + "sec05_polyglot_discipline.tex", 41), R(U + "sec01_tldr.tex", 19),
   R(U + "sec09_appendices.tex", 108), R(U + "sec09_appendices.tex", 109), R(U + "sec09_appendices.tex", 110)],
  "Dated release and document metadata: OstrakonID v1.1, OstrakonHash v1.0, OstrakonSeal v1.3 (+hybrid); six open audit items, four remaining; pqsign as variant byte 0x05?; OstrakonID 46-page, OstrakonHash 21-page, OstrakonSeal 26-page documents; 14-/10-/14-section specs.",
  "standard-fact", None, "citation", NONE,
  "Stale: packages are 0.9.1 (docs/versioning.md), 0x05 is OstrakonMark, page counts changed with TESS-00045.",
  "stale",
  "Drop version and page-count statements from prose; link docs/versioning.md and REGISTRY.md.")

C("umbrella",
  [R(U + "sec01b_why.tex", 63), R(U + "sec01_tldr.tex", 15), R(U + "sec08_roadmap.tex", 65)],
  "Adopting all three is one mental model and one dependency surface --- not three disjoint libraries ... The three projects exist as siblings, not as a layered cake. ... ostrakon is intended to outlive any individual deployment.",
  "opinion", None, "none", NONE,
  "Positioning; 'one dependency surface' contradicts the independence claim (each project is a separate package).",
  "n/a",
  "The formats are separate packages that share only the variant-byte registry and the conformance harness.")

with open(OUT, "w", encoding="utf-8") as fh:
    json.dump({"claims": claims}, fh, indent=2, ensure_ascii=False)
    fh.write("\n")
print(len(claims))
