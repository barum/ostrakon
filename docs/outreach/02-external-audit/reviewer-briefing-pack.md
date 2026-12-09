# Reviewer briefing pack (day one)

> For the external reviewer. Prepared 2026-12-09 (TESS-00086). Review commit: `<40-hex commit>`.
> Every link below is relative to the repository root at that commit. If this page and a normative
> document disagree, the normative document wins (order in §1).

## 0. Read this first

- **What we ask of you** is in the RFP your contract references, and in detail in the review packet
  for your work package:
  - A1 (OstrakonSeal v2 spec and argument):
    [V2.12 packet](../../reviews/2026-12-05-ostrakon-seal-v2-v2.12-packet.md). Claims table §3,
    open questions §4, out of scope §5, deliverables and findings template §6.
  - B (OstrakonMark accusation analysis):
    [T4.11 packet](../../reviews/2026-12-05-ostrakon-mark-t4.11-packet.md).
  - A2 (implementation audit): this page, §4 and §5.
- **You are the first external reviewer.** Earlier reviews were internal, mostly by AI agent sessions
  (§7). Do not assume they found everything, and do not treat their conclusions as established.
- **Your report will be published** in `docs/reviews/` with your permission. How the project
  processes it is described in the [reviews README](../../reviews/README.md).

## 1. Authority order

1. The project whitepaper LaTeX under `<project>/latex/`. For OstrakonSeal v2, **SPEC-v2.md** is the
   normative text until the freeze. For OstrakonMark, SPEC.md and the LaTeX are normative together.
2. The Python reference (`<project>/python/`).
3. The C header, for OstrakonID and OstrakonHash only. For OstrakonSeal, C is a port, not an
   authority.
4. All other ports.

The project rule is that a cross-language disagreement is never resolved by changing the spec to
match the outlier. Every disagreement between ports is a finding.

## 2. Specifications and arguments

| Subject | Document |
|---------|----------|
| OstrakonSeal v1 (variant `0x04`, frozen) | [Whitepaper PDF](../../../ostrakon-seal/latex/OstrakonSeal_Whitepaper.pdf) and its LaTeX sources in [ostrakon-seal/latex/](../../../ostrakon-seal/latex/main.tex) (wire format `sec03`, ML-KEM binding `sec05`, hybrid `sec05b`, AEAD and commitment `sec06`, KDF and nonce `sec07`, failure modes `sec09`, side channels `sec10`, key custody `sec11`) |
| OstrakonSeal v2 (draft variant `0x06`) | [SPEC-v2.md](../../../ostrakon-seal/SPEC-v2.md): format §4–§14, errors §15, limits §16, labels §17, security table §18, observer view §19, open questions §22 |
| v2 composition argument | [v2-security-argument.md](../../../ostrakon-seal/docs/v2-security-argument.md): assumptions §3, Lemma 1 §4, claims §5–§13, non-claims §14, effect of open questions §15, issues found while writing §16 |
| v2 design decisions | [v2 decision record](../../decisions/2026-12-04-ostrakon-seal-v2.md) (D10, D13–D15), [profile `0x02` decision](../../decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md), [HPKE-PQ comparison](../../../ostrakon-seal/docs/hpke-pq-comparison.md), [X-Wing divergence of v1 `0x06`](../../../ostrakon-seal/docs/xwing-divergence.md) |
| OstrakonMark v0.2 | [SPEC.md](../../../ostrakon-mark/SPEC.md), [RATIONALE.md](../../../ostrakon-mark/RATIONALE.md), [whitepaper PDF](../../../ostrakon-mark/latex/OstrakonMark_Whitepaper.pdf) and its [LaTeX attribution section](../../../ostrakon-mark/latex/sec05_attribution.tex) |
| Variant and suite byte registry | [REGISTRY.md](../../../REGISTRY.md) |

## 3. Threat models and non-claims

- OstrakonSeal v1: [threat model](../../../ostrakon-seal/latex/sec02_threat_model.tex). There is
  **no sender authentication and no forward secrecy** in v1
  ([forward-secrecy.md](../../../ostrakon-seal/docs/forward-secrecy.md)).
- The [side-channel disclaimer](../../../ostrakon-seal/docs/side-channel-disclaimer.md) is normative.
  Only software timing is in scope. Power, EM, DVFS and prefetchers are out.
- OstrakonSeal v2: SPEC-v2 §18 ("Not claimed") and argument §2 and §14.
- Key custody: [kms-decapsulator.md](../../../ostrakon-seal/docs/kms-decapsulator.md) (the
  decapsulator contract, and the requirement for a post-quantum custody channel).
- OstrakonMark: [threat model](../../../ostrakon-mark/latex/sec02_threat_model.tex). A decoded mark
  **must not** be used as evidence until the Phase 4 exit.
- OstrakonID: [capability threat model](../../../ostrakon-id/docs/capability-threat-model.md).
  OstrakonHash: [threat model](../../../ostrakon-hash/latex/sec02_threat_model.tex).
- Project-wide: [SECURITY.md](../../../SECURITY.md), "What counts as a vulnerability here". It
  includes wire-format ambiguity between ports, oracle splits and malleability, not only classic
  bugs.

## 4. Security invariants (what the code promises)

The full text is the "Security invariants" section of the root `CLAUDE.md` (invariants 1–10).
OstrakonSeal's detail is in [ostrakon-seal/CLAUDE.md](../../../ostrakon-seal/CLAUDE.md) ("Hard
invariants" and "v2 hard invariants"). In brief:

1. **OS CSPRNG only.** No userspace PRNG and no silent fallback. In C, randomness comes from
   OpenSSL's OS-seeded DRBG, with long-term secrets drawn by `RAND_priv_bytes`.
2. **Constant-time comparison** of secret-correlated values, including the OstrakonMark binding tag.
3. **Reject every variant byte a decoder does not own.** `0x06` is draft, and every released
   decoder rejects it.
4. Crockford pad-bit guard (OstrakonID, OstrakonHash).
5. HLC drift bound and generators that never stall (OstrakonID, OstrakonHash, the seal sender
   context).
6. **No unsafe Rust, no cgo, no FFI shortcuts.** Test hooks exist only in test builds.
7. **Pinned crypto sources**, one per language. The list is invariant 7, and the policy is
   [supply-chain.md](../../supply-chain.md).
8. **OstrakonSeal:**
   - PQ-only suites `0x01`/`0x02`, plus hybrid `0x06` as frozen legacy.
   - A key-commitment tag on every envelope.
   - A single `DecryptionError` class.
   - The constant-time decrypt rule: one bitwise verdict, with structural errors returning early.
   - Deterministic, derived AEAD nonces.
   - Suite/key consistency, which is `BadKey`-class.
   - The decapsulator contract, with custody failure as a distinct class.
   - No key-on-disk format.
   - The v2 draft rules: header MAC verified before any payload byte; a fresh CSPRNG file key and
     salt; the signer trailer only inside the ciphertext; fresh epoch seeds; derived recipient kids;
     at most 4 tag-matching stanzas tried per identity.
9. **Post-quantum safety:** ML-KEM for key establishment, ML-DSA for authenticity, 256-bit symmetric
   keys, hash outputs of at least 256 bits for collision resistance. Classical public-key APIs are
   allowed only on allow-listed hybrid paths
   ([allow-list](../../../tools/scripts/pq-invariant-allowlist.txt)).
10. **OstrakonMark:** not evidence; scoring-only decode; no FIPS claim.

## 5. Code map (A2)

| Port | v1 | v2 draft | Primitive sources |
|------|----|----------|-------------------|
| Python (reference) | [ostrakon_seal.py](../../../ostrakon-seal/python/ostrakon_seal.py) | [ostrakon_seal_v2.py](../../../ostrakon-seal/python/ostrakon_seal_v2.py) | `cryptography` ≥ 51, stdlib |
| Go | [ostrakon_seal.go](../../../ostrakon-seal/go/ostrakon_seal.go), [key_id.go](../../../ostrakon-seal/go/key_id.go) | [go/v2/](../../../ostrakon-seal/go/v2/seal.go) (`sealv2.go`, `seal.go`, `chunked.go`, `epoch.go`, `decapsulator.go`, `random_access.go`) | Go standard library |
| Rust | [src/lib.rs](../../../ostrakon-seal/rust/src/lib.rs), [src/key_id.rs](../../../ostrakon-seal/rust/src/key_id.rs) | [src/v2/](../../../ostrakon-seal/rust/src/v2/mod.rs) (`mod.rs`, `hpke.rs`, `epoch.rs`, `random_access.rs`) | Pinned RustCrypto crates, `x25519-dalek`, `p384`, `getrandom`, `subtle`, `zeroize` |
| C | [ostrakon_seal.c](../../../ostrakon-seal/c/ostrakon_seal.c) / [.h](../../../ostrakon-seal/c/ostrakon_seal.h) | [ostrakon_seal_v2.c](../../../ostrakon-seal/c/ostrakon_seal_v2.c) / [.h](../../../ostrakon-seal/c/ostrakon_seal_v2.h) | OpenSSL ≥ 3.5 EVP; RFC 9180 key schedule and the KEM `0x0051` combiner written by hand; SHA3/HKDF in [common/c/hkdf_sha3.c](../../../common/c/hkdf_sha3.c) for v1 |

Tier and port status for every language is in the
[support table](../../../SECURITY.md#support-table). TypeScript and Java v2 ports exist (Tier 1 for
v2 under TSEAL-00093) but are outside A2 unless your contract says otherwise.

## 6. Build, test and the evidence you can rerun

```bash
bash tools/check/all.sh --list                                   # every check id
bash tools/check/all.sh --langs "python go rust c" unit harness  # Tier 1 unit suites + cross-language harness
bash tools/check/all.sh matrix                                   # OstrakonSeal v2 cross-port matrix
bash tools/check/all.sh --langs "python go rust c" canaries      # invariant-breaking mutants must be caught
bash tools/ct/memcheck.sh                                        # C-family constant-time evidence (needs Valgrind)
```

- OpenSSL ≥ 3.5 is needed for the C family. `all.sh` derives `OPENSSL_INCLUDE`, `OPENSSL_LIB` and
  `LD_LIBRARY_PATH` from `OPENSSL_PREFIX` or `pkg-config`.
- Skip languages in the harness with `OSTRAKON_CONFORMANCE_SKIP="cpython java"`.
- Conformance vectors: v1 (frozen, append-only) in
  [ostrakon-seal/conformance/vectors/](../../../ostrakon-seal/conformance/vectors/decrypt.json); v2
  draft (unfrozen) in
  [ostrakon-seal/conformance/vectors-v2-draft/](../../../ostrakon-seal/conformance/vectors-v2-draft/seal.json).
  The harness ([tools/conformance/](../../../tools/conformance/README.md)) pins the exact pass and
  skip counts in `expected.json`. Read that file for totals rather than any prose figure.
- Upstream test vectors (NIST ACVP, Wycheproof, draft-ietf-hpke-pq-05) are pinned by commit and
  hash in [tools/upstream-vectors/manifest.json](../../../tools/upstream-vectors/manifest.json).
- Canary manifest: [tools/invariants/canaries.toml](../../../tools/invariants/canaries.toml).
- Constant-time harness sources: [tools/ct/](../../../tools/ct/memcheck.sh). Python, Go, Rust,
  TypeScript and Java are **not** measured.

## 7. Prior internal reviews (context only, not external)

| Record | Scope | Nature |
|--------|-------|--------|
| [v2 internal AI adversarial review](../../reviews/2026-12-05-v2-internal-ai-review.md) | SPEC-v2, the argument, six v2 ports | AI agent sessions. Findings fixed in TSEAL-00102 |
| [v1 Go review](../../../ostrakon-seal/docs/reviews/2026-12-05-go.md), [v1 Rust review](../../../ostrakon-seal/docs/reviews/2026-12-05-rust.md) | v1 only, line by line | AI agent sessions (TSEAL-00080) |
| [security-audit-v1.2.md](../../../ostrakon-seal/docs/security-audit-v1.2.md) | v1.2 snapshot (2026-05-21) | Internal, superseded, kept as history |
| [Remediation plan 2026-12-04](../../remediation-plan-2026-12-04.md), Appendix A | 207 findings across the repository | Internal audit register |

## 8. Known gaps (stated by the project, not findings to rediscover)

From [SECURITY.md, post-quantum statement](../../../SECURITY.md#post-quantum-statement-per-feature)
and the seal docs:

- v1 has no sender authentication and no forward secrecy. Harvest-now, decrypt-later resistance is
  conditional on ML-KEM-1024 holding and the key never being exposed.
- The v1 key-commitment tag is 32 bytes: category 2 collision resistance, below the KEM's category 5.
  v2 uses a 64-byte MAC.
- The combiner of hybrid suite `0x06` is non-standard and omits the recipient X25519 key. It is
  frozen legacy, and v2 profile `0x02` is its successor.
- Constant-time behaviour is measured for the C family only. Python, TypeScript and Java are not
  verified constant-time. Go and Rust follow the rule but are unmeasured.
- v2 claims no security level until the freeze. Profile `0x02` depends on an Internet-Draft.
- KMS custody channels are checked for a post-quantum TLS group in the examples only, not by the
  library.
- No OstrakonSeal code is FIPS-validated, and no suite is CNSA 2.0-compliant.

Findings that show any of these gaps is **worse than stated** are in scope.

## 9. Open questions

- OstrakonSeal v2: Q1–Q19 in SPEC-v2 §22. Load-bearing: Q1, Q2, Q7, Q8, Q16, Q17, Q18. Which claim
  each one affects is in argument §15 and the packet's §4. Q19 (random access and the signer trailer) postdates the 2026-12-05 V2.12 packet, which lists only Q1–Q18 and gives the argument as 773 lines (828 now).
- OstrakonMark: the SPEC §15 items, restated in the T4.11 packet's §5.
- Project-level: none is asked of you. Export control and trademark are owner items.

## 10. Working with the project

- One maintainer. Questions go to `<your name>` through `<agreed channel>`. Expected reply time:
  `<N>` working days.
- Report security findings privately, as agreed in the contract and in
  [SECURITY.md](../../../SECURITY.md#reporting-a-vulnerability). Do not open public issues for them.
- If in-scope files change during the review, you will receive the `git diff` against the review
  commit.
