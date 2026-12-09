# pqc-forum announcement — draft

TESS-00086. Draft for the owner to send by following [GUIDE.md](GUIDE.md). Send as plain text to
`pqc-forum@list.nist.gov`. Before sending: replace every `<COMMIT>` with the pinned 40-character
hash (step 5), replace `<your name>` (step 7), delete the bracketed IETF line if the IETF
report has not gone out (step 2), and fill in or delete the bracketed ePrint line (step 3). Remove nothing else without re-checking the claim table below.

## Subject

```text
Ostrakon: polyglot ML-KEM-1024 envelope (v1) and HPKE-PQ draft (v2) with shared KATs - reviewers wanted
```

## Body

```text
Hello all,

I maintain Ostrakon, an Apache-2.0, specification-first set of data formats
with implementations in several languages that must reproduce one set of
known-answer vectors byte for byte. I am posting here to find implementers
willing to review parts of it. Nothing has had an external review, nothing is
released or published to a registry (packages are 0.9.x), and it should not
protect anything that matters yet.

The part most relevant to this list is OstrakonSeal:

- v1 (frozen wire format): ML-KEM-1024 (FIPS 203) + AES-256-GCM or
  ChaCha20-Poly1305, keys from HKDF-SHA3-256, and a 32-byte key-commitment
  tag (encrypt-then-HMAC-SHA3-256; the repo calls it "UtC", but it is not
  the Bellare-Hoang transform; collision strength is NIST category 2).
  ML-KEM comes from one pinned library per language: OpenSSL 3.5+ (C),
  Go crypto/mlkem, RustCrypto ml-kem, pyca/cryptography, SunJCE (JDK 24+),
  @noble/post-quantum. Frozen, append-only KAT vectors are checked across
  Python, Go, Rust and C by one harness; the other ports check them in their
  own test suites.
- A decapsulator contract for KMS/HSM custody: KEM ciphertext in, 32-byte
  shared secret out, FIPS 203 implicit rejection required, a distinct
  custody-failure error. Example back ends refuse to run unless the TLS
  session negotiated an ML-KEM group.
- v2 (DRAFT, may change): multi-recipient HPKE (RFC 9180) with ML-KEM-1024
  (KEM 0x0042) or MLKEM1024-P384 (KEM 0x0051, draft-ietf-hpke-pq-05),
  a 64-byte HMAC-SHA-512 header MAC as key commitment,
  c2sp.org/chunked-encryption payload, an optional ML-DSA-87 signer trailer
  inside the ciphertext, and expiring epoch keys. Seven ports (Python, Go,
  Rust, C with a C++ wrapper, TypeScript, Java) implement both profiles;
  Python, Go, Rust and C seal and open each other's envelopes in a cross-port
  matrix, and the implementations test against the pinned draft-05 KEM
  0x0051 vector.
  [IETF HPKE interop report: <archive URL>]
  [ePrint: <URL>]
- The release workflow signs SHA256SUMS with pure ML-DSA-87 (Go
  crypto/mldsa, verified again with OpenSSL); an unpublished draft 0.9.0
  release carries that signature; nothing is published, tagged or on a
  registry.

What it does not claim: v1 has no sender authentication and no forward
secrecy; nothing is FIPS 140-3 validated; no v1 suite is CNSA 2.0-compliant;
only the C path has constant-time evidence (Valgrind-based), Rust and Go
follow the rule unmeasured, and Python, TypeScript and Java are not verified
constant-time; side channels beyond software timing are out of scope.

Where review would help most:

1. ML-KEM / ML-DSA use in each port: implicit rejection and the single
   decryption-error class on the decrypt path, and how each port calls its
   pinned library.
2. The v2 KEM 0x0051 composition in the C, Rust, TypeScript and Java ports,
   which is written by hand over OpenSSL, RustCrypto, @noble and SunEC (Go
   uses crypto/hpke; Python uses pyca/cryptography's HPKE).
3. The decapsulator contract (whitepaper section 11, SPEC-v2 section 14).
4. The v2 composition argument and the 19 open questions in SPEC-v2
   section 22, especially Q18 (the multi-user, multi-challenge bound).

Repository (pinned):  https://github.com/barum/ostrakon/tree/<COMMIT>
OstrakonSeal README:  https://github.com/barum/ostrakon/blob/<COMMIT>/ostrakon-seal/README.md
v2 draft spec:        https://github.com/barum/ostrakon/blob/<COMMIT>/ostrakon-seal/SPEC-v2.md
Composition argument: https://github.com/barum/ostrakon/blob/<COMMIT>/ostrakon-seal/docs/v2-security-argument.md
Claims and gaps:      https://github.com/barum/ostrakon/blob/<COMMIT>/SECURITY.md

Replies here, issues on the repository, or private reports through the
GitHub Security tab (see SECURITY.md) are all welcome. If you review
anything, I would like to credit you, with your permission.

Thank you,
<your name>
```

## Claim table (re-check at the pinned commit, GUIDE.md step 6)

| Claim in the post | Source in the repository |
|-------------------|--------------------------|
| Apache-2.0; packages 0.9.x; nothing released or published; no external review | [LICENSE](../../../LICENSE), [README.md](../../../README.md) banner, [tools/release/versions.toml](../../../tools/release/versions.toml), [distribution posture](../../decisions/2026-06-10-distribution-posture.md) |
| v1 primitives; the commitment tag is encrypt-then-HMAC, not Bellare–Hoang UtC; category 2 | [ostrakon-seal/README.md](../../../ostrakon-seal/README.md), [SECURITY.md](../../../SECURITY.md) post-quantum statement |
| One pinned ML-KEM library per language | [side-channel disclaimer](../../../ostrakon-seal/docs/side-channel-disclaimer.md), [CLAUDE.md](../../../CLAUDE.md) invariant 7 |
| Frozen vectors checked by the harness for Python, Go, Rust, C; other ports in-suite | [SECURITY.md](../../../SECURITY.md) support table ("Seal runner"), [ostrakon-seal/README.md](../../../ostrakon-seal/README.md) |
| Decapsulator contract; example back ends refuse a non-ML-KEM TLS group | [kms-decapsulator.md](../../../ostrakon-seal/docs/kms-decapsulator.md), [SECURITY.md](../../../SECURITY.md) "Key custody channel" row |
| v2 construction; both profiles in every v2 port; Python/Go/Rust/C matrix; draft-05 `0x0051` vector | [SPEC-v2.md](../../../ostrakon-seal/SPEC-v2.md), [SECURITY.md](../../../SECURITY.md) v2 code-status table, [profile `0x02` decision](../../decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md), [tools/conformance/seal_v2_matrix.py](../../../tools/conformance/seal_v2_matrix.py) |
| ML-DSA-87 release signature; only an unpublished draft 0.9.0 release carries it | [docs/release-signing.md](../../release-signing.md), [SECURITY.md](../../../SECURITY.md) "Release provenance" row |
| Non-claims: no sender auth, no FS, not FIPS-validated, not CNSA 2.0 | [ostrakon-seal/README.md](../../../ostrakon-seal/README.md) "What it does not do", [policy-profiles.md](../../../ostrakon-seal/docs/policy-profiles.md), [fips-deployment.md](../../../ostrakon-seal/docs/fips-deployment.md) |
| Constant-time status per port | [side-channel disclaimer](../../../ostrakon-seal/docs/side-channel-disclaimer.md) |
| 19 open questions in SPEC-v2 §22; Q18 | [SPEC-v2.md](../../../ostrakon-seal/SPEC-v2.md) §22 (Q1–Q19; Q19 (random access and the signer trailer) postdates the 2026-12-05 V2.12 packet, which lists only Q1–Q18 and gives the argument as 773 lines (828 now)), [V2.12 review packet](../../reviews/2026-12-05-ostrakon-seal-v2-v2.12-packet.md), [v2-security-argument.md](../../../ostrakon-seal/docs/v2-security-argument.md) §15 |

Notes on what the post leaves out on purpose: OstrakonID, OstrakonHash and OstrakonMark make no
post-quantum claim worth this list's time (OstrakonMark is experimental, and a decoded mark must not
be used as evidence); hybrid suite `0x06` is frozen legacy; conformance totals are never restated
(they live in [tools/conformance/expected.json](../../../tools/conformance/expected.json)). If
someone asks about them, use [reply-templates.md](reply-templates.md).
