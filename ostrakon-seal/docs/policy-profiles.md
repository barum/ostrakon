# OstrakonSeal policy profiles — pure ML-KEM vs EU hybrid

**Date:** 2026-06-10 · **Status:** decision record, **non-normative** (the wire spec is the
[whitepaper](../latex/OstrakonSeal_Whitepaper.pdf); this document only names suite selections for regulator regimes).
**Tickets:** TP-120 / TESS-00018.

Post-quantum regulators split on one question: pure ML-KEM, or hybrid with a classical KEM. OstrakonSeal ships both as
*separate, frozen suite bytes* — so the split becomes a selectable profile instead of a fork. This page names the two
profiles, states exactly which suites and languages satisfy each today, and records the honest caveats.

## Profile: `pq-only` — pure ML-KEM-1024 (suites `0x01` / `0x02`)

This profile was called `cnsa-2.0` until TSEAL-00054. It was renamed because **no OstrakonSeal v1 suite is
CNSA 2.0-compliant** (see below); the name claimed a compliance the format does not have.

The NSA's Commercial National Security Algorithm Suite 2.0 specifies **ML-KEM-1024** (FIPS 203,
<https://csrc.nist.gov/pubs/fips/203/final>) as its quantum-resistant KEM and **AES-256** for symmetric encryption
(CNSA 2.0 advisory: <https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF>). The CNSA
2.0 FAQ explicitly does **not** require hybridization and discourages it as added complexity for NSS use
(<https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF>).

- **Suite `0x01`** (ML-KEM-1024 + AES-256-GCM + UtC commit) uses CNSA 2.0's KEM at its mandated parameter set and
  AES-256, but it is **not** a CNSA 2.0 algorithm match: its HKDF and its UtC commitment (HMAC) are built on
  **SHA3-256**, and CNSA 2.0's hash is SHA-384/SHA-512. The suite is CNSA-*aligned* on the KEM only.
- **Suite `0x02`** (ML-KEM-1024 + ChaCha20-Poly1305 + UtC commit) additionally fails the symmetric requirement —
  ChaCha20-Poly1305 is not a CNSA algorithm. It is pure post-quantum for software-only callers.
- **Where CNSA 2.0 is required, do not use OstrakonSeal v1.** Use CMS with ML-KEM-1024
  ([RFC 9936](https://www.rfc-editor.org/rfc/rfc9936)) under the CNSA 2.0 profile your program mandates, from a
  FIPS 140-3 validated module. A CNSA 2.0 profile for OstrakonSeal is a v2 work item (remediation plan Phase 3A), not a
  v1 property.

Timeline context (per the CNSA 2.0 advisory and FAQ): NSA directed transition planning from 2022, expects new NSS
acquisitions to support and prefer CNSA 2.0 algorithms in the **2025–2027** window (varies by technology class, with
software/firmware signing first), and requires **all National Security Systems fully transitioned by 2033**. Adopters
selling into or adjacent to that pipeline need a CNSA 2.0-compliant format (see above), not this profile. FIPS-validation posture for the underlying
modules is a separate axis — see [fips-deployment.md](fips-deployment.md).

## Profile: `eu-hybrid` — X25519 + ML-KEM-1024 (suite `0x06`)

European agencies take the opposite position:

- **BSI TR-02102-1** (Germany, version 2026-01) recommends deploying ML-KEM only in **hybrid** combination with a
  classical key-establishment scheme during the transition
  (<https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.html>).
- **ANSSI** (France) mandates hybridization in its post-quantum transition phases — post-quantum algorithms must be
  combined with a recognized classical scheme so that security never falls below the pre-quantum baseline
  (<https://cyber.gouv.fr/en/publications/follow-position-paper-post-quantum-cryptography>).

**Suite `0x06`** (X25519 + ML-KEM-1024 + AES-256-GCM + UtC commit, SHAKE-256 combiner over both shared secrets and
both ciphertext halves) satisfies this posture: an attacker must break *both* X25519 and ML-KEM-1024 to recover the
session key, and the envelope keeps the 32-byte key-committing tag.

Per-language availability is the honest catch: suite `0x06` is implemented in Python, Go, Rust and C (all checked
by the conformance harness) and, at the library level only, in C++, TypeScript and the CPython extension (TSEAL-00030
to TSEAL-00032, TSEAL-00034). **Java rejects `0x06` as `UNKNOWN_SUITE`**, and its hybrid port (TSEAL-00033) is
**not planned**: Java is conformance-only for OstrakonSeal ([../../docs/NOT-DOING.md](../../docs/NOT-DOING.md)).
Per-port status: the [support table](../../SECURITY.md#support-table).

## Selection table

| Your regulator / regime                  | Profile    | Suite  | Languages available today (2026-12-05)        |
|------------------------------------------|------------|--------|-----------------------------------------------|
| NSA CNSA 2.0 / NSS pipeline (strict)     | —          | none   | No v1 suite qualifies — use CMS with ML-KEM-1024 (RFC 9936) |
| Pure PQ, software-only AEAD, no mandate  | `pq-only`  | `0x02` | All 8 — note: ChaCha20-Poly1305 is not CNSA/FIPS |
| BSI TR-02102-1 (Germany)                 | `eu-hybrid`| `0x06` | Python, Go, Rust, C, C++, TypeScript, CPython ext (not Java) |
| ANSSI (France)                           | `eu-hybrid`| `0x06` | Python, Go, Rust, C, C++, TypeScript, CPython ext (not Java) |
| No mandate; defense-in-depth preference  | `eu-hybrid`| `0x06` | Python, Go, Rust, C, C++, TypeScript, CPython ext (not Java) |
| No mandate; smallest envelope / simplest | `pq-only`  | `0x01` | All 8                                          |

The profile names are documentation-level tags today. A machine-readable conformance gate per profile (filtering KAT
runs by profile the way `hybrid_supported()` already filters by language) is future work and is not claimed here.

## Honest note: the ecosystem converged on ML-KEM-768 hybrids

Suite `0x06` uses ML-KEM-**1024** in its hybrid, deliberately diverging from where deployed hybrids converged:
TLS (`X25519MLKEM768`, <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>), X-Wing
(X25519 + ML-KEM-768, <https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/>), Signal's post-quantum
ratchet, and age's native post-quantum recipients all sit at the 768 parameter set. OstrakonSeal chose 1024 so that
every suite in the family shares one KEM parameter set — the parameter CNSA 2.0 specifies for its KEM — at the cost of larger artifacts and
zero wire interop with X-Wing-based stacks. The full rationale, costs, and the revisit trigger are recorded in
[xwing-divergence.md](xwing-divergence.md); the comparison against HPKE's PQ direction is in
[hpke-pq-comparison.md](hpke-pq-comparison.md).

## Related documents

- [fips-deployment.md](fips-deployment.md) — FIPS 140-3 validation posture per language.
- [xwing-divergence.md](xwing-divergence.md) — why suite `0x06` is not X-Wing.
- [hpke-pq-comparison.md](hpke-pq-comparison.md) — OstrakonSeal vs HPKE-PQ, age, CMS and MLS.
- [side-channel-disclaimer.md](side-channel-disclaimer.md) — what v1 mitigates, what it does not.
