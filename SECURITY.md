# Security Policy

Ostrakon is a specification-first, polyglot suite of post-quantum-era reference formats:
**OstrakonID** (41-byte identifier), **OstrakonHash** (73-byte SHAKE-256 content hash), and
**OstrakonSeal** (ML-KEM-1024 + AEAD encryption envelope). Because these are *reference
implementations of a wire specification*, the vulnerability surface is broader than ordinary
application code — see [What counts as a vulnerability](#what-counts-as-a-vulnerability-here).

## Reporting a vulnerability

**Canonical channel: GitHub private vulnerability reporting.**
Report privately via the repository's Security tab:

<https://github.com/barum/ostrakon/security/advisories>

Click "Report a vulnerability" and fill in the advisory form. This keeps the report private
between you and the maintainer until a fix and coordinated disclosure are ready.

**Fallback channel (if you cannot use GitHub):** email the maintainer directly at
<bsamani@samani.com> with the subject line prefix `[OSTRAKON SECURITY]`. Please include:

- the affected project(s) (`ostrakon-id/`, `ostrakon-hash/`, `ostrakon-seal/`, `ostrakon-mark/`, `common/`, `tools/`),
- the affected language port(s) and version/commit,
- a minimal reproduction (a hex-encoded wire artifact or KAT-style input/output pair is ideal),
- your assessment of impact (confidentiality / integrity / oracle / interoperability).

Please do **not** open a public GitHub issue, discussion, or pull request for anything you
believe is a security vulnerability.

## Supported scope

| Surface | Status | Security support |
|---------|--------|------------------|
| OstrakonSeal suites `0x01`/`0x02` in **Python, C, Go, Rust** | Reference surface | **Full** — fixes prioritized, advisories issued |
| OstrakonSeal hybrid suite `0x06` in **Python, C, Go, Rust** | Reference surface (4-way harness KAT) | **Full** — wire frozen; Java still rejects `0x06` (TSEAL-00033 backlog) |
| OstrakonSeal hybrid suite `0x06` in **C++, TypeScript, CPython ext** | Library-level (in-suite KAT; no harness runner) | Best-effort — byte-identical decode of frozen `hybrid_*.json` vectors |
| OstrakonID (`0x01`/`0x02`) and OstrakonHash (`0x03`) in Python, C, Go, Rust | Reference surface | **Full** |
| OstrakonID / OstrakonHash in **C++, TypeScript, Java, CPython ext** | Ports | **Best-effort** |
| OstrakonSeal in **Java** | Partial — suites `0x01`/`0x02` only; hybrid `0x06` rejects `UNKNOWN_SUITE` | Best-effort until TSEAL-00033 lands |
| OstrakonSeal in **C++, TypeScript, CPython ext** (suites `0x01`/`0x02`) | Library-level (no ostrakon-seal conformance runner) | Best-effort — in-suite tests; harness runs id + hash only |
| OstrakonMark (`0x05`) in **Rust, TypeScript, Python** | **Experimental, pre-1.0** — not in the harness or CI; accusation math known invalid (`mark-design-0`, `mark-design-1`, remediation Phase 4) | Best-effort — reports welcome; no advisories for known Phase 4 issues; a decoded mark MUST NOT be used as evidence |
| `tools/` conformance harness, build scripts, CI | Non-normative | Best-effort |

Only the latest release on `main` is supported. There are no maintained back-branches; fixes
land on `main` and ship with the next tagged release.

The required CI check, `verdict` (see the CI quick reference in [CLAUDE.md](CLAUDE.md)), runs
every port's unit suite and the conformance harness for all eight languages. Within that, the
OstrakonSeal conformance runners exist for Python, C, Go and Rust only — those four ports carry the
full cross-language KAT contract for OstrakonSeal (including hybrid `0x06`) and are where a report
gets the fastest turnaround.

## What counts as a vulnerability here

For a reference implementation of a wire format, we treat **all of the following** as
security-report-worthy, not just classic memory-safety or crypto breaks:

- **Wire-format ambiguity** — any input that two conforming implementations decode differently,
  or any encoder output another language's decoder rejects (or worse, mis-accepts).
- **Oracle splits** — any path in OstrakonSeal where distinct authentication-class failures
  (bad AEAD tag, bad commitment tag, bad KEM ciphertext, AD mismatch) become distinguishable to
  an attacker via error class, error message, or timing. The spec mandates a single
  `DecryptionError` class and a constant-time decrypt path.
- **CSPRNG misuse** — any randomness in any port that does not come from the OS CSPRNG
  (`os.urandom`, `getrandom`, `crypto/rand`, `OsRng`, `SecureRandom`, `crypto.getRandomValues`),
  any userspace-PRNG fallback, or any path that swallows a CSPRNG failure and emits output.
- **KAT / conformance divergence** — any case where a language port produces or accepts bytes
  that diverge from the committed conformance vectors or the Python reference.
- **Malleability** — accepting non-canonical encodings (e.g. Crockford high-bit overflow,
  reserved or foreign variant bytes `0x00`/`0x05` (OstrakonMark)/`0x06`–`0xFE`/`0xFF`, unknown suite bytes).
- **Commitment bypass** — any way to strip, forge, or bypass the 32-byte UtC commitment tag.
- **HLC monotonicity break** — accepting peer HLC values beyond the 60 s drift bound, or
  clamping instead of erroring.
- **Supply-chain issues** — vulnerable or unpinned versions of the pinned crypto dependencies
  (kyber-py, RustCrypto `ml-kem`, OpenSSL, `@noble/post-quantum`, etc.).
- **Post-quantum invariant breaks** — any classical-only public-key primitive outside an
  allow-listed hybrid path, any symmetric key shorter than 32 bytes, or any property in the
  [post-quantum statement](#post-quantum-statement-per-feature) below that the code does not
  actually deliver.
- Classic issues, of course: memory unsafety, timing side channels in secret-dependent code,
  key/plaintext leakage, dependency CVEs.

Out of scope: vulnerabilities requiring physical access or power/EM/DVFS/prefetcher side
channels (explicitly disclaimed in
[ostrakon-seal/docs/side-channel-disclaimer.md](ostrakon-seal/docs/side-channel-disclaimer.md)),
issues in third-party forks, and findings in example/bench code with no production path.

## Post-quantum safety (security invariant 9)

A feature is **post-quantum safe** when no property it claims can be broken by an attacker with a
cryptographically relevant quantum computer, now or retroactively (harvest-now, decrypt-later or
forge-later). Every feature in this repository is held to five rules
([CLAUDE.md](CLAUDE.md), security invariant 9):

1. **Key establishment and confidentiality use ML-KEM**, alone or in a hybrid with it. No
   classical-only key exchange anywhere secret material travels, including the channel to a key
   service or KMS.
2. **Authenticity, where offered, uses ML-DSA**, alone or in a hybrid with it. A classical
   signature may appear only alongside a post-quantum one. (No format here offers authenticity
   today; see the table.)
3. **Symmetric keys are 256-bit** (AES-256, ChaCha20, KMAC256, HMAC-SHA3-256 with 256-bit keys).
4. **Hash outputs used for collision resistance are at least 256 bits**, and the documentation
   states the resulting NIST category.
5. **Random identifiers draw at least 256 bits from the OS CSPRNG.**

**Enforcement.** [`tools/scripts/check-pq-invariant.sh`](tools/scripts/check-pq-invariant.sh)
scans every tracked source file and dependency manifest. Classical public-key APIs (X25519/X448,
ECDH, ECDSA, EdDSA, RSA, DSA, finite-field DH, NIST/SEC curves) fail the check unless the file and
the exact token are listed in
[`tools/scripts/pq-invariant-allowlist.txt`](tools/scripts/pq-invariant-allowlist.txt); today the
only allow-listed path is OstrakonSeal hybrid suite `0x06`, where X25519 sits beside ML-KEM-1024.
Named key-length constants below 32 bytes, byte-typed key buffers shorter than 32 bytes and
128/192-bit or legacy symmetric primitives (AES-128/192, KMAC128, 3DES, RC4, Blowfish) also fail;
the one exception is a published HMAC known-answer test. The scan is lexical: it catches the normal
ways such a primitive enters the code, not a deliberately hidden one. `--self-test` proves it can
fail. Allow-listing a new path is a `sec(...)` change that needs review.

### Post-quantum statement per feature

NIST categories as defined for the PQC process: 1 = AES-128 key search, 2 = SHA-256 collision,
3 = AES-192 key search, 4 = SHA-384 collision, 5 = AES-256 key search. "Online" means the attacker
can only test a guess by asking the system holding the secret, which gives Grover's algorithm
nothing to run on.

| Feature | Property claimed | Quantum attack considered | Resulting level | Assumption | Evidence |
|---|---|---|---|---|---|
| OstrakonID (`0x01`, `0x02`) | Unguessability of a given ID's 32-byte random tail | Grover search, which needs an offline predicate for a correct guess; guessing an ID is online | 256-bit classical; at least category 5 even if an offline predicate exists | OS CSPRNG output is uniform; timestamp, variant and counter are public and give no secrecy | Invariant 1; `RANDOM(32)` field in [ostrakon-id/CLAUDE.md](ostrakon-id/CLAUDE.md); no quantum-specific attack applies. Not a credential, not unforgeable |
| OstrakonID | Collision margin between independently generated IDs | None applies: IDs are not adversarially searched for collisions | about 2^128 IDs in one millisecond-and-counter slot before a 50% chance of one collision | As above | Same; a statistical margin, not a security level |
| OstrakonHash (`0x03`) | Collision resistance of the 64-byte SHAKE-256 tail | Brassard–Høyer–Tapp collision search (about 2^171 queries, with matching quantum memory) | 256-bit classical (birthday bound equals the 512-bit capacity bound); at least category 4, the highest collision category | No structural attack on Keccak-f[1600] | FIPS 202; SHAKE-256 from stdlib or `common/`; [ostrakon-hash/CLAUDE.md](ostrakon-hash/CLAUDE.md) |
| OstrakonHash | Preimage and second-preimage resistance of the tail | Grover search | 256-bit classical (capacity bound); category 5 | As above | As above. The 9-byte prefix (timestamp, variant, counter) is producer-local, unauthenticated and carries no security property: pin the 64-byte tail |
| OstrakonSeal suites `0x01`, `0x02` | Confidentiality (IND-CCA2) of the payload | Shor does not apply to Module-LWE; best known quantum lattice attacks | ML-KEM-1024: category 5 | Module-LWE stays hard; the recipient private key is never exposed (no forward secrecy); implementation is correct (Python's `kyber-py` is not constant-time) | FIPS 203; frozen KATs in `ostrakon-seal/conformance/vectors/`; [forward-secrecy.md](ostrakon-seal/docs/forward-secrecy.md) |
| OstrakonSeal hybrid suite `0x06` | Confidentiality if either component holds | Shor breaks X25519, so post-quantum security rests on ML-KEM-1024 alone; X25519 only covers a classical break of ML-KEM | Category 5 (from ML-KEM-1024) | As for `0x01`; the SHAKE-256 combiner is not a standardised one and omits the recipient X25519 key (remediation T9.9) | `hybrid_*.json` vectors; [xwing-divergence.md](ostrakon-seal/docs/xwing-divergence.md) |
| OstrakonSeal, all suites | AEAD confidentiality and integrity (AES-256-GCM or ChaCha20-Poly1305, 256-bit keys from HKDF-SHA3-256) | Grover key search; tag forgery is online | Category 5 for key recovery; forgery bounded by the 128-bit tag, online only | Fresh `K_session` per envelope; deterministic nonce never reused under one key | Invariant 8; frozen `decrypt.json` |
| OstrakonSeal, all suites | Key commitment (32-byte HMAC-SHA3-256 UtC tag) | Collision search on a 256-bit output | 128-bit classical collision resistance: **category 2**, below the KEM's category 5 (remediation TPQ.6; v2 uses a 64-byte MAC) | HMAC-SHA3-256 behaves as a collision-resistant function of its key | `commitment.json`; invariant 8 |
| OstrakonSeal, all suites | Harvest-now, decrypt-later resistance | Store ciphertext now, decrypt with a future quantum computer | Conditional: holds only while ML-KEM-1024 is unbroken **and** the recipient key is never exposed | No forward secrecy in v1 | [forward-secrecy.md](ostrakon-seal/docs/forward-secrecy.md) |
| OstrakonSeal | Sender authentication | — | **Not provided.** Anyone with the public key can seal. Sign with ML-DSA outside the envelope (remediation TPQ.5); classical-only signatures do not meet rule 2 | — | Invariant 8, stated non-properties |
| OstrakonSeal keyfile `.tseal-key-v1.1` | Confidentiality of the stored private key | Grover on the AES-256-GCM wrap key | Category 5 for the wrap key; the real bound is the passphrase entropy against Argon2id guessing | Passphrase has enough entropy | [ostrakon-seal/CLAUDE.md](ostrakon-seal/CLAUDE.md) (the Python keyfile and plugin are scheduled for removal, decision D5) |
| OstrakonMark (`0x05`, experimental) | Secrecy of the asset key; unlinkable codes (KMAC256, optional AES-256 FF1; keys at least 32 bytes) | Grover key search | About 128-bit quantum (category 5 reference) | Keys stay on the key service; never embedded | [ostrakon-mark/SPEC.md](ostrakon-mark/SPEC.md) §3, `SHORT_KEY` rejection; KMAC256 and FF1 pinned to NIST samples |
| OstrakonMark | Forgery resistance of an embedded code word | Grover needs an offline check; checking a word needs the key, so forgery is online | Limited classically by the short code and check tag (24–64-bit codes; a 12- or 16-bit check tag, so a random word passes with probability 2^-12 or 2^-16), not by quantum attacks | Key secrecy as above | [ostrakon-mark/SPEC.md](ostrakon-mark/SPEC.md) §4. The decode model is being redesigned (remediation T4.3) |
| OstrakonMark | Server-side binding tag (256-bit KMAC256) | Grover key search | Category 5 | Key secrecy | SPEC §4.3 |
| Release provenance (outside the formats) | Authenticity of release artifacts and tags | Shor forges ECDSA/Ed25519 signatures | **Not post-quantum today**: GitHub attestations and git signatures are classical | — | Remediation TPQ.4 adds ML-DSA-87 manifest signatures |
| Key custody channel (outside the formats) | Secrecy of a key fetched from a KMS or HSM | Harvest the TLS session now, break its classical key exchange later | **Not guaranteed today**: depends on the client negotiating a hybrid ML-KEM TLS group | — | Remediation TPQ.3 makes the decapsulator examples fail closed without one |

This table replaces any marketing claim of "quantum-safe" or "quantum-resistant" without a
property attached (remediation T3.4). Where a row and a project whitepaper disagree, the project
whitepaper is authoritative and the row is the bug; report it.

## Disclosure SLA

| Stage | Target |
|-------|--------|
| Acknowledgement of report | **72 hours** |
| Triage decision (accepted / declined / needs-info), severity assessment | **14 days** |
| Coordinated disclosure (advisory + fix published) | **90 days** by default |

This is a single-maintainer project; the SLA above is a good-faith commitment, not a contract.
If triage shows the fix needs a wire-format change (a new variant or suite byte, never an
in-place change), the 90-day window may be extended by mutual agreement — wire changes require
a whitepaper update and lockstep ports across all reference languages.

## Embargo process

1. Report arrives via the private channel; maintainer acknowledges within 72 hours.
2. Maintainer triages, reproduces (ideally as a failing conformance vector), and agrees on a
   severity and a target disclosure date with the reporter — 90 days from report by default.
3. Fix is developed privately. For cross-language issues, all affected reference-surface ports
   (Python, C, Go, Rust) are fixed in lockstep before disclosure; best-effort ports follow.
4. A GitHub Security Advisory is drafted, CVE requested through GitHub if warranted, and the
   reporter is credited (unless they prefer anonymity).
5. On the agreed date: fix merges to `main`, advisory publishes, a release-notes entry with a
   "Security considerations" section ships, and new negative conformance vectors pinning the
   fixed behavior are committed.
6. If the maintainer is unresponsive past the SLA, the reporter is free to disclose publicly —
   please say so in your report timeline.

We do not pay bounties. We do credit reporters in the advisory, the release notes, and the
relevant whitepaper acknowledgements.
