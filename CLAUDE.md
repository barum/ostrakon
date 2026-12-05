# CLAUDE.md

Guidance for Claude Code (claude.ai/code) working in the **ostrakon** repository.

## What this repo is

`ostrakon` is a **specification-first, polyglot monorepo** that houses a family of post-quantum-era reference projects. Each project under this root is an independent spec with its own normative wire format, its own polyglot reference implementations, and its own whitepaper:

- **[ostrakon-id/](ostrakon-id/)** — a 41-byte sortable identifier format (Standard + HLC variants). See [ostrakon-id/CLAUDE.md](ostrakon-id/CLAUDE.md).
- **[ostrakon-hash/](ostrakon-hash/)** — a 73-byte SHAKE-256 content hash format. See [ostrakon-hash/CLAUDE.md](ostrakon-hash/CLAUDE.md).
- **[ostrakon-seal/](ostrakon-seal/)** — a post-quantum encryption envelope format (ML-KEM-1024 + AES-256-GCM + UtC commit). See [ostrakon-seal/CLAUDE.md](ostrakon-seal/CLAUDE.md).
- **[ostrakon-mark/](ostrakon-mark/)** — a keyed compact forensic mark (KMAC256 Feistel or FF1 permutation of an allocation index; 16-byte storage record under variant `0x05`). **Experimental, pre-1.0, conditionally admitted** ([decision](docs/decisions/2026-12-04-tesseramark-admission.md)); a decoded mark MUST NOT be used as the basis of an accusation; the Python reference implements spec v0.2, Rust and TypeScript still v0; its unit suites run in the `verdict` gate but it is not in the conformance harness yet (T4.8, remediation Phase 4). See [ostrakon-mark/CLAUDE.md](ostrakon-mark/CLAUDE.md).
- **[common/](common/)** — shared *library* primitives used by more than one project (C under `common/c/`: Keccak/SHAKE-256, the OS-CSPRNG wrapper `random.c`, and SHA3-256 / HMAC-SHA3-256 / HKDF-SHA3-256 in `hkdf_sha3.{h,c}` with the TESS-00059 contract — limits checked before arithmetic, `NULL, 0` is the empty input, key material wiped — documented in [common/README.md](common/README.md); Java Keccak under `common/java/`; the C++ ports compile `common/c/keccak.c` directly — there is no separate `common/cpp/`).
- **[tools/](tools/)** — cross-project conformance harness. Not part of any project's normative surface.

When working inside a project, treat its `CLAUDE.md` as authoritative for that project's invariants. This umbrella file only covers things that span projects.

### Name (renamed from Tessera on 2026-12-04, TESS-00039)

The project family was renamed by owner decision D2; see [docs/decisions/2026-12-04-rename-to-ostrakon.md](docs/decisions/2026-12-04-rename-to-ostrakon.md). The mechanical rename is [tools/scripts/rename-to-ostrakon.py](tools/scripts/rename-to-ostrakon.py) (idempotent; a dry run on a clean tree reports 0 edits). The old name survives **on purpose** in these places only — never "fix" them:

- **Frozen wire labels**: the OstrakonMark KMAC/SHAKE customization strings (`"TesseraMark v1"`, `"TesseraMark v1 asset tag"`, and the `" asset key"` / `" subkey"` suffixes), the ML-KEM cross-check domain in `tools/scripts/cross-check-mlkem-vectors.py`, and the OstrakonHash interop example payload. They feed a hash or KDF; code lines carry the comment `frozen wire label (pre-rename name kept on purpose)`. (The OstrakonSeal `"pqcrypt v1 ..."` labels predate both renames.)
- **Conformance vectors**: contents byte-identical and file names kept (`tessera_hash_*.json`, the `tessera_hash_*` op names, the generators' `doc` strings marked `frozen vector content`). Only their project directories moved; `check-vector-freeze.sh` (via the `[[project_move]]` entries in `tools/conformance/freeze-exceptions.toml`) and `expected.py grow` map the old directories to the new ones.
- **History**: release notes, CHANGELOG indexes, decision records, the remediation plans and the v1.2 seal audit keep their prose and file names.
- **External names**: `transparency-dev/tessera`, an unrelated project.
- **Binary artifacts** (whitepaper PDFs, logo PNGs) were moved only; their contents still show the old name until the next rebuild/re-render. (The OstrakonID DOCX was deleted in TESS-00045.)

## Authority order (when sources disagree)

1. Project whitepaper (LaTeX under `<project>/latex/`, with the built `*_Whitepaper.pdf` tracked in that same `latex/` dir). There is no umbrella paper: the repo-root `latex/` and `Ostrakon_Whitepaper.pdf` were retired in TESS-00045 (owner decision D8); retracted claims are listed in [ERRATA.md](ERRATA.md).
2. Project Python reference (`<project>/python/<project>.py`) — readable canonical source.
3. Project C header (`<project>/c/<project>.h`) — canonical C ABI, field offsets, error codes **for OstrakonID and OstrakonHash only**, where C is a Tier 1 port. For OstrakonSeal, C is conformance-only: `ostrakon-seal/c/ostrakon_seal.h` defines the C port's own ABI (and the C++/CPython wrappers over it) and carries no authority over the Tier 1 ports. OstrakonMark has no C port.
4. All other ports follow — Tier 1 ports first (see the [support table](SECURITY.md#support-table)).

Never resolve a cross-language disagreement by changing the spec to match an outlier.

## Cross-project conventions

### Polyglot discipline

Ports are tiered (owner decision D4, 2026-12-04). The **single support table** — tier, platforms, minimum toolchain, seal runner, hybrid status and last line-by-line review per project × language — is in [SECURITY.md](SECURITY.md#support-table); do not restate it elsewhere.

- **Tier 1** (receives new behaviour): OstrakonID and OstrakonHash — Python, Go, Rust, C. OstrakonSeal — Python, Go, Rust. OstrakonMark — Python, Rust, Go (Go port pending, T4.10).
- **Conformance-only** (everything else: C++, TypeScript, Java, CPython ext for every format; C for OstrakonSeal; TypeScript for OstrakonMark): receives no new behaviour, MUST keep passing the frozen vectors it consumes today, or is removed by a decision record under `docs/decisions/`.
- The OstrakonID and OstrakonHash C++ ports are **independent implementations** (header-only; they include no OstrakonID/OstrakonHash C source — the Hash header links only the shared `common/c` Keccak). Only `ostrakon-seal/cpp` (and the seal CPython ext) wrap the C library.

When changing observable behavior:

1. **Spec first** — update `<project>/latex/` and rebuild the whitepaper.
2. **Python next** — land in `<project>/python/` as the readable reference.
3. **Port to every Tier 1 port of that format in lockstep** — wire output generated in one Tier 1 port MUST decode byte-identically in every other. New behaviour (new ops, suites, profiles, variants) lands **only** in Tier 1 ports; conformance-only ports do not gain it and must keep passing the frozen vectors they already consume (a vector file they do not implement is skipped for them by the harness allow-list, never faked). Adding new behaviour to a conformance-only port, or removing a port, needs a decision record.
4. **Conformance vectors** — regenerate `<project>/conformance/vectors/*.json` from the Python reference; commit verbatim. **Shipped vectors are frozen (append-only):** regeneration may add records or files but MUST NOT change any existing record's bytes — the vectors are the cross-language compatibility contract proving today's wire artifacts still decode tomorrow. `tools/scripts/check-vector-freeze.sh` enforces this as a path-independent record-set check (records keyed by project + file stem + record name, any JSON shape) against the merge base with `origin/main` by default, or `--last-tag`, or any ref; moving a file inside its project's vectors tree is fine, while editing, reshaping or removing a record fails. Removals pass only when listed in `tools/conformance/freeze-exceptions.toml` with a decision-record link; mutations are never exempt. OstrakonMark vectors are explicitly **pre-1.0, unfrozen** there until T4.7. Run it before committing regenerated vectors (TESS-00041; self-test `tools/scripts/tests/test-check-vector-freeze.sh`). The committed [.claude/settings.json](.claude/settings.json) denies Claude's file-edit tools on `/*/conformance/vectors/**` (regenerate through the generators instead) and its SessionStart hook prints the latest `conformance` workflow run on `main` (TESS-00043). These are **guard-rails, not controls**: shell commands, other tools and humans are not bound by them, and a user can override them locally. The freeze check and the `verdict` merge gate are the controls.
5. **Run the cross-language harness** — `bash tools/conformance/run.sh` must stay green. Skip languages locally with `OSTRAKON_CONFORMANCE_SKIP="cpython java"`.

Optimization PRs that only touch one language are fine and don't require porting, **as long as observable behavior is identical and KAT vectors still pass**.

### Branch and PR conventions

- Branch from `main` using: `<type>/<short-description>` (e.g., `feat/ostrakon-hash-keccak-vendoring`).
- One project per PR. Don't mix OstrakonID and OstrakonHash unless the change is genuinely cross-cutting (e.g., a `common/` extraction).
- Commit / PR title: `<type>(<TICKET>) - <short description>`. Ticket prefix names the project. Types: `feat|fix|docs|refactor|chore|sec`.
- Ticket prefixes (current vs historical — pre-rename prefixes are **closed**, never mint new ones):

  | Prefix | Project | Historical prefix (PQToolkit era) | Numbering |
  |--------|---------|-----------------------------------|-----------|
  | `TID-NNNNN` | ostrakon-id | `PQID-NNNNN` | continued (PQID-00016 → TID-00017) |
  | `THASH-NNNNN` | ostrakon-hash | `PQHASH-NNNNN` / "PQHash" | continued |
  | `TSEAL-NNNNN` | ostrakon-seal | `PQCK-NNNNN` | continued (PQCK-00035 → TSEAL-00036) |
  | `TMARK-NNNNN` | ostrakon-mark | — (post-rename project) | started at TMARK-00001 (`298f8dd`); registered by TMARK-00002 — see [docs/decisions/2026-12-04-tesseramark-admission.md](docs/decisions/2026-12-04-tesseramark-admission.md) |
  | `TESS-NNNNN` | umbrella / repo / CI / docs | `PQTK-NNNNN` | restarted at TESS-00001 with the rename |

  Historical IDs in old release notes and whitepaper changelogs are left as-is; forward-looking references use the
  current prefixes.
- PRs are squash-merged; one logical change per PR.

### Documentation surfaces (keep in lockstep)

Every behavior-changing PR updates:

1. **Project `CLAUDE.md`** when project invariants move.
2. **Project release notes** at `<project>/docs/release-notes/YYYY-MM-DD-<slug>.md`. Required sections: Summary, Wire/API changes, Migration guidance, Test plan, Rollback. Add an entry to the project's rolling `docs/release-notes/CHANGELOG.md` index (reverse-chronological).
3. **Whitepaper LaTeX** for any spec change. Rebuild and check in the produced `*_Whitepaper.pdf` artifact in that project's `latex/` dir. Each project tracks exactly one named `*_Whitepaper.pdf` in its `latex/` dir; `main.pdf` build outputs are ignored. The repo root tracks no whitepaper PDF (the umbrella paper was retired in TESS-00045); root copies are gitignored. Do not add comparison, positioning or scale-narrative chapters back to a whitepaper without a script or vector that checks their claims.
4. **README files** when the public surface area changes (root `README.md`, `<project>/README.md`, per-language READMEs).

If a change is purely internal with no operator/consumer impact, state it explicitly in the PR description: `release-notes: minimal — code-only refactor, identical wire behavior`.

### Shared code (`common/`)

Code lives in `common/<lang>/` only if **more than one project depends on it today**. Don't pre-emptively lift code there — duplication is cheaper than the wrong abstraction. When extracting:

- Package/namespace reflects `common/` location: Java `com.ostrakon.common`, Rust crate `ostrakon-common`, C headers vendored under `common/c/`.
- Every consuming project's build file references the shared source explicitly (no hidden include paths).
- Changes to `common/` require running tests in every consuming project.
- **Never re-vendor** Keccak/SHAKE-256 inside a project that has `common/` available. Python and Go use stdlib (`hashlib.shake_256`, `golang.org/x/crypto/sha3`); C, C++, Java use `common/`.

## Security invariants (do not silently break)

These are cross-cutting and apply to every project in this monorepo:

1. **OS CSPRNG only for randomness.** OstrakonID's 32-byte random tail MUST come from `getrandom` / `getentropy` / `BCryptGenRandom` / `os.urandom` / `SecureRandom` / `crypto.getRandomValues` / `/dev/urandom`. No userspace PRNG fallback, even a fast one. CSPRNG failure surfaces an error and produces no output.
2. **Constant-time discipline.** Where a comparison touches secret-correlated bytes, use constant-time equality. This is no longer forward-looking: OstrakonMark (`0x05`) is the family's first keyed variant, and its KMAC256 check tag and binding tag are secret-correlated, so they MUST be compared in constant time in every port. Rust (TMARK-00006: `split_word`, `verify_check`, `verify_binding`) and TypeScript (TMARK-00007: `splitWord` via `node:crypto` `timingSafeEqual`, `verifyBinding`) compare both tags in constant time, and so did the Python reference under v0 (TMARK-00008). The Python reference now implements spec v0.2 (TMARK-00009), which has no check tag: its only keyed tag is the 256-bit binding tag, compared by `Mark.verify_binding` via `hmac.compare_digest` (`split_word` / `verify_check` are gone from Python). New code must not compare a keyed tag with `==`. Flag any further variant byte or field that introduces secrets.
3. **Reject reserved variant bytes defensively.** The shared variant byte (offset 6 of every wire form — the only field all formats share) and the OstrakonSeal suite bytes are allocated in **[REGISTRY.md](REGISTRY.md)**, the single registry; do not restate its tables elsewhere, link to it. Assigned today: `0x01`/`0x02` OstrakonID, `0x03` OstrakonHash, `0x04` OstrakonSeal v1, `0x05` OstrakonMark; `0x06` is **draft** (OstrakonSeal v2, D13 — every released decoder rejects it); `0x00`/`0xFF` permanently reserved. Every decoder rejects every byte it does not own; `tools/registry/test_variant_registry.py` sweeps all 256 values through every Python decode entry point against the registry. New allocation = ABI break = owning spec update + `REGISTRY.md` edit + cross-rejection vectors in every project. **Moratorium:** no new variant or suite byte is allocated until 20 merges have passed through the required `verdict` gate (T1.3) and every audit high is closed; the sole exception is the OstrakonSeal v2 variant byte `0x06`, allocated with status *draft* and made permanent only at the V2.12 freeze ([docs/NOT-DOING.md](docs/NOT-DOING.md)).

4. **Crockford 2-bit guard.** A 66-char Crockford string carries 330 bits for a 328-bit (41-byte) value; the 2 stream-trailing pad bits — the **low 2 bits of the final character** — must be zero. Removing this check accepts non-canonical inputs. (OstrakonID only; OstrakonHash uses a 117-char Crockford with an analogous final-character pad-bit guard; OstrakonSeal v1 ships binary-only.)
5. **HLC drift bound.** `HLC_MAX_DRIFT_MS = 60_000`. Peer HLC > 60s ahead → hard error (`HLCDriftError`), never clamp. Relaxing this defeats the monotonicity guarantee.
6. **No unsafe Rust, no cgo, no FFI shortcuts.** Implementations are pure within their language. The OstrakonID CPython extension is implemented in C against `ostrakon_id_fast.py`'s API; the OstrakonSeal CPython extension currently wraps the C reference directly (`ostrakon-seal/cpython/ostrakon_seal_ext.c` compiles against `../c/ostrakon_seal.c`) — a `ostrakon_seal_fast.py` mirror is a planned v1.1 optimization, not an existing file. Do not add new FFI bridges without a security review note in the PR.
7. **Supply-chain hygiene.** No new third-party crypto dependencies — SHAKE-256/Keccak must come from stdlib (Python, Go) or the vendored `common/` source (C, C++, Java). ML-KEM-1024 in OstrakonSeal comes from one pinned verified implementation per language: **OpenSSL 3.5+ `EVP_PKEY` ML-KEM (encapsulate/decapsulate)** for C (not vendored mlkem-native), **RustCrypto `ml-kem` 0.3** for Rust, **stdlib `crypto/mlkem`** for Go (1.27+), **`cryptography` ≥ 51** for Python (`MLKEM1024PrivateKey.from_seed_bytes` / `decapsulate`, `MLKEM1024PublicKey.encapsulate`; import-time backend check; private keys are the 64-byte seed, 96 for hybrid `0x06` — TSEAL-00055; the OstrakonSeal **v2 draft** Python reference `ostrakon_seal_v2.py` (TSEAL-00065) takes every primitive from the same `cryptography` ≥ 51 pin plus the stdlib — HPKE with KEM `0x0042` ML-KEM-1024 and KEM `0x0051` MLKEM1024-P384, whose **P-384** half (`cryptography` `ec`) is the only classical public-key primitive in v2 and is allow-listed for v2 profile `0x02` only, ML-DSA-87, AES-256-GCM, HKDF-SHA384 — no new dependency), **SunJCE JEP 452** for Java (not BouncyCastle), **`@noble/post-quantum`** (exact pin 0.7.1) for TypeScript. **`kyber-py` ≥ 1.2.0** and **`pycryptodome` ≥ 4.7.0** are **generator-only** (`ostrakon-seal/python/requirements-generator.txt`): `ostrakon-seal/conformance/scripts/generate.py` uses kyber-py's seeded DRBG (`set_drbg_seed`, AES-256-CTR from pycryptodome) to derandomise encapsulation and to emit the expanded private-key form; the reference module never imports either and exposes no seeding hook. kyber-py is educational and not constant-time per its own README — never describe it as audited or hardened. CI installs the Python stack from the hash-pinned `ostrakon-seal/python/requirements-lock.txt`. Hybrid suite `0x06` adds one pinned X25519 source per language: **`x25519-dalek` 3** for Rust, **stdlib `crypto/ecdh`** for Go, **`cryptography`** for Python, **OpenSSL 3.5+ `EVP_PKEY_X25519`** for C (TSEAL-00030 — same pinned OpenSSL as ML-KEM, no new dependency); TS/Java X25519 source pins land alongside their hybrid ports. OstrakonSeal's Rust non-KEM crypto sources are likewise pinned: `sha3` 0.11 (0.12 moved SHAKE into a separate `shake` crate), `aes-gcm` 0.11, `chacha20poly1305` 0.11, `hmac` 0.13, `hkdf` 0.13, RustCrypto `sha2` 0.11 (SHA-384 for the key identifier `key_id` only, TSEAL-00058, owner decision D14), and `getrandom` =0.4.3 (exact pin) for OS randomness; OstrakonMark (`0x05`) sources per language: KMAC256 (SP 800-185) is built on cSHAKE256, from **RustCrypto `sha3` 0.10** for Rust (stays on 0.10 because later releases removed cSHAKE), for Python SHAKE256 from stdlib **`hashlib`** and cSHAKE256/KMAC256 from the minimal sponge in `ostrakon-mark/python/kmac.py` (a recorded exception, TMARK-00005: neither `hashlib` nor `cryptography` exposes cSHAKE; the permutation is checked against `hashlib.shake_256` at import, and the tests check NIST samples and, when installed, pycryptodome's KMAC256), stdlib cSHAKE256 for Go (T4.10 port), and the project's own Keccak in `ostrakon-mark/typescript/keccak.ts` for TypeScript (no third-party dependency); the optional FF1 mode (SP 800-38G, AES-256) uses **RustCrypto `aes` 0.9** for Rust, **`node:crypto`** AES for TypeScript, stdlib **`crypto/aes`** for Go and **`cryptography`** ≥ 51 AES-256 for Python (TMARK-00005; the pin OstrakonSeal already uses); Rust also depends on `zeroize` 1. Test-only sources added in wave 4 (no runtime dependency): the NIST **ACVP-Server** and **C2SP Wycheproof** vector subsets, each upstream file pinned by commit and SHA-256 in [tools/upstream-vectors/manifest.json](tools/upstream-vectors/manifest.json) and re-checked offline by `validator:upstream-vectors` (TESS-00053); stdlib **`crypto/mlkem/mlkemtest`** in Go's encrypt KAT test only (TSEAL-00063); the C2SP Wycheproof chunked-encryption (Cobblestone-256) subset for the v2 Python payload tests, pinned in the same manifest (TSEAL-00065); and **Valgrind** from the OS package manager for [tools/ct/memcheck.sh](tools/ct/memcheck.sh) (TSEAL-00064; a tool, not a build dependency, and not version-pinned). **Every pinned source is kept at its latest stable release** (owner rule, 2026-12-04): pins and lockfiles keep builds reproducible, and they are refreshed to the newest release rather than left to age; moving a pin is a `sec(...)` change that updates this list. New transitive dependencies on parsers, network clients, or randomness sources require explicit justification in the PR description.
8. **OstrakonSeal-specific invariants** (apply when touching `ostrakon-seal/`):
   - **PQ-only core promise.** Suites `0x01` and `0x02` are pure ML-KEM-1024. The hybrid suite `0x06` (X25519 + ML-KEM-1024, TSEAL-00021) is a *separate suite-byte allocation*, not a modification of `0x01`/`0x02`. Adding any further hybrid or PQ-only suite is *another* new suite byte, never an in-place change.
   - **Stated non-properties (TSEAL-00054).** v1 has **no sender authentication** and **no forward secrecy**; *harvest-now, decrypt-later* resistance is conditional on ML-KEM-1024 staying unbroken and the recipient key never being exposed; no v1 suite is CNSA 2.0-compliant (SHA3-256 KDF/commit) and no OstrakonSeal code is a FIPS-validated module. Docs must not claim otherwise ([ostrakon-seal/docs/forward-secrecy.md](ostrakon-seal/docs/forward-secrecy.md)).
   - **Key-committing AEAD.** Every OstrakonSeal envelope carries a 32-byte UtC commitment tag — including the hybrid suite `0x06`. Removing it is a spec break.
   - **Single `DecryptionError` class** for every authentication-class failure. No distinguishing-oracle splits.
   - **Constant-time decrypt rule** (TSEAL-00064, whitepaper §9): no secret-dependent timing. Every authentication-class check (KEM implicit-reject, nonce, AD, UtC commitment, AEAD tag) runs on every call that reaches decapsulation and feeds **one bitwise verdict**, the only secret-derived value the code branches on; secret-derived values are compared in constant time. Structural errors return early. There is **no** synthetic-key AEAD verify on structural failures and the synthetic-key timing pad is no longer required (ports may keep it; C dropped it). Evidence that can fail exists only for C (and C++/CPython, which wrap it): [tools/ct/memcheck.sh](tools/ct/memcheck.sh) (Valgrind Memcheck with the shared secrets marked undefined, two planted leaks that must be reported, callgrind counts across failure classes within 0.5 %), run by the manual `ct-evidence` job in `ostrakon-seal.yml`, not by `all.sh`. Rust and Go follow the rule unmeasured; Python, TypeScript and Java are **not verified constant-time** ([ostrakon-seal/docs/side-channel-disclaimer.md](ostrakon-seal/docs/side-channel-disclaimer.md)).
   - **Deterministic AEAD nonce** derived from `K_session` via HKDF-Expand. Never random. For hybrid `0x06`, `K_session` is the SHAKE-256 combiner output over both shared secrets (`ss_mlkem ‖ x_ss`) and both ciphertext halves (`ml_kem_ct ‖ x_eph_pk`) with the fixed label `"pqcrypt v1 hybrid combiner"` — a **frozen v1 wire tag**, not a rebrandable name, preserved verbatim across the rename.
   - **Suite/key consistency.** `encrypt()` MUST reject when `pub.suite != requested_suite`; `decrypt()` MUST reject when `priv.suite != header.suite`. Mismatch is `ErrBadKey`-class, not auth-class.
   - **No "Kyber" naming** leaking into public APIs. Use `ML-KEM-1024`. Hybrid public surface uses `X25519` and `ML-KEM-1024`, never "Kyber" or "ECDH" or "Curve25519" in user-facing names.
   - **Key custody is the decapsulator contract** (TSEAL-00059, whitepaper §11): KEM ciphertext in, 32-byte ML-KEM-1024 shared secret out, FIPS 203 implicit rejection required. Tier 1 entry points: Python `decrypt_with_decapsulator`, Go `DecryptWith` (stdlib `crypto.Decapsulator`), Rust `decrypt_with` (`Decapsulator` trait); suites `0x01`/`0x02` only (`0x06` is `BadKey`). A failing custodian is the distinct custody-failure class (`CustodyError` / `ErrCustody` / `Error::CustodyFailed`), never `DecryptionError`. KMS/HSM back ends must fail closed unless their channel negotiated a post-quantum group ([ostrakon-seal/docs/kms-decapsulator.md](ostrakon-seal/docs/kms-decapsulator.md)).
   - **No key-on-disk format** (TSEAL-00062, owner decision D5). OstrakonSeal ships no keyfile, passphrase wrap, plugin or CLI, and none may be reintroduced; key custody is the decapsulator contract above, with the seed kept in a KMS, HSM or secret manager ([ostrakon-seal/docs/kms-decapsulator.md](ostrakon-seal/docs/kms-decapsulator.md)).
   - **Side-channel disclaimer** ([ostrakon-seal/docs/side-channel-disclaimer.md](ostrakon-seal/docs/side-channel-disclaimer.md)) is normative: v1 mitigates software timing only; not power, EM, DVFS, prefetcher.
   - **v2 is a draft** (TSEAL-00061): [ostrakon-seal/SPEC-v2.md](ostrakon-seal/SPEC-v2.md) (draft-00) is the normative v2 text, with decision record [docs/decisions/2026-12-04-ostrakon-seal-v2.md](docs/decisions/2026-12-04-ostrakon-seal-v2.md) and the non-normative composition argument for external review [ostrakon-seal/docs/v2-security-argument.md](ostrakon-seal/docs/v2-security-argument.md) (TSEAL-00066). The only v2 code is the **Python draft reference** [ostrakon-seal/python/ostrakon_seal_v2.py](ostrakon-seal/python/ostrakon_seal_v2.py) (TSEAL-00065; tests `test_ostrakon_seal_v2.py`; not packaged; no v2 vectors). It does not yet import or export profile `0x02` seeds, epoch bundles (V2.8) or decapsulator identities (V2.9). Variant byte `0x06` stays **draft** in [REGISTRY.md](REGISTRY.md) and every released decoder keeps rejecting it; nothing is permanent until the V2.12 freeze, and until then SPEC-v2.md outranks the code. v2 labels use the `ostrakon` name and never reuse a frozen `"pqcrypt v1 …"` tag; v2 is built only in the Tier 1 ports (Python, Go, Rust), and its invariants join this list at V2.14.
   - **Polyglot hybrid coverage gate.** Hybrid suite `0x06` is a polyglot KAT contract. The harness-enforced 4-way byte-identical contract covers the four languages with an ostrakon-seal conformance runner: Python, Rust, Go, and **C (TSEAL-00030, 2026-06-13)**. Library-level hybrid additionally ships in **C++ (TSEAL-00031)**, **TypeScript (TSEAL-00032)**, and the **CPython ext (TSEAL-00034)** — each proven by an in-suite test that decodes the frozen `hybrid_*.json` vectors byte-identically, even though they have no ostrakon-seal conformance runner yet (so `hybrid_supported()` does not list them and the harness skips every seal vector for them). **Java is the sole port that MUST reject `0x06` as `UNKNOWN_SUITE`; its hybrid port (TSEAL-00033) is not planned — Java is conformance-only ([docs/NOT-DOING.md](docs/NOT-DOING.md)).** Skip enforcement is wired in [tools/conformance/run.sh:hybrid_supported()](tools/conformance/run.sh). Adding a language to the *harness* contract flips that table entry AND requires byte-identical KAT consumption; library-level support without a runner is verified by the language's own in-suite KAT test.
9. **Post-quantum safety (TESS-00047).** No property any feature claims may be breakable by a cryptographically relevant quantum computer, now or retroactively (harvest-now/decrypt-later, forge-later). Five rules: (1) key establishment and confidentiality use **ML-KEM**, alone or in a hybrid with it — no classical-only key exchange wherever secret material travels, including the channel to a KMS; (2) authenticity, where offered, uses **ML-DSA**, alone or in a hybrid — a classical signature only beside a post-quantum one; (3) **symmetric keys are 256-bit** (AES-256, ChaCha20, KMAC256, HMAC-SHA3-256 with 256-bit keys); (4) hash outputs used for **collision resistance are ≥ 256 bits** and the docs state the NIST category; (5) random identifiers draw **≥ 256 bits from the OS CSPRNG**. Enforced by [tools/scripts/check-pq-invariant.sh](tools/scripts/check-pq-invariant.sh): classical public-key APIs (X25519/X448, ECDH, ECDSA, EdDSA, RSA, DSA, DH, NIST/SEC curves) may appear only in files and tokens listed in [tools/scripts/pq-invariant-allowlist.txt](tools/scripts/pq-invariant-allowlist.txt) — today OstrakonSeal hybrid suite `0x06` in each port, plus the P-384 half of the v2 draft profile `0x02` in the Python v2 reference (TSEAL-00065) — and symmetric key constants/buffers below 32 bytes or AES-128/192, KMAC128 and legacy ciphers fail. Allow-listing a new path is a `sec(...)` change. The per-feature statement (property, quantum attack, NIST category, assumption, evidence) lives in [SECURITY.md](SECURITY.md#post-quantum-statement-per-feature); known gaps (no sender authentication, no forward secrecy, category-2 seal commitment, classical release signatures and KMS channel) are tracked there, not hidden.

10. **OstrakonMark-specific invariants** (apply when touching `ostrakon-mark/`; detail in [ostrakon-mark/CLAUDE.md](ostrakon-mark/CLAUDE.md)):
   - **Not evidence.** The v0 accusation probability ([ostrakon-mark/docs/spec-v0.md](ostrakon-mark/docs/spec-v0.md) §5.2) is invalid and the v0 whitening allows one-cycle re-stamping (`mark-design-0`, `mark-design-1`); the Rust and TypeScript ports still implement v0. A decoded or scored mark MUST NOT be used as the basis of an accusation (a v0.2 `Score` with `accusable=True` is not one); the experimental banners on `ostrakon-mark/SPEC.md` and `README.md` stay until the Phase 4 exit (T4.11).
   - **Spec v0.2 (draft, TMARK-00004) implements decode model D7 = option A:** `ostrakon-mark/SPEC.md` specifies profile MS40 (PROFILE byte `0x06`, not the variant byte) with per-session KMAC256 patterns, decode only by scoring a fixed candidate set with the independent-segment bound, no keyless direct decode and no check tag; two colluders are traced only for full-window captures, three or more are not. **The Python reference implements v0.2** (TMARK-00009: MS40, PRP MODE `0x01` KMAC256 Feistel / `0x02` FF1, the v0.2 record, scoring only) and `ostrakon-mark/python/test_v0_flaws.py` has flipped (its three properties pass against v0.2). **Rust and TypeScript still implement v0**; their suites read the last v0 vectors, kept unchanged as `*_v0.json`, until they are ported.
   - **No FIPS mode** (T4.4): FF1 stays only as PRP MODE `0x02` with the SP 800-38G limits; no OstrakonMark code makes a FIPS claim.
   - **Unpublishable until Phase 4 exits:** the Rust crate is `publish = false`, the npm package is `"private": true`, there is no Python package, and nothing is tagged.
   - **Pre-1.0 vectors.** `ostrakon-mark/conformance/vectors/` is the only vector directory that may still be rewritten (TMARK-00009 rewrote it for v0.2); it becomes append-only at T4.7.
   - **Frozen wire labels** `"TesseraMark v1 …"` keep the pre-rename name.

A change that affects any of the above is a **security-relevant change**: tag the PR `sec(...)`, add a "Security considerations" section to the release-notes entry, and request explicit review.

## Naming conventions

- Directories: lowercase, hyphen-separated.
- Shell scripts: lowercase, hyphen-separated, `.sh`; start with `#!/usr/bin/env bash` and `set -euo pipefail`.
- Python: lowercase, underscore-separated, `.py`; Python 3.11+ (oldest upstream-supported release); `argparse` for CLI.
- Markdown: ATX-style headings, fenced code blocks with language specifier, relative links within the repo.

## CI quick reference

**The merge gate is one check: `verdict`** (TESS-00040). It is the last job of `.github/workflows/conformance.yml` (on `pull_request`, push to `main`, manual dispatch), runs with `if: always()`, needs every other job in that workflow, and is red unless every blocking job succeeded. Every blocking job calls [`tools/check/all.sh`](tools/check/all.sh), so a local run checks what CI checks:

```bash
bash tools/check/all.sh                         # everything: lint, validators, unit, harness, canaries
bash tools/check/all.sh --langs "python go" unit harness   # a subset (stages and/or languages)
bash tools/check/all.sh --list                  # every check id
bash tools/check/selftest.sh                    # planted faults must each turn all.sh red
```

| `conformance.yml` job | Runs | Blocking |
|-----------------------|------|----------|
| `lint` | `all.sh lint validators`: actionlint (+ shellcheck over workflow `run:` blocks), `shellcheck -S warning` over tracked `*.sh`, `check-doc-vectors.sh`, `check-lockfile-registry.sh`, `check-md-links.sh`, `check-vector-freeze.sh <merge-base>`, `check-expected-growth.sh <merge-base>`, `ostrakon-seal/conformance/scripts/generate.py --check`, `tools/registry/test_variant_registry.py`, `check-pq-invariant.sh`, `tools/upstream-vectors/extract.py --verify` (`validator:upstream-vectors`), `tools/invariants/run_canaries.py --check` (`validator:canary-manifest`), `tools/invariants/check_csprng_apis.py` with its `--self-test` (`validator:csprng-apis`) | yes |
| `unit (<lang>)` | `all.sh --langs <lang> unit` for each of python, c, cpp, go, rust, typescript, java, cpython — every port's unit suite, every project (incl. OstrakonMark, `common/c` and `common/java` — `unit:java:common`, the upstream SHAKE-256 KATs) | yes |
| `cross-language` | `all.sh harness` — the full eight-language `tools/conformance/run.sh`, no `continue-on-error` | yes |
| `selftest` | `tools/check/selftest.sh` on PRs touching `tools/**` or `.github/**` (and on dispatch); passes without running otherwise | yes |
| `canaries` | `all.sh --langs "python go rust c" canaries` — each anchored mutant in [tools/invariants/canaries.toml](tools/invariants/canaries.toml) breaks one security invariant in a Tier 1 port and a listed test or vector must kill it (TESS-00052); on PRs touching any file under `ostrakon-id/`, `ostrakon-hash/` or `ostrakon-seal/` (not `ostrakon-mark/`), `common/`, `tools/`, the Cargo workspace or `.github/` (and on dispatch); passes without running otherwise | yes |
| `timing-histogram` | `tools/scripts/timing-histogram.py --profile ci`, report uploaded | **no** (informational; shared runners are too noisy) |
| `verdict` | aggregates the jobs above | **the required check** |

Branch protection on `main` requires `verdict` (switched 2026-12-04, TESS-00049). `bash tools/check/all.sh --list` prints every check id; the table names the scripts behind them.

Two tool directories feed these checks: [tools/upstream-vectors/](tools/upstream-vectors/) holds pinned subsets of NIST ACVP and Wycheproof (TESS-00053), consumed by `common/c` (`make -C common/c kat`), `common/java` and the OstrakonSeal `upstream_import.json` vectors; [tools/invariants/](tools/invariants/) holds the canary manifest and runner and the userspace-PRNG ban with its allow-list (TESS-00052). The OstrakonSeal constant-time evidence ([tools/ct/](tools/ct/), TSEAL-00064) needs Valgrind and runs only in the manual `ct-evidence` job of `ostrakon-seal.yml`.

**`known_red`.** A check that cannot be green yet goes in [`tools/check/known_red.txt`](tools/check/known_red.txt) as `<check-id> <TICKET> <YYYY-MM-DD expiry> <reason>`. Listed red checks are reported as `known-red` and do not fail the verdict until the expiry; an expired entry, a listed check that is now green (remove the entry), or a malformed entry fails it. Never add an entry without a ticket that fixes the check.

Other workflows (none gates merges):

- `ostrakon-seal.yml` — OstrakonSeal-only matrix (Python, C, C++, Go, Rust, TS, Java 24 + 27, CPython ext, LaTeX) on Ubuntu and macOS where applicable, plus the `ct-evidence` job (`tools/ct/memcheck.sh`). **Manual dispatch only.**
- Per-language: `python.yml`, `c.yml`, `cpp.yml`, `go.yml`, `rust.yml`, `typescript.yml`, `java.yml`, `cpython.yml` — per-OS / per-toolchain-version matrices and fuzz smoke runs. **Manual dispatch only** (cost control, TESS-00004); run them before releases or when touching that language.
- `latex.yml` — builds the three project whitepapers (`ostrakon-id/latex`, `ostrakon-hash/latex`, `ostrakon-seal/latex`) as a matrix and uploads the three PDFs. **Manual dispatch only.**
- `release.yml` — draft-release automation (conformance, whitepapers, distributables, checksums, draft release; no registry publishing). **Manual dispatch only.**
- `scorecard.yml` — OpenSSF Scorecard on a **weekly cron** (Mondays) + manual dispatch (TESS-00019); never blocks PRs.

The C-family OstrakonSeal builds need OpenSSL ≥ 3.5 (ML-KEM): CI builds the latest release from source, cached, via the local composite action [`.github/actions/setup-openssl`](.github/actions/setup-openssl/action.yml); locally `all.sh` exports `OPENSSL_INCLUDE`, `OPENSSL_LIB` and `LD_LIBRARY_PATH` from `OPENSSL_PREFIX` or `pkg-config`. Toolchains in CI track the latest stable releases (Go 1.27, Python 3.15, Node 26 with 22/24 kept as the consumer floor, Temurin JDK 27, Rust stable). All workflow actions are pinned by full commit SHA (actionlint by version + SHA-256), and every workflow declares `permissions: contents: read`.

Conformance totals are pinned by the harness itself (TESS-00035): [tools/conformance/expected.json](tools/conformance/expected.json) holds, per language and vector file, the exact PASS and SKIP counts and the allow-list of record names that may SKIP; a run fails on any difference, a SKIP not allow-listed, an unknown op, or an unpinned/missing vector file, and `check-expected-growth.sh` rejects a pin that shrinks. After appending vectors, re-pin with `OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1 bash tools/conformance/run.sh` and review the diff. **Do not restate totals in prose** — the harness summary and `expected.json` are the only source of truth. Each harness and `all.sh` run uses a private `mktemp -d` work directory, so concurrent runs do not collide.

## Per-project quick reference

For build/test/bench commands, hard invariants, and language-specific files:

- [ostrakon-id/CLAUDE.md](ostrakon-id/CLAUDE.md)
- [ostrakon-hash/CLAUDE.md](ostrakon-hash/CLAUDE.md)
- [ostrakon-seal/CLAUDE.md](ostrakon-seal/CLAUDE.md)
- [ostrakon-mark/CLAUDE.md](ostrakon-mark/CLAUDE.md)
- Support tiers per port: [SECURITY.md#support-table](SECURITY.md#support-table). Deliberately not doing (with reopen conditions): [docs/NOT-DOING.md](docs/NOT-DOING.md).

## Consult project skills before acting

This repo ships **project-local Skills V2 skills** under [.claude/skills/](.claude/skills/). They are the authoritative playbooks for the most common tasks here; consult the matching skill **before** editing code, regenerating vectors, or writing release notes. If a user request matches a skill's `description` triggers, invoke that skill via the Skill tool first and follow its workflow — don't reinvent the steps from this file.

| Skill | Use when the task involves… |
|-------|------------------------------|
| [ostrakon-id-impl](.claude/skills/ostrakon-id-impl/SKILL.md) | OstrakonID wire format, 41-byte layout, variant bytes `0x01`/`0x02`, HLC drift, Standard/HLC generators, encoders/decoders, or any per-language port under [ostrakon-id/](ostrakon-id/). |
| [ostrakon-hash-impl](.claude/skills/ostrakon-hash-impl/SKILL.md) | OstrakonHash wire format, 73-byte layout, variant byte `0x03`, SHAKE-256 digest handling, encoders/decoders, or any per-language port under [ostrakon-hash/](ostrakon-hash/). |
| [ostrakon-seal-impl](.claude/skills/ostrakon-seal-impl/SKILL.md) | OstrakonSeal wire format, 16-byte header, variant byte `0x04`, suite byte allocations, ML-KEM-1024 binding, AES-256-GCM + UtC commit, AD binding, the decapsulator contract, the encrypt op and judge, constant-time evidence, the draft v2 spec, or any per-language port under [ostrakon-seal/](ostrakon-seal/). |
| [ostrakon-mark-impl](.claude/skills/ostrakon-mark-impl/SKILL.md) | OstrakonMark (experimental), variant byte `0x05`, the 16-byte mark record, profiles TM24–TM64, KMAC256/FF1, keyed check/binding tags, accusation and false-match math, the spec v0.2 redesign, or any per-language port under [ostrakon-mark/](ostrakon-mark/). |
| [ostrakon-security](.claude/skills/ostrakon-security/SKILL.md) | Security review, CSPRNG audit, variant-byte rejection audit, HLC drift handling, timing side-channels, supply-chain review, FFI/unsafe-code review, Crockford malleability, post-quantum claim assessment. |
| [ostrakon-conformance](.claude/skills/ostrakon-conformance/SKILL.md) | Running [tools/conformance/run.sh](tools/conformance/run.sh), regenerating KAT vectors, adding new conformance tests, debugging cross-language mismatches, or anything under `*/conformance/vectors/`. |

**Directives:**

1. **Match first, act second.** Before editing files under `ostrakon-id/`, `ostrakon-hash/`, `ostrakon-seal/`, `ostrakon-mark/`, `common/`, or `tools/conformance/`, scan the table above. If a skill matches, invoke it via the Skill tool and follow its workflow end-to-end.
2. **Skill > generic instructions.** When a skill's guidance conflicts with a general best-practice habit, the skill wins — it encodes repo-specific decisions (e.g., "don't add locking to `StandardGenerator`", "don't re-vendor Keccak inside `ostrakon-hash/`", "Python is right when languages disagree").
3. **Cross-cutting changes invoke multiple skills.** A wire-format change typically pulls in `ostrakon-id-impl` *and* `ostrakon-conformance`; a randomness change pulls in `ostrakon-id-impl` *and* `ostrakon-security`. Compose them in that order: implementation skill → conformance → security review.
4. **No matching skill?** If the task is non-trivial and recurring (a future Claude session would benefit from instant context), **propose creating a new skill** instead of just doing the work ad-hoc. See the "Continuous Documentation & Memory Sync" rules in the global `~/.claude/CLAUDE.md` for the 70%+ rule and the Skills V2 layout.
5. **Skill updates stay in lockstep with code.** When a skill's referenced commands, flags, file paths, or invariants change, update the skill in the same PR and refresh its `updated:` frontmatter timestamp. Never modify `created:`.
