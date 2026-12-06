# Decision record: owner decisions on C-family randomness, v2 port tiers, the Java v2 floor, KMS channel groups, vulnerability alerts and #106

- **Date:** 2026-12-05
- **Ticket:** TSEAL-00093
- **Status:** ACCEPTED. **Taken by the assistant on the owner's explicit delegation.** On 2026-12-05 the
  owner instructed: "plan and recommend, test and take any action for the owner decisions. V2 needs to
  get done". Each decision below is the recommendation the assistant made under that instruction,
  recorded as decided. The owner can reverse any of them with a later decision record. They do not
  cover the two items that stay owner-only (see [Owner-only items](#owner-only-items)).
- **Related:** [remediation plan 2026-12-04](../remediation-plan-2026-12-04.md) ("Owner decisions
  required", D4 and D15); [OstrakonSeal v2 decision record](2026-12-04-ostrakon-seal-v2.md) (D10, D13,
  D14, D15); [repository security settings](2026-12-04-repository-security-settings.md);
  [SECURITY.md support table](../../SECURITY.md#support-table);
  [ostrakon-seal/docs/kms-decapsulator.md](../../ostrakon-seal/docs/kms-decapsulator.md).

| # | Question | Decision |
|---|----------|----------|
| (a) | Finding `seal-c-family-13`: does OpenSSL's DRBG meet security invariant 1? | Yes. An OS-seeded DRBG inside the pinned crypto library satisfies it. Long-term secret material comes from `RAND_priv_bytes`; other randomness from `RAND_bytes`. |
| (b) | Which ports build OstrakonSeal v2 (D4 amendment)? | Profile `0x01` is Tier 1 in C, TypeScript and Java as well as Python, Go and Rust. C++ wraps C. The CPython extension gets no v2 surface. |
| (c) | Java floor for the v2 module | JDK 25 (LTS; KDF API, JEP 510). v1 stays on JDK 24–27. |
| (d) | KMS examples accepting NIST category-3 ML-KEM TLS groups | Kept and documented. Confirmation waits for the probe job. |
| (e) | GitHub vulnerability alerts after the Dependabot removal | Stay on, alerts only. |
| (f) | PR #106 was merged as `fix(...)`, not `sec(...)` | Left as merged history. |

## (a) `seal-c-family-13` — an OS-seeded library DRBG meets "OS CSPRNG only"

### Context

Security invariant 1 says randomness comes from the OS CSPRNG, with no userspace PRNG fallback, and
that a CSPRNG failure is an error with no output. The OstrakonSeal C library, and the C++ wrapper and
the CPython extension built on it, take all their randomness from OpenSSL. That is OpenSSL's default
DRBG (NIST SP 800-90A), seeded and reseeded from the OS (`getrandom` on Linux). It is not
`common/c/random.c`. The finding asked whether that counts. Root `CLAUDE.md` and
`ostrakon-seal/CLAUDE.md` both recorded it as an open owner question.

### Decision

1. **An OS-seeded DRBG inside the pinned crypto library satisfies invariant 1.** The rule bans
   userspace PRNGs that are not seeded from a CSPRNG, and fallbacks that make up bytes when the OS
   source fails. OpenSSL's default DRBG is neither:
   - it is a standard DRBG, seeded and reseeded only from the OS source;
   - it comes from the pinned, already-trusted ML-KEM source (OpenSSL 3.5+, invariant 7);
   - a failed draw is reported (`RAND_*` returns other than 1) and the library returns
     `OSTRAKON_SEAL_E_RNG` with no output.

   The same reasoning covers the language runtimes that run their own OS-seeded DRBGs. It does
   **not** allow a project-written PRNG, a DRBG seeded from anything but the OS, or a silent
   fallback.
2. **Long-term secret material MUST be drawn with `RAND_priv_bytes`**, which uses OpenSSL's separate
   private DRBG instance. A weakness in the public instance, whose output other code in the process
   can see, then does not reach these values. This covers ML-KEM seeds, ML-DSA seeds, X25519 scalars
   (the static recipient scalar, and in this library also the per-envelope ephemeral scalar, which
   is secret for its lifetime), and in v2 the file key and the epoch seeds. Other randomness uses
   `RAND_bytes`.
3. **Applied now in `ostrakon-seal/c`** (TSEAL-00093). The library made three direct draws, and all
   three now use `RAND_priv_bytes`:
   - `ostrakon_seal_generate_seed`: the 64- or 96-byte seed;
   - `ostrakon_seal_generate_keypair_hybrid`: the static X25519 scalar;
   - the hybrid encrypt path: the ephemeral X25519 scalar.

   The generator-failure probe `rng_or_internal` already used `RAND_priv_bytes`. ML-KEM key
   generation and encapsulation draw their randomness inside OpenSSL's ML-KEM provider. In the
   OpenSSL 3.5 sources, key generation uses the private DRBG and encapsulation uses the public one.
   This library does not control those calls; check them again at each OpenSSL bump.
4. The finding is **closed**. The root `CLAUDE.md` invariant 1 and the `ostrakon-seal/CLAUDE.md` rule
   now state the decision instead of the open question.

### Consequences

- No wire, API or vector change. Both DRBG instances produce output with the same distribution, so
  every frozen record still passes in C, C++ and the CPython extension.
- The future C v2 port inherits the rule: its file key, epoch seeds and any ML-DSA or ML-KEM seed it
  draws itself come from `RAND_priv_bytes`.
- The Java (`SecureRandom`, named `NativePRNGNonBlocking` / `Windows-PRNG`) and TypeScript
  (`node:crypto`) sources do not change.

## (b) v2 port tiers — amendment to D4

### Context

D4 made Python, Go and Rust the OstrakonSeal Tier 1 set, and v2 has so far been built only there. The
v2 decision record keeps the format a draft until the V2.12 freeze. The owner's instruction is that
v2 must get done, and the C, TypeScript and Java ports are where v1 users already are. Leaving them
on v1 would mean a second migration later.

### Decision

1. **OstrakonSeal v2 profile `0x01` is Tier 1 in C, TypeScript and Java**, in addition to Python, Go
   and Rust. Each of the three new ports gets the full v2 surface for profile `0x01`:
   - seal, open, rewrap and inspect;
   - the ML-DSA-87 signer trailer;
   - epoch recipient keys (V2.8).
2. **C++ wraps C** for v2 as it does for v1. It gets a thin wrapper over the C v2 API, not its own
   implementation.
3. **The CPython extension gets no v2 surface** unless a measured need appears, such as a profiled
   workload where the Python reference is the bottleneck. Python users use the Python reference.
4. **These ports are built now, against the draft spec** (SPEC-v2.md). They stay draft until V2.12:
   - unpublished, or 0.x and marked experimental;
   - checked against the unfrozen `vectors-v2-draft/`;
   - where SPEC-v2.md and their code disagree, the code is the bug.

   A port counts as done when its unit suite passes the draft vectors and it joins the cross-port
   seal/open matrix (`tools/conformance/seal_v2_matrix.py`). It joins through a seal runner where it
   has one. Until it has one, an in-suite KAT over the draft vectors stands in.
5. **Profile `0x02` follows the D15 gate.** The new ports do not have to implement profile `0x02`
   (MLKEM1024-P384) until its freeze gate opens: draft-ietf-hpke-pq becomes an RFC with KEM `0x0051`
   unchanged, and the external review is done. Until then they parse it and refuse it, as the Rust
   port does: sealing is unsupported and opening is `BadKey`.

   **Amended 2026-12-06** by owner decision
   [2026-12-06-seal-v2-profile-0x02-all-ports.md](2026-12-06-seal-v2-profile-0x02-all-ports.md)
   (TSEAL-00113): profile `0x02` is being implemented as draft, against draft-ietf-hpke-pq-05, in
   every v2 port that lacked it (C and C++ TSEAL-00114, TypeScript TSEAL-00115, Java TSEAL-00116).
   The D15 freeze gate is unchanged.
6. **v1 tiers do not change.** For v1, C, C++, TypeScript, Java and the CPython extension stay
   conformance-only. Java still rejects v1 hybrid suite `0x06`, and its v1 hybrid port stays not
   planned. Every v1 decoder keeps rejecting variant byte `0x06`. The v2 API is separate.
7. Primitive sources for each new port are chosen and pinned in that port's own `sec(...)` PR, which
   updates invariant 7. The already-pinned family comes first:
   - C: OpenSSL 3.5+;
   - TypeScript: `@noble/post-quantum` and `node:crypto`;
   - Java: the JDK's own providers, no BouncyCastle.

### Consequences

- The [support table](../../SECURITY.md#support-table) lists the v2 tiers. Until code lands, the new
  ports' rows say "no code yet".
- `docs/NOT-DOING.md`'s "new behaviour in any conformance-only port" row is satisfied for v2 by this
  record (its reopen condition is "a decision record promotes that port").
- Each new port follows the existing v2 rules:
  - the header MAC is verified before any payload byte;
  - one `DecryptionError` class;
  - the file key comes from the OS CSPRNG, as in (a) for C;
  - no public or runner-reachable derandomisation hook;
  - no port claims constant-time behaviour without evidence.

## (c) Java floor for the v2 module: JDK 25

The Java v2 module requires **JDK 25**, the current LTS. JDK 25 makes the Key Derivation Function API
(JEP 510) final, which gives HKDF-SHA384 (the HPKE KDF of both profiles) from the JDK's own provider.
JDK 25 also has ML-KEM (JEP 496) and ML-DSA (JEP 497), both final since JDK 24. **v1 stays on JDK
24–27** (CI on 24 and 27) and does not change. The v2 module declares its own release level, so it
does not raise the v1 floor.

## (d) KMS examples keep accepting category-3 ML-KEM TLS groups

This is already done and documented by TSEAL-00081
([kms-decapsulator.md](../../ostrakon-seal/docs/kms-decapsulator.md), the seal skill and
security invariant 16 in `ostrakon-seal/CLAUDE.md`). `pq_channel.py` accepts these negotiated groups:

- hybrid: `SecP384r1MLKEM1024`, `X25519MLKEM768`, `SecP256r1MLKEM768`;
- pure: `MLKEM1024`, `MLKEM768`.

It refuses everything else. The examples offer only `SecP384r1MLKEM1024:X25519MLKEM768`. The two
limits stay stated:

- a pure group has no classical half;
- the `*768` groups are NIST category 3, below the format's category 5.

The decision is to keep this: requiring a category-5 group would make the examples refuse every real
KMS endpoint today.

**Confirmation is pending the probe job.** TPQ.3's opt-in job runs `examples/kms/probe_endpoint.py`
against each documented endpoint. It needs network access from CI and, beyond the handshake, cloud
credentials, so it is not set up yet. When it runs, tighten the accepted set to category-5 groups if
the endpoints are found to negotiate `SecP384r1MLKEM1024` or `MLKEM1024`.

## (e) GitHub vulnerability alerts stay on (passive)

`.github/dependabot.yml` is removed by owner rule (2026-12-05), and no automated update pull requests
are opened. The repository-level vulnerability alerts stay **on**. They are passive: they open no
pull requests and change no code. They give a second signal beside the blocking `advisories` stage
(`tools/scripts/check-advisories.sh`). State checked on 2026-12-05 for `barum/ostrakon`:

- `gh api -i repos/barum/ostrakon/vulnerability-alerts` returned `204 No Content` (alerts on);
- `gh api repos/barum/ostrakon/automated-security-fixes` returned `{"enabled":false,"paused":false}`
  (automated security-fix pull requests off).

This supersedes the "Dependabot security updates: enabled" line of the
[2026-12-04 settings record](2026-12-04-repository-security-settings.md) for the renamed repository.

## (f) PR #106's `fix` vs `sec` label stays as merged history

PR #106 (`fix(TESS-00069) - release.yml builds what the hub publishes, and one version story`) was
merged with a `fix(...)` title. Its supply-chain effects (release artefacts, one version table) could
have justified `sec(...)`. PRs are squash-merged, and rewriting `main`'s history to change a title
costs more than it is worth. The commit stays as merged. Its content is covered by its own release
notes, and this record is the note that the label was considered and left.

## Owner-only items

These are not decided here and stay with the owner:

- **Counsel's export determination** for the cryptographic code. Nothing here changes the export
  surface beyond what the v2 decision already implies. The new v2 ports in C, TypeScript and Java
  widen it, so the determination should name them.
- **A trademark search** for the name Ostrakon (D2).
- Setting up the **opt-in KMS probe job** in (d), which needs network access and cloud credentials.
