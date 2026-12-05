# TSEAL-00093 — Owner decisions: C-family randomness, v2 port tiers, Java v2 floor (sec)

## Summary

This change records six owner decisions in one record,
[docs/decisions/2026-12-05-owner-decisions-v2-and-custody.md](../../../docs/decisions/2026-12-05-owner-decisions-v2-and-custody.md).
The assistant took them on the owner's explicit delegation of 2026-12-05 ("plan and recommend, test and
take any action for the owner decisions"). It also makes the one code change they require.

- **(a) `seal-c-family-13`, closed.** An OS-seeded DRBG inside the pinned crypto library satisfies
  security invariant 1. In the C family, long-term secret material (ML-KEM seeds, ML-DSA seeds, X25519
  scalars, and in v2 the file key and epoch seeds) MUST come from `RAND_priv_bytes`; other randomness
  comes from `RAND_bytes`. `ostrakon-seal/c` now uses `RAND_priv_bytes` for all three of its direct
  draws:
  - the seed in `ostrakon_seal_generate_seed`;
  - the static X25519 scalar in `ostrakon_seal_generate_keypair_hybrid`;
  - the ephemeral X25519 scalar on the hybrid encrypt path.
- **(b) v2 port tiers (D4 amendment).** v2 profile `0x01` is Tier 1 in C, TypeScript and Java, with
  the full surface: seal, open, rewrap, inspect, signer and epoch keys. C++ wraps C. The CPython
  extension gets no v2 surface unless a measured need appears. These ports are built now against the
  draft spec and stay draft until V2.12. Profile `0x02` follows the D15 gate. v1 tiers do not change.
- **(c)** The Java v2 module needs JDK 25 (KDF API, JEP 510). v1 stays on JDK 24–27.
- **(d)** The KMS examples keep accepting category-3 ML-KEM TLS groups, as already documented.
  Confirmation waits for the opt-in probe job.
- **(e)** GitHub vulnerability alerts stay on. They are passive: no update pull requests.
- **(f)** PR #106's `fix` title stays as merged history.

## Wire/API changes

None. No wire bytes, API signatures, error codes or vectors change. `RAND_priv_bytes` uses the same
generator construction as `RAND_bytes`, in a separate instance, so its output has the same
distribution. `OSTRAKON_SEAL_E_RNG` still reports a generator failure. The C header comment now names
`RAND_priv_bytes`.

## Migration guidance

None for callers. Port authors starting the C, TypeScript or Java v2 work should read decision (b):

- what "done" means: the unit suite passes `vectors-v2-draft/` and the port joins the cross-port
  matrix;
- that profile `0x02` may be parsed and refused until its D15 gate opens;
- the JDK 25 floor for the Java v2 module.

## Test plan

Run on Linux x86-64 with OpenSSL 3.5+ from `pkg-config`:

| Check | Result |
|-------|--------|
| `make -C ostrakon-seal/c test` | 86 pass, 0 fail; the allocation-failure injection test passes |
| `make -C ostrakon-seal/cpp test` | 39 pass, 0 fail |
| CPython ext: `setup.py build_ext --inplace` and `test_ostrakon_seal_ext.py` | 0 failures |
| `OSTRAKON_CONFORMANCE_SKIP="python cpp go rust typescript java cpython" bash tools/conformance/run.sh` (C only) | c 534 PASS / 0 FAIL / 12 SKIP; pinned totals match `expected.json` |
| `bash tools/check/all.sh lint validators` | green |
| `bash tools/scripts/check-vector-freeze.sh origin/main` | green (no vector touched) |

The full eight-language harness was not run locally because the machine is shared. CI's `verdict`
confirms the rest.

## Security considerations

- **Before.** Every secret key draw in the C library (the seeds, and the static and ephemeral X25519
  scalars) came from OpenSSL's *public* DRBG instance. Other code in the same process also draws from
  that instance, for example TLS nonces and random values sent on the wire.
- **After.** These draws come from OpenSSL's *private* DRBG instance (`RAND_priv_bytes`). It is seeded
  and reseeded separately from the OS, and its output is never shared with public-value consumers. A
  state compromise or bias in the public instance therefore no longer reaches long-term key material.
  This is defence in depth: no attack on the public instance is known.
- **Not changed.** ML-KEM key generation and encapsulation draw randomness inside the OpenSSL ML-KEM
  provider, which this library does not control. In the OpenSSL 3.5 sources, key generation uses the
  private instance and encapsulation the public one; check this again at each OpenSSL bump. Invariant
  1 still bans a project-written PRNG, a DRBG not seeded from the OS, and any silent fallback.
- **Policy.** Root `CLAUDE.md` invariant 1 and `ostrakon-seal/CLAUDE.md` now state the decision
  instead of the open question. The SECURITY.md support table lists the v2 tiers. Promoting C,
  TypeScript and Java to v2 Tier 1 means embargoed v2 fixes must land in those ports too, once their v2
  code exists. No port claims constant-time behaviour for v2.
- **Owner-only, untouched.** Counsel's export determination: the new v2 ports widen the export surface
  and the determination should name them. The trademark search. Setting up the KMS probe job.

## Rollback

Revert the PR. The C library goes back to `RAND_bytes` for its secret draws. That is still an
OS-seeded DRBG, so nothing breaks, and no data or vector depends on the change. Reverting also takes
the decision record and the tier statements out of the docs; the decisions would then have to be
re-recorded.
