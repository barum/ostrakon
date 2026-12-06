# TSEAL-00116 — OstrakonSeal v2: profile `0x02` (MLKEM1024-P384) in the Java port

**Date:** 2026-12-06 · **Type:** `sec` · **Spec:** SPEC-v2.md §3, §6, §11, §13, §14 (profile `0x02`) ·
**Status:** v2 is a draft; nothing here is frozen. D15's freeze rule is unchanged.

## Summary

Owner decision of 2026-12-06 (decision record [docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md](../../../docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md),
TSEAL-00113): implement OstrakonSeal v2 profile `0x02` (HPKE KEM `0x0051`
MLKEM1024-P384, KDF `0x0002` HKDF-SHA384, AEAD `0x0002` AES-256-GCM) in every v2 port now, as draft,
against draft-ietf-hpke-pq-05. This is the Java port. Until now the Java v2 draft port (TSEAL-00096,
JDK 25+) parsed profile-`0x02` keys and threw `Unsupported` for sealing and every profile-`0x02`
identity, and its in-suite test SKIPped the 14 profile-`0x02` draft records by name.

Java now does for profile `0x02` everything it does for profile `0x01`, to the extent Python and Go
define it for `0x02`:

- seal, open, `openFile`, rewrap, inspect, random-access opening, the signer trailer;
- 32-byte seed import and export (`Identity.fromSeed(2, seed)`, `Identity.generate(2)`, `seed()`);
- epoch keys (`issueEpochKey(identity, 2, seq)`, `epochRecipient(..., 2)`, `Identity.fromEpochSeed`);
- decapsulator identities: `Identity.fromDecapsulator(pk, KEM.Decapsulator, P384KeyExchange)` and the
  matching `fromEpochDecapsulator` overload; the new public interface `P384KeyExchange` is the P-384
  half of a custodian (validated peer point in, 48-byte x-coordinate out).

**The KEM is composed by hand.** The JDK's HPKE `Cipher` has only DHKEM ids, so KEM `0x0051` is
written in `SealV2Primitives` exactly as Go's `crypto/hpke` (`pq.go`) and the Python reference do it:

- `SHAKE-256(seed)` (the `common/java` Keccak, already Java's SHAKE-256 source): the first 64 bytes are
  the ML-KEM-1024 seed `d ‖ z`; then 48-byte big-endian P-384 scalar candidates are read until one is
  in [1, n − 1] (zero and values ≥ n skipped, never reduced; the range check has no data-dependent
  branch inside). Reading further candidates is Go's rule, also followed by Python and Rust, and
  **not the draft's**: draft-ietf-hpke-pq-05 fixes the SHAKE-256 output at 112 bytes and its
  RandomScalar fails when that single candidate is rejected. The two agree except for seeds whose
  first candidate is rejected (about 2^-190 of them), where the draft fails and Go/Java continue;
- `pk = ek_PQ (1 568) ‖ SEC 1 uncompressed point (97)`, `Npk = Nenc = 1 665`, `Nsk = 32`;
- `ss = SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ "MLKEM1024-P384")` (SUN's SHA3-256), then the existing
  RFC 9180 key schedule with KEM id `0x0051`.

**The P-384 half comes from the JDK's SunEC, and nothing in the port does P-384 arithmetic on a
secret.** SunEC is a new JDK provider for the Java port, obtained the TSEAL-00079 way: a named
provider object checked to be `sun.security.ec.SunEC` in module `java.base` (SunEC moved into
`java.base` in JDK 22, so the JDK 25 floor has it there). The JCA has no "public key from a private
scalar" call. Instead of writing a scalar multiplication over `BigInteger` (variable time), the port
runs **SunEC's own key-pair generator** for `secp384r1` over a one-shot `SecureRandom` that serves
exactly the 56 bytes SunEC's extra-random-bits scalar generation draws (`ECKeyPairGenerator` /
`ECOperations.seedToScalar` in the JDK sources): the scalar d in little-endian order followed by 8
zero bytes. SunEC reads those bytes as a little-endian integer and reduces it modulo n, which leaves d
unchanged (d < n), then computes d·G itself. The result is checked fail-closed on every call:

- the source must be consumed exactly (a JDK that draws a different number of bytes is refused);
- the generated key's `getS()` must equal d (compared with `MessageDigest.isEqual`);
- both keys must lie on P-384 exactly (field, coefficients, generator, order, cofactor);
- a known-answer self-check runs once per process before first use: d = 1 must give G and
  d = n − 1 must give −G.

A JDK whose generator behaves differently therefore fails closed instead of producing a wrong key.
The HPKE ephemeral is an ordinary SunEC key pair over the OS CSPRNG (`NativePRNGNonBlocking` /
`Windows-PRNG`, passed explicitly), and key agreement is SunEC `KeyAgreement("ECDH")`. `BigInteger`
is used only on public data: point validation (on curve, coordinates below p, 0x04 tag) and encoding.

**Invalid points (issue I2).** A recipient key whose point is compressed, off the curve or not
0x04-tagged is `BadKey` at parse. In an envelope the P-384 half of each candidate stanza's `HPKE_ENC`
is validated from public bytes before any KEM step or custodian call; an invalid point is a failed
candidate (`DecryptionError` when nothing else opens), never `CustodyError`. This is the error mapping
Python and Go use.

## Wire/API changes

- **Wire:** none. Java now seals and opens profile-`0x02` envelopes, byte-compatible with Python, Go
  and Rust (draft vectors, the draft-ietf-hpke-pq KEM `0x0051` vector, live Python interop).
- **API (draft, Java only):**
  - added: `P384KeyExchange`, `Identity.fromDecapsulator(RecipientPublicKey, KEM.Decapsulator,
    P384KeyExchange)`, `Identity.fromEpochDecapsulator(byte[], Collection, KEM.Decapsulator,
    P384KeyExchange)`, `MLKEM1024_P384_SEED_LEN` (32), `P384_SHARED_LEN` (48);
  - changed: `Identity.generate(2)`, `Identity.fromSeed(2, …)`, `issueEpochKey(…, 2, …)`, sealing and
    rewrapping to profile-`0x02` keys now work; `Identity.fromSeed(2, …)` with a seed that is not 32
    bytes is `BadKey`; the two-argument `fromDecapsulator` / three-argument `fromEpochDecapsulator`
    with a profile-`0x02` key are `BadKey` (the P-384 half is required), and an exchange given for a
    profile-`0x01` key is `BadKey`;
  - removed: `OstrakonSealV2.Unsupported` (nothing in the port refuses profile `0x02` any more; Rust
    removed its `Error::Unsupported` the same way in TSEAL-00097).
- **Tests:** `OstrakonSealV2Test` runs every profile-`0x02` draft record (the 14 SKIPs and their
  allow-list are gone; the only allow-listed SKIP left is the opt-in 4 GiB stream).

## Migration guidance

- Callers that caught `OstrakonSealV2.Unsupported` for profile `0x02` should drop that handler.
- A profile-`0x02` custodian needs both halves: `fromDecapsulator(pk, mlkemDecapsulator, exchange)`,
  where `exchange` performs P-384 key agreement with the recipient's private key (for a JCA HSM
  provider, `KeyAgreement.getInstance("ECDH", hsm)` over the validated point) and returns the 48-byte
  x-coordinate. As for profile `0x01`, the public key is trusted input: run a one-time seal-then-open
  self-test when configuring.
- The 32-byte profile-`0x02` seed is interchangeable with Python, Go and Rust (same expansion).
- v2 stays draft: do not seal data you need to keep.

## Test plan

- `make -C ostrakon-seal/java test-v2` (JDK 27): 428 passed, 0 failed, 1 skipped (the opt-in 4 GiB
  stream); every vector file 0 skip (`open.json` 35, `open_should_fail.json` 124, `seal.json` 22,
  `upstream_hpke.json` 24 including the two draft-05 KEM `0x0051` records of TSEAL-00113, whose
  by-name SKIP for `hpke_pq_05_mlkem1024_p384_identity_from_seed` is removed, …).
  New tests:
  - `tseal00116_draft_ietf_hpke_pq_mlkem1024_p384_vector`: seed → public key and enc → shared secret
    of the draft-ietf-hpke-pq KEM `0x0051` vector (`python/testdata/hpke_pq_mlkem1024_p384.json`),
    also through a custodian identity;
  - `tseal00116_sunec_scalar_path_self_check_and_range`: provider class, self-check, range check at
    0, 1, n − 1, n, n + 1 and all-ones, refusal of out-of-range scalars, 2G against key agreement,
    determinism;
  - `tseal00116_profile_0x02_seal_open_rewrap_inspect_random_access`: every flag combination
    (pad, anonymous, signed) and chunk boundary, two recipients, inspect, random access, tamper and AD
    failures, rewrap, `openFile`, mixed identity lists;
  - `tseal00116_profile_0x02_bad_key_wrong_lengths_invalid_points`: wrong seed lengths, profile/key
    mismatch at seal and open, malformed and compressed points, truncated stanzas, invalid points as
    failed candidates;
  - `tseal00116_profile_0x02_custodian_identity_and_custody_errors`: custodian open (tagged and
    anonymous) with call counts, rewrap, five failing P-384 custodians and a failing ML-KEM one
    (`CustodyError`), a wrong 48-byte answer (`DecryptionError`), constructor rules, and **no
    custodian call for an invalid point** (removing the I2 check turns this test red; checked);
  - `tseal00116_profile_0x02_epoch_issue_seal_open_custodian_archive`;
  - `named_providers_ignore_first_registered` now also seals and opens profile `0x02` with a fake
    first-registered provider offering `KeyPairGenerator`/`KeyFactory`/`AlgorithmParameters` `EC` and
    `KeyAgreement` `ECDH`;
  - `interop_python_both_directions` now covers profiles `0x01` and `0x02` (40 cases; seeds swapped
    both ways, Python seals to Java and Java to Python, rewrap across implementations), run with
    `OSTRAKON_SEAL_V2_INTEROP=require`.
- `make -C ostrakon-seal/java test-v1`: 298 pass (v1 unchanged; no JVM flag needed on JDK 27).
- `bash tools/scripts/check-pq-invariant.sh`: OK with the new allow-list entries.
- `bash tools/check/all.sh --langs java unit` and `bash tools/check/all.sh lint validators`.
- JDK 25: no JDK 25 is installed on the development machine; the v2 sources compile with
  `--release 25`, so no API newer than 25 is used. The SunEC behaviour the scalar path relies on
  (`ECKeyPairGenerator` drawing `(bitLength(n) + 64) / 8` bytes and `seedToScalar` reducing them
  little-endian) is checked at runtime on every call and by the self-check, so a JDK 25 that differed
  would fail closed, not mis-key. The `ostrakon-seal.yml` Java 25 leg is the confirmation.

## Rollback

Revert the PR. Java returns to parse-and-refuse for profile `0x02` (`Unsupported`), and the 14
profile-`0x02` records go back to allow-listed SKIPs. No wire format, vector or other port changes.

## Security considerations

- **New JDK provider (invariant 7).** SunEC joins SunJCE and SUN as a named, class- and module-checked
  provider object, for the P-384 half of profile `0x02` only, always beside ML-KEM-1024 through the
  SHA3-256 combiner (invariant 9, rule 1). The three Java v2 files are allow-listed for `P-384`,
  `secp384r1`, `ECDH` and the `getInstance("EC"/"ECDH")` lookups in
  `tools/scripts/pq-invariant-allowlist.txt` (a `sec` change).
- **Residual: SunEC resolves curve names by name.** `sun.security.util.ECUtil` calls
  `AlgorithmParameters.getInstance("EC")` without a provider, so a provider registered ahead of the
  JDK's is asked for the curve parameters (the EC counterpart of SunJCE's ML-KEM SHA3 lookups recorded
  by TSEAL-00079; the named-provider test records it). Mitigation: every key SunEC returns is checked
  to lie on P-384 exactly against parameters from the named SunEC object compared with constants.
- **No secret-dependent arithmetic written in Java.** The public key of the seed's scalar is computed
  by SunEC; if a JDK changed how its generator consumes randomness, the per-call checks refuse the key.
  The port is still **not verified constant-time** (as before for Java; the side-channel disclaimer
  says so, and now names SunEC); the scalar candidate range check is branch-free inside but, as in
  every port, the rejection loop's iteration count depends on the seed (probability of a second
  candidate below 2^-190).
- **Wiping.** The seed, the SHAKE-256 output, the scalar and every shared secret are wiped. SunEC's EC
  private keys do not support `destroy()` and keep their own copies of the scalar (internal arrays,
  PKCS#8 encoding, the `BigInteger` cached by `getS()`) until garbage collection, and SunEC's
  `ECKeyPairGenerator.generatePrivateScalar` never zeroes its 56-byte `seedArr`, a little-endian copy
  of the scalar; the port cannot wipe any of them. The same holds for SunJCE's ML-KEM keys already.
- **Error classes unchanged.** Invalid peer points are failed candidates decided from public bytes
  before any custodian call (I2); custodian failures are `CustodyError`; every authentication failure
  stays the single `DecryptionError`.
- **Randomness.** Seeds and the HPKE ephemeral draw from `OstrakonSeal.osRandom()` only; the one-shot
  source used for the scalar path serves derived bytes, never randomness, and fails on any extra draw.
