# SPDX-License-Identifier: Apache-2.0

"""
generate.py — Produce OstrakonSeal conformance vectors from the Python reference.

Run from the repo root:
    cd ostrakon-seal && python3 conformance/scripts/generate.py

Writes JSON vector files into ostrakon-seal/conformance/vectors/. Files are
committed verbatim; re-running this script on the same source must produce
byte-identical JSON. If it does not, that is a determinism bug — fix it
before merging.

Vector files:
  - decrypt.json           - known envelopes -> known plaintexts
                             (envelope is whatever the reference produced at
                              generation time; KEM randomness is captured)
  - peek_header.json       - header parsing, deterministic header bytes
  - invalid.json           - bad variant byte, bad suite byte, truncation
  - kyberslash_regression.json - functional ML-KEM decapsulation rejection (append-only;
                               name historical, no timing assertion)
  - ad_binding.json        - OstrakonID-as-AD positive / negative
  - commitment.json        - UtC commit-tag KATs independent of AEAD path
  - min_timestamp.json     - validate_min_timestamp helper
  - key_interchange.json   - seed -> public key, seed-only envelope, must-reject
                             expanded-only / mismatched keys, seed-only PKCS#8
  - key_id.json            - key identifier (SHA-384 over label || suite ||
                             public key) and the AD routing-hint recipe
  - encrypt.json, hybrid_encrypt.json
                           - encrypt direction (TSEAL-00063): inputs only for
                             runners + the harness judge; must-fail encrypts
  - unit/encrypt_kat.json  - byte-exact encrypt KATs with fixed KEM randomness,
                             for each port's unit suite only (not harness input)
  - upstream_import.json   - Wycheproof ML-KEM-1024 / X25519 key-import cases
                             (from tools/upstream-vectors/data/) as BAD_KEY /
                             DECRYPT_FAILED / keypair_from_seed records

Schema (each file is a JSON array of records):
  {
    "name": "human-readable id, unique within file",
    "op":   "decrypt | peek_header | validate | validate_min_timestamp |
             utc_commit | invalid_decode",
    ...op-specific fields...
  }

Modes:
  (default)  dry run: report per file whether a write would change it
  --write    rewrite vectors/*.json (then run tools/scripts/check-vector-freeze.sh)
  --check    regenerate in memory, compare every shipped record byte for byte,
             exit 1 on any difference (TSEAL-00053; run by conformance.yml)

Requirements: ../../python/requirements-generator.txt (the reference's
runtime `cryptography` plus the generator-only kyber-py and pycryptodome).

Determinism: ML-KEM-1024 encapsulation randomness comes from kyber-py's
seeded DRBG (re-seeded per generator function; installed into the reference
by _reset_kat_drbg, the only derandomisation path, TSEAL-00055), the clock is frozen at KAT_TS_MS, and
every encrypt() passes an explicit sender_counter so no record depends on
the module-level SenderContext state left by earlier calls. The X25519
ephemeral of the hybrid suite is the one input the reference cannot draw
from a seeded source; the ephemeral public keys of the shipped hybrid
records are pinned in _PINNED_HYBRID_EPH_PK and every other envelope byte
is re-derived. Every shipped record reproduces byte for byte (--check).

Every runner is checked against these envelopes by decryption: the Python
reference is the source of truth, and vectors are accepted iff every other
language decrypts them identically.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

# Make the python/ reference importable.
HERE = Path(__file__).resolve()
PROJECT_ROOT = HERE.parent.parent.parent  # ostrakon-seal/
sys.path.insert(0, str(PROJECT_ROOT / "python"))

import ostrakon_seal  # noqa: E402

# Generator-only dependency (requirements-generator.txt). kyber-py supplies
# the seeded ML-KEM-1024 encapsulation and the expanded-key form; the
# reference module itself never imports it (TSEAL-00055).
from kyber_py.ml_kem import ML_KEM_1024 as _KAT_MLKEM  # noqa: E402,N811  (vendor name)


VECTORS_DIR = PROJECT_ROOT / "conformance" / "vectors"

# Deterministic timestamp for header-stability vectors.
KAT_TS_MS = 1_700_000_000_000

# Deterministic ML-KEM-1024 entropy source for reproducible vectors. We use
# kyber-py's DRBG seeding so every regeneration produces byte-identical
# envelopes. If kyber-py is replaced, the replacement must offer the same
# deterministic mode or the vectors lose stability and must be re-pinned.
# 48 bytes — NIST AES-256-CTR-DRBG entropy input length per kyber-py.
_KAT_DRBG_SEED = bytes.fromhex(
    "000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000001"
)


def _kp_seed(index: int) -> bytes:
    """Deterministic 64-byte ML-KEM-1024 keypair seed for KAT record `index`."""
    out = bytearray(64)
    out[28:32] = index.to_bytes(4, "big")
    return bytes(out)


def _hybrid_seed(index: int) -> bytes:
    """Deterministic 96-byte hybrid keypair seed (64 ML-KEM || 32 X25519).

    The ML-KEM half follows the _kp_seed pattern (index biased to avoid
    collision with non-hybrid records); the X25519 half is just the index
    big-endian-encoded so different records yield different X25519 keys.
    """
    pq_seed = _kp_seed(900_000 + index)
    x_scalar = bytearray(32)
    x_scalar[28:32] = index.to_bytes(4, "big")
    return pq_seed + bytes(x_scalar)


def _kat_mlkem_encaps(ek: bytes):
    """Seeded ML-KEM-1024 Encaps (kyber-py DRBG). Returns (ss, ct) in the
    same order as the reference's `_mlkem_encaps`."""
    return _KAT_MLKEM.encaps(bytes(ek))


def _reset_kat_drbg() -> None:
    """Re-seed the ML-KEM DRBG with the KAT seed and route the reference's
    ML-KEM encapsulation through it. Call before each vector generation
    function so the function's output is independent of prior calls'
    randomness consumption.

    TSEAL-00055: the reference module draws ML-KEM randomness from the OS via
    `cryptography` and exposes no seeding hook. Derandomisation lives here
    only: this script replaces the module-private `_mlkem_encaps` with a
    kyber-py encapsulation driven by kyber-py's AES-256-CTR DRBG. Decryption
    and key derivation in the generator run on the reference's `cryptography`
    backend, so every record is also checked against the runtime backend."""
    _KAT_MLKEM.set_drbg_seed(_KAT_DRBG_SEED)
    ostrakon_seal._mlkem_encaps = _kat_mlkem_encaps


def _expanded_sk_hex(priv) -> str:
    """Expanded private-key form for the `private_key_hex` field.

    The reference now holds only the seed (TSEAL-00055), but the shipped
    records also carry the FIPS 203 expanded decapsulation key (3168 B, or
    3168 + 32-byte X25519 scalar = 3200 B for 0x06) for ports that load it.
    It is derived here from the seed with kyber-py `key_derive`."""
    seed = priv.to_bytes()
    _, dk = _KAT_MLKEM.key_derive(seed[: ostrakon_seal.KEYPAIR_SEED_BYTES])
    if priv.suite == ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives.serialization import (
            Encoding, NoEncryption, PrivateFormat,
        )
        dk += X25519PrivateKey.from_private_bytes(
            seed[ostrakon_seal.KEYPAIR_SEED_BYTES:]
        ).private_bytes(
            encoding=Encoding.Raw, format=PrivateFormat.Raw,
            encryption_algorithm=NoEncryption(),
        )
    return _hex(dk)


def _freeze_kat_clock() -> None:
    """Freeze the timestamp source to KAT_TS_MS so the header bytes are
    stable across runs. (The ML-KEM DRBG is reseeded via _reset_kat_drbg
    independently.) Pair this call with _set_now_ms_for_testing(None) in a
    finally-block at the caller."""
    ostrakon_seal._set_now_ms_for_testing(KAT_TS_MS)


def _hex(b: bytes) -> str:
    return b.hex()


# ---------------------------------------------------------------------------
# Hybrid suite 0x06: pinned X25519 ephemeral public keys (TSEAL-00053).
#
# The reference's hybrid encaps draws the X25519 ephemeral from the OS CSPRNG
# (as it must in production), so the 32-byte ephemeral public key inside every
# shipped hybrid envelope was fresh randomness at original generation time and
# its private scalar was never recorded. Those 32 bytes per envelope are
# therefore *captured inputs*, exactly like the seeds above: the generator
# pins them here and re-derives every other byte. The recipient's X25519
# private key is seed-derived and known, so the X25519 shared secret is
# recomputed as DH(recipient_sk, eph_pk) — the same value the sender's
# DH(eph_sk, recipient_pk) produced — and the combiner, HKDF nonce/keys, AEAD
# ciphertext, tag and commit tag all follow from it. Nothing else in the
# envelope is taken from the shipped files.
#
# New hybrid records should pin an ephemeral too (e.g. the public key of a
# fixed X25519 scalar) so they are reproducible from day one.
_PINNED_HYBRID_EPH_PK = {
    "hybrid_empty": "ccc9e8847382cabf8f44eb29c0e42806f69a10e87d3ca4a8c8a79d3180d07f48",
    "hybrid_short": "65e790e2c90838b0c704a2d61d5c551628f9011b14cf9a3de2b85319495fb915",
    "hybrid_with_ad": "47a24b52deb37656dce46bf274ea08b2e48b7d749fe0451753e8dacb1a6f547d",
    "hybrid_medium": "42dc568c262dc7f0b9f2c43861e7891de771f4c28cffe1c1db946b01e6d7ff46",
    "hybrid_ad_binding_a": "dfc236772d5059a352ba74d5b76e26b50a9c90021b2986dd44487aa730379e44",
    "hybrid_ad_binding_b": "8b75a0c53d856a6e187dfdfdfa57330e392a4b12a48a01a1fcb28c30857b476b",
}


def _hybrid_encrypt_pinned(pt, pub, priv, *, associated_data, sender_counter, eph_pk_hex):
    """Hybrid encrypt with a pinned X25519 ephemeral public key.

    Runs the reference `encrypt()` unchanged except that its KEM step uses
    the pinned ephemeral: ML-KEM-1024 encaps still comes from the seeded DRBG,
    and the X25519 shared secret is DH(recipient_sk, eph_pk). The reference's
    own `_encaps` is restored before returning.
    """
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey, X25519PublicKey,
    )

    suite = ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM
    eph_pk = bytes.fromhex(eph_pk_hex)
    x_sk = priv.to_bytes()[ostrakon_seal.KEYPAIR_SEED_BYTES:]  # X25519 scalar
    ml_kem_pk = pub.to_bytes()[: ostrakon_seal.MLKEM1024_PK_BYTES]
    real_encaps = ostrakon_seal._encaps

    def pinned_encaps(enc_suite, recipient_pub):
        assert enc_suite == suite and recipient_pub.to_bytes() == pub.to_bytes()
        ss_mlkem, ml_kem_ct = _kat_mlkem_encaps(ml_kem_pk)
        x_ss = X25519PrivateKey.from_private_bytes(x_sk).exchange(
            X25519PublicKey.from_public_bytes(eph_pk)
        )
        return ostrakon_seal._hybrid_combine(ss_mlkem, x_ss, ml_kem_ct, eph_pk), ml_kem_ct + eph_pk

    ostrakon_seal._encaps = pinned_encaps
    try:
        return ostrakon_seal.encrypt(
            pt, pub, suite=suite, associated_data=associated_data,
            sender_counter=sender_counter,
        )
    finally:
        ostrakon_seal._encaps = real_encaps


# TESS-00009 / TP-113: module-level write switch. False = dry run (default);
# main() flips it only when --write is passed, so an accidental invocation
# (or `--help`) can never silently rewrite frozen vectors.
_WRITE = False

# TSEAL-00053: --check mode. When True, _write() compares every generated
# record with the shipped record of the same position and name and collects
# the result in _CHECK_RESULTS instead of writing anything.
_CHECK = False
_CHECK_RESULTS: list = []  # (file, shipped_count, identical, mismatched_names, extra, file_identical)


def _check(path: Path, records: list) -> None:
    rel = path.relative_to(PROJECT_ROOT)
    shipped = json.loads(path.read_text()) if path.exists() else []
    identical = 0
    mismatched = []
    for i, rec in enumerate(shipped):
        gen = records[i] if i < len(records) else None
        if gen == rec:
            identical += 1
        else:
            mismatched.append(rec.get("name", f"#{i}"))
    extra = [r.get("name") for r in records[len(shipped):]]
    # Whole-file byte identity (formatting included), not only record equality.
    content = json.dumps(records, indent=2) + "\n"
    file_identical = path.exists() and path.read_text() == content
    _CHECK_RESULTS.append((str(rel), len(shipped), identical, mismatched, extra, file_identical))
    status = "identical" if file_identical else "DIFFERS"
    print(f"check {rel}: {identical}/{len(shipped)} shipped record(s) identical, file {status}")
    for name in mismatched:
        print(f"  MISMATCH {name}")
    for name in extra:
        print(f"  NOT SHIPPED (generator has extra record) {name}")


def _write(path: Path, records: list) -> None:
    if _CHECK:
        _check(path, records)
        return
    content = json.dumps(records, indent=2) + "\n"
    if path.exists():
        status = "unchanged" if path.read_text() == content else "WOULD CHANGE"
    else:
        status = "NEW FILE"
    rel = path.relative_to(PROJECT_ROOT)
    if _WRITE:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w") as f:
            f.write(content)
        print(f"wrote {rel} ({len(records)} record(s), was {status})")
    else:
        print(f"dry-run {rel} ({len(records)} record(s), {status})")


# ---------------------------------------------------------------------------


def make_decrypt_vectors():
    """
    A KAT pair: (private_key, envelope) -> plaintext.

    Each record carries the recipient private key (hex), the envelope (hex),
    the expected_ad, and the expected plaintext. The Python reference produced
    the envelope at generation time; every other language MUST decrypt the
    same envelope back to the same plaintext.
    """
    _reset_kat_drbg()
    records = []
    cases = [
        ("empty_aesgcm", b"", b"", ostrakon_seal.SUITE_MLKEM1024_AESGCM),
        ("short_aesgcm", b"hello world", b"", ostrakon_seal.SUITE_MLKEM1024_AESGCM),
        ("ad_aesgcm", b"with AD", b"pqid-like-41-byte-string-padded___........", ostrakon_seal.SUITE_MLKEM1024_AESGCM),
        ("medium_aesgcm", b"X" * 256, b"", ostrakon_seal.SUITE_MLKEM1024_AESGCM),
        ("empty_chacha", b"", b"", ostrakon_seal.SUITE_MLKEM1024_CHACHA),
        ("short_chacha", b"hello chacha", b"", ostrakon_seal.SUITE_MLKEM1024_CHACHA),
        ("ad_chacha", b"chacha + AD", b"pqid-like-41-byte-string-padded___........", ostrakon_seal.SUITE_MLKEM1024_CHACHA),
        # TESS-00009 / TP-046 boundary KATs. APPENDED at the end of the list
        # so the DRBG draw order (and therefore every earlier record's bytes)
        # is unchanged — the committed records are frozen. The explicit
        # sender_counter values keep the module-level SenderContext state
        # untouched too (implicit-counter encrypts would shift the ctr field
        # of every later implicit envelope, mutating frozen records).
        #   - 64 KiB plaintext (vectors previously maxed out at 256 B).
        #   - AD at exactly the MAX_AD_LEN = 65_536 cap (previously <= 41 B).
        ("pt_64kib_aesgcm", bytes(range(256)) * 256, b"", ostrakon_seal.SUITE_MLKEM1024_AESGCM, 7),
        ("ad_max_65536_aesgcm", b"boundary: max-length AD", b"A" * ostrakon_seal.MAX_AD_LEN, ostrakon_seal.SUITE_MLKEM1024_AESGCM, 8),
    ]
    for idx, case in enumerate(cases):
        name, pt, ad, suite = case[:4]
        # TSEAL-00053: the first seven records were generated with implicit
        # counters from the module-level SenderContext (0..6 in list order).
        # Pin them explicitly so this function's output no longer depends on
        # the sender state left behind by earlier encrypt() calls.
        counter = case[4] if len(case) > 4 else idx
        seed = _kp_seed(100 + idx)
        priv, pub = ostrakon_seal.generate_keypair_from_seed(seed, suite=suite)
        env = ostrakon_seal.encrypt(
            pt, pub, suite=suite, associated_data=ad, sender_counter=counter
        )
        # Sanity: round-trip locally.
        assert ostrakon_seal.decrypt(env, priv, expected_ad=ad) == pt
        records.append(
            {
                "name": name,
                "op": "decrypt",
                "suite": suite,
                "private_key_seed_hex": _hex(seed),
                "private_key_hex": _expanded_sk_hex(priv),
                "envelope_hex": _hex(env),
                "expected_ad_hex": _hex(ad),
                "expected_plaintext_hex": _hex(pt),
            }
        )
    _write(VECTORS_DIR / "decrypt.json", records)


def make_peek_header_vectors():
    """
    Deterministic header bytes for a frozen (ts, counter) pair.

    The first 16 bytes of the envelope are deterministic given:
        ts, variant=0x04, suite, counter, kem_ct_len, ad_len.
    KEM_CT_LEN and AD_LEN depend on inputs the test selects; ML-KEM-1024
    ciphertext is always 1568 bytes for the v1 suites, so kem_ct_len is
    constant at 1568 here.
    """
    # Clock is frozen by main(); do not reset it here.
    _reset_kat_drbg()
    records = []
    for idx, (name, suite, counter, ad_len) in enumerate([
        ("aesgcm_ctr0_ad0", ostrakon_seal.SUITE_MLKEM1024_AESGCM, 0, 0),
        ("aesgcm_ctr7_ad41", ostrakon_seal.SUITE_MLKEM1024_AESGCM, 7, 41),
        ("chacha_ctr0_ad0", ostrakon_seal.SUITE_MLKEM1024_CHACHA, 0, 0),
        ("chacha_ctr0xFFFE_ad8", ostrakon_seal.SUITE_MLKEM1024_CHACHA, 0xFFFE, 8),
        # TESS-00009 / TP-046: counter saturated at the 16-bit maximum.
        # APPENDED at the end so earlier records' DRBG draw order is unchanged.
        ("aesgcm_ctr0xFFFF_ad0", ostrakon_seal.SUITE_MLKEM1024_AESGCM, 0xFFFF, 0),
    ]):
        _, pub = ostrakon_seal.generate_keypair_from_seed(_kp_seed(400 + idx), suite=suite)
        env = ostrakon_seal.encrypt(
            b"x", pub, suite=suite, associated_data=b"A" * ad_len, sender_counter=counter
        )
        header_hex = _hex(env[: ostrakon_seal.HEADER_BYTES])
        records.append(
            {
                "name": name,
                "op": "peek_header",
                "header_hex": header_hex,
                "expected": {
                    "timestamp_ms": KAT_TS_MS,
                    "variant": 0x04,
                    "suite": suite,
                    "counter": counter,
                    "kem_ct_len": 1568,
                    "ad_len": ad_len,
                },
            }
        )
    _write(VECTORS_DIR / "peek_header.json", records)


def make_invalid_vectors():
    """
    Structural and authentication failure cases. Each record either:
      - Asserts a specific structural error class (UnknownVariant /
        UnknownSuite / InvalidLength) on peek_header(), or
      - Asserts DecryptionError on decrypt() with a captured private key.
    """
    records = []

    # 1. Header bytes representing each reserved/non-allocated variant.
    for variant in [0x00, 0x01, 0x02, 0x03, 0x05, 0x10, 0x7F, 0xFE, 0xFF]:
        # Construct a header with valid suite (0x01) but wrong variant.
        header = bytes(
            [
                0x00,  # ts msb
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                variant,
                0x01,  # suite
                0x00,
                0x00,  # ctr
                0x06,
                0x20,  # kem_ct_len = 1568
                0x00,
                0x00,
                0x00,
                0x00,  # ad_len = 0
            ]
        )
        records.append(
            {
                "name": f"variant_0x{variant:02x}_rejected",
                "op": "peek_header_should_fail",
                "envelope_hex": _hex(header + b"\x00" * 1568 + b"\x00" * 12 + b"\x00" * 16 + b"\x00" * 32),
                "error_kind": "UNKNOWN_VARIANT",
            }
        )

    # 2. Headers representing non-allocated suites (variant=0x04, suite invalid).
    # 0x05 is the first reserved-future suite byte (boundary-adjacent to the
    # 0x01/0x02 allocations); every decoder MUST reject it as UNKNOWN_SUITE.
    # (0x06 is NOT listed here: it is the hybrid suite, accepted by hybrid-
    # capable languages, so it cannot be a universal-rejection vector.)
    for suite in [0x00, 0x03, 0x04, 0x05, 0x10, 0x7F, 0xFE, 0xFF]:
        header = bytes(
            [
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x04,    # variant (valid OstrakonSeal)
                suite,   # suite (invalid)
                0x00, 0x00,  # ctr
                0x06, 0x20,  # kem_ct_len = 1568
                0x00, 0x00, 0x00, 0x00,  # ad_len = 0
            ]
        )
        records.append(
            {
                "name": f"suite_0x{suite:02x}_rejected",
                "op": "peek_header_should_fail",
                "envelope_hex": _hex(header + b"\x00" * 1568 + b"\x00" * 12 + b"\x00" * 16 + b"\x00" * 32),
                "error_kind": "UNKNOWN_SUITE",
            }
        )

    # 3. Truncated envelopes.
    records.append(
        {
            "name": "empty",
            "op": "decrypt_should_fail",
            "envelope_hex": "",
            "error_kind": "INVALID_LEN",
        }
    )
    records.append(
        {
            "name": "header_only",
            "op": "decrypt_should_fail",
            "envelope_hex": "00" * ostrakon_seal.HEADER_BYTES,
            "error_kind": "UNKNOWN_VARIANT",
        }
    )
    records.append(
        {
            "name": "header_with_bad_variant_truncated",
            "op": "decrypt_should_fail",
            "envelope_hex": "00" * ostrakon_seal.HEADER_BYTES + "ff" * 100,
            "error_kind": "UNKNOWN_VARIANT",
        }
    )

    # 4. A captured well-formed envelope with one-bit flips in critical positions.
    _reset_kat_drbg()
    seed = _kp_seed(200)
    priv, pub = ostrakon_seal.generate_keypair_from_seed(seed)
    # Counter 7 = the implicit SenderContext value at original generation
    # time; pinned explicitly since TSEAL-00053.
    env = ostrakon_seal.encrypt(b"tamper", pub, associated_data=b"ad1", sender_counter=7)
    priv_seed_hex = _hex(seed)
    priv_hex = _expanded_sk_hex(priv)
    # Positions whose flip MUST cause DecryptionError (not structural error):
    flip_targets = {
        "flip_kem_ct_byte500": ostrakon_seal.HEADER_BYTES + 500,
        "flip_ad_byte0": ostrakon_seal.HEADER_BYTES + 1568,
        "flip_nonce_byte0": ostrakon_seal.HEADER_BYTES + 1568 + 3,  # ad is 3 bytes
        "flip_aead_ct_first": ostrakon_seal.HEADER_BYTES + 1568 + 3 + 12,
        "flip_aead_tag_last": len(env) - 32 - 1,
        "flip_commit_last": len(env) - 1,
    }
    for name, idx in flip_targets.items():
        tampered = bytearray(env)
        tampered[idx] ^= 0x01
        records.append(
            {
                "name": name,
                "op": "decrypt_should_fail",
                "private_key_seed_hex": priv_seed_hex,
                "private_key_hex": priv_hex,
                "envelope_hex": _hex(bytes(tampered)),
                "expected_ad_hex": _hex(b"ad1"),
                "error_kind": "DECRYPT_FAILED",
            }
        )
    # Kept for the TSEAL-00067 records appended in section 9.
    flip_seed, flip_env = seed, env

    # 5. Suite/key consistency (whitepaper sec02/sec09, BAD_KEY). A well-formed
    # suite 0x02 (ChaCha) envelope decrypted with a private key TAGGED as suite
    # 0x01 must reject as BAD_KEY (structural), not auth-class. The key bytes
    # are valid for the envelope (same seed-derived ML-KEM-1024 key); ONLY the
    # suite tag mismatches the header, so the lone reason for rejection is the
    # suite/key-consistency check. Every port's runner tags the reconstructed
    # private key with the record's `suite` field, so the mismatch is exercised
    # uniformly. Go/Rust already enforced this; Python/C now enforce it too.
    _reset_kat_drbg()
    bk_seed = _kp_seed(250)
    bk_priv, bk_pub = ostrakon_seal.generate_keypair_from_seed(
        bk_seed, suite=ostrakon_seal.SUITE_MLKEM1024_CHACHA
    )
    bk_env = ostrakon_seal.encrypt(
        b"suite-key-mismatch", bk_pub,
        suite=ostrakon_seal.SUITE_MLKEM1024_CHACHA, associated_data=b"",
        sender_counter=8,  # implicit value at original generation (TSEAL-00053)
    )
    records.append(
        {
            "name": "bad_key_suite_mismatch",
            "op": "decrypt_should_fail",
            # Key tagged 0x01; the envelope header is 0x02 -> BAD_KEY.
            "suite": ostrakon_seal.SUITE_MLKEM1024_AESGCM,
            "private_key_seed_hex": _hex(bk_seed),
            "private_key_hex": _expanded_sk_hex(bk_priv),
            "envelope_hex": _hex(bk_env),
            "expected_ad_hex": "",
            "error_kind": "BAD_KEY",
        }
    )

    # 6. Truncation classes (TESS-00009 / TP-045). A well-formed envelope cut
    # short MUST fail the total-length-vs-declared-lengths check with the
    # INVALID_LEN class — never auth-class. The private key is included so
    # every runner exercises decrypt() (the truncated envelopes still carry a
    # perfectly valid 16-byte header, so a key-less record would degrade to a
    # peek_header call that succeeds). Cut points:
    #   - mid-KEM_CT          (700 bytes into the 1568-byte KEM ciphertext)
    #   - mid-AEAD_CT         (3 bytes into the AEAD ciphertext)
    #   - one byte short of the commit tag (empty-plaintext envelope, so the
    #     missing byte provably falls inside the 32-byte commit region)
    # All three land below HEADER + kem_ct_len + ad_len + NONCE + TAG + COMMIT.
    # Explicit sender_counter values: implicit-counter encrypts would advance
    # the module-level SenderContext and shift the ctr field of every later
    # implicit envelope (mutating frozen records downstream).
    _reset_kat_drbg()
    tr_seed = _kp_seed(260)
    tr_priv, tr_pub = ostrakon_seal.generate_keypair_from_seed(tr_seed)
    tr_ad = b"ad"
    tr_env = ostrakon_seal.encrypt(
        b"truncation-target", tr_pub, associated_data=tr_ad, sender_counter=0
    )
    e_seed = _kp_seed(261)
    e_priv, e_pub = ostrakon_seal.generate_keypair_from_seed(e_seed)
    e_ad = b"ad3"
    e_env = ostrakon_seal.encrypt(b"", e_pub, associated_data=e_ad, sender_counter=1)
    truncations = [
        ("trunc_mid_kem_ct", tr_seed, tr_priv, tr_ad,
         tr_env[: ostrakon_seal.HEADER_BYTES + 700]),
        ("trunc_mid_aead_ct", tr_seed, tr_priv, tr_ad,
         tr_env[: ostrakon_seal.HEADER_BYTES + ostrakon_seal.MLKEM1024_CT_BYTES
                + len(tr_ad) + ostrakon_seal.AEAD_NONCE_BYTES + 3]),
        ("trunc_one_byte_short_of_commit", e_seed, e_priv, e_ad, e_env[:-1]),
    ]
    for name, seed, priv, ad, env in truncations:
        # Pin the class against the Python reference at generation time.
        try:
            ostrakon_seal.decrypt(env, priv, expected_ad=ad)
            raise AssertionError(f"{name}: truncated envelope decrypted")
        except ostrakon_seal.InvalidLength:
            pass
        records.append(
            {
                "name": name,
                "op": "decrypt_should_fail",
                "private_key_seed_hex": _hex(seed),
                "private_key_hex": _expanded_sk_hex(priv),
                "envelope_hex": _hex(env),
                "expected_ad_hex": _hex(ad),
                "error_kind": "INVALID_LEN",
            }
        )

    # 7. Wrong KEM_CT_LEN under an otherwise valid header (TESS-00009 /
    # TP-046). The field value 4096 == MAX_KEM_CT_LEN is within the structural
    # field cap but declares more KEM ciphertext than the envelope carries, so
    # decrypt MUST reject with INVALID_LEN — uniformly in every port. Since
    # TSEAL-00049 the rejection happens already in peek_header (KEM_CT_LEN is
    # pinned to the suite's ciphertext size); the frozen record and its
    # INVALID_LEN class are unchanged by that.
    _reset_kat_drbg()
    wk_seed = _kp_seed(262)
    wk_priv, wk_pub = ostrakon_seal.generate_keypair_from_seed(wk_seed)
    wk_env = bytearray(
        ostrakon_seal.encrypt(b"x", wk_pub, associated_data=b"", sender_counter=0)
    )
    wk_env[ostrakon_seal.KEM_CT_LEN_OFFSET : ostrakon_seal.KEM_CT_LEN_OFFSET + 2] = (
        ostrakon_seal.MAX_KEM_CT_LEN
    ).to_bytes(2, "big")
    wk_env = bytes(wk_env)
    # TSEAL-00053: this used to assert that peek_header *accepts* the header,
    # which TSEAL-00049 made false (peek_header now pins KEM_CT_LEN to 1568 for
    # suite 0x01) and crashed the generator. Check the raw field instead, and
    # pin that peek_header now rejects it with the same INVALID_LEN class.
    assert (
        int.from_bytes(
            wk_env[ostrakon_seal.KEM_CT_LEN_OFFSET : ostrakon_seal.KEM_CT_LEN_OFFSET + 2], "big"
        )
        == ostrakon_seal.MAX_KEM_CT_LEN
    )
    try:
        ostrakon_seal.peek_header(wk_env)
        raise AssertionError("wrong-kem_ct_len header accepted by peek_header")
    except ostrakon_seal.InvalidLength:
        pass
    try:
        ostrakon_seal.decrypt(wk_env, wk_priv, expected_ad=b"")
        raise AssertionError("wrong-kem_ct_len envelope decrypted")
    except ostrakon_seal.InvalidLength:
        pass
    records.append(
        {
            "name": "wrong_kem_ct_len_valid_header",
            "op": "decrypt_should_fail",
            "private_key_seed_hex": _hex(wk_seed),
            "private_key_hex": _expanded_sk_hex(wk_priv),
            "envelope_hex": _hex(wk_env),
            "expected_ad_hex": "",
            "error_kind": "INVALID_LEN",
        }
    )

    # 8. KEM_CT_LEN smaller than the suite's ciphertext size (TSEAL-00049).
    # Appended to invalid.json by hand in TSEAL-00049; generated here since
    # TSEAL-00053 so the file is reproducible. A 76-byte envelope (header +
    # zeroed nonce/tag/commit, no KEM ciphertext) whose header declares
    # KEM_CT_LEN = 0 under suite 0x01. Before the pin, the C port accepted it
    # and read 1568 bytes past the buffer (CWE-125). peek_header MUST reject
    # it with INVALID_LEN before any decapsulation.
    small_header = bytes(
        [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  # ts = 0
            0x04,        # variant (valid OstrakonSeal)
            0x01,        # suite 0x01
            0x00, 0x00,  # ctr
            0x00, 0x00,  # kem_ct_len = 0 (suite requires 1568)
            0x00, 0x00, 0x00, 0x00,  # ad_len = 0
        ]
    )
    small_env = small_header + bytes(
        ostrakon_seal.AEAD_NONCE_BYTES + ostrakon_seal.AEAD_TAG_BYTES + ostrakon_seal.COMMIT_BYTES
    )
    try:
        ostrakon_seal.peek_header(small_env)
        raise AssertionError("kem_ct_len=0 header accepted by peek_header")
    except ostrakon_seal.InvalidLength:
        pass
    records.append(
        {
            "name": "kem_ct_len_too_small_valid_header",
            "op": "peek_header_should_fail",
            "envelope_hex": _hex(small_env),
            "error_kind": "INVALID_LEN",
        }
    )

    # 9. TSEAL-00067 (remediation T7.2). Appended; nothing above changes.
    #  a. Suite 0x02 had no authentication-class negative at all: one-bit
    #     flips in every region of a ChaCha20-Poly1305 envelope, plus a
    #     header byte (CTR) and the FIRST commit byte, so a check that
    #     compares only part of the tag is caught.
    #  b. The same header and first-commit-byte flips for suite 0x01.
    #  c. Tampered private keys: the record's seed with one bit of d flipped
    #     derives a different (valid) key; decrypt must fail auth-class
    #     (ML-KEM-1024 implicit rejection), never succeed and never BAD_KEY.
    #     The z half is not tampered: FIPS 203 uses z only on the reject path,
    #     so a z-flipped key still opens a well-formed envelope.
    _reset_kat_drbg()
    chacha = ostrakon_seal.SUITE_MLKEM1024_CHACHA
    c_seed = _kp_seed(270)
    c_priv, c_pub = ostrakon_seal.generate_keypair_from_seed(c_seed, suite=chacha)
    c_ad = b"ad2"
    c_env = ostrakon_seal.encrypt(
        b"tamper chacha", c_pub, suite=chacha, associated_data=c_ad, sender_counter=0
    )
    c_off = ostrakon_seal.HEADER_BYTES + ostrakon_seal.MLKEM1024_CT_BYTES + len(c_ad)
    ctr_low = 9  # header bytes 8..9 are CTR (big-endian); 9 is its low byte
    flip_cases = [
        # (name, suite, seed, envelope, ad, offset)
        ("chacha_flip_header_ctr", chacha, c_seed, c_env, c_ad, ctr_low),
        ("chacha_flip_kem_ct_byte500", chacha, c_seed, c_env, c_ad, ostrakon_seal.HEADER_BYTES + 500),
        ("chacha_flip_ad_byte0", chacha, c_seed, c_env, c_ad,
         ostrakon_seal.HEADER_BYTES + ostrakon_seal.MLKEM1024_CT_BYTES),
        ("chacha_flip_nonce_byte0", chacha, c_seed, c_env, c_ad, c_off),
        ("chacha_flip_aead_ct_first", chacha, c_seed, c_env, c_ad, c_off + ostrakon_seal.AEAD_NONCE_BYTES),
        ("chacha_flip_aead_tag_last", chacha, c_seed, c_env, c_ad, len(c_env) - ostrakon_seal.COMMIT_BYTES - 1),
        ("chacha_flip_commit_first", chacha, c_seed, c_env, c_ad, len(c_env) - ostrakon_seal.COMMIT_BYTES),
        ("chacha_flip_commit_last", chacha, c_seed, c_env, c_ad, len(c_env) - 1),
        ("flip_header_ctr", ostrakon_seal.SUITE_MLKEM1024_AESGCM, flip_seed, flip_env, b"ad1", ctr_low),
        ("flip_commit_first", ostrakon_seal.SUITE_MLKEM1024_AESGCM, flip_seed, flip_env, b"ad1",
         len(flip_env) - ostrakon_seal.COMMIT_BYTES),
    ]
    for name, suite, seed, env, ad, idx in flip_cases:
        priv, _ = ostrakon_seal.generate_keypair_from_seed(seed, suite=suite)
        tampered = bytearray(env)
        tampered[idx] ^= 0x01
        tampered = bytes(tampered)
        try:
            ostrakon_seal.decrypt(tampered, priv, expected_ad=ad)
            raise AssertionError(f"{name}: tampered envelope decrypted")
        except ostrakon_seal.DecryptionError:
            pass
        records.append(
            {
                "name": name,
                "op": "decrypt_should_fail",
                "suite": suite,
                "private_key_seed_hex": _hex(seed),
                "private_key_hex": _expanded_sk_hex(priv),
                "envelope_hex": _hex(tampered),
                "expected_ad_hex": _hex(ad),
                "error_kind": "DECRYPT_FAILED",
            }
        )
    for name, suite, seed, env, ad in [
        ("tampered_seed_d_aesgcm", ostrakon_seal.SUITE_MLKEM1024_AESGCM, flip_seed, flip_env, b"ad1"),
        ("tampered_seed_d_chacha", chacha, c_seed, c_env, c_ad),
    ]:
        bad_seed = bytearray(seed)
        bad_seed[0] ^= 0x01
        bad_seed = bytes(bad_seed)
        bad_priv, _ = ostrakon_seal.generate_keypair_from_seed(bad_seed, suite=suite)
        try:
            ostrakon_seal.decrypt(env, bad_priv, expected_ad=ad)
            raise AssertionError(f"{name}: tampered key decrypted")
        except ostrakon_seal.DecryptionError:
            pass
        records.append(
            {
                "name": name,
                "op": "decrypt_should_fail",
                "suite": suite,
                "private_key_seed_hex": _hex(bad_seed),
                "private_key_hex": _expanded_sk_hex(bad_priv),
                "envelope_hex": _hex(env),
                "expected_ad_hex": _hex(ad),
                "error_kind": "DECRYPT_FAILED",
            }
        )

    # 10. TSEAL-00092 (remediation T9.7, seal-interop-matrix-11). Appended;
    # nothing above changes. A double fault: a suite 0x02 envelope cut to 900
    # bytes, opened with a key tagged 0x01. Whitepaper §9 orders the
    # private-key suite check (5) before the envelope-length check (6), so
    # the answer is BAD_KEY, not INVALID_LEN (Rust answered INVALID_LEN).
    _reset_kat_drbg()
    df_seed = _kp_seed(280)
    _, df_pub = ostrakon_seal.generate_keypair_from_seed(df_seed, suite=chacha)
    df_env = ostrakon_seal.encrypt(
        b"double fault", df_pub, suite=chacha, associated_data=b"", sender_counter=0
    )[:900]
    df_priv, _ = ostrakon_seal.generate_keypair_from_seed(
        df_seed, suite=ostrakon_seal.SUITE_MLKEM1024_AESGCM
    )
    try:
        ostrakon_seal.decrypt(df_env, df_priv, expected_ad=b"")
        raise AssertionError("double fault: truncated envelope decrypted")
    except ostrakon_seal.BadKey:
        pass
    records.append(
        {
            "name": "double_fault_truncated_key_suite_mismatch",
            "op": "decrypt_should_fail",
            "suite": ostrakon_seal.SUITE_MLKEM1024_AESGCM,
            "private_key_seed_hex": _hex(df_seed),
            "private_key_hex": _expanded_sk_hex(df_priv),
            "envelope_hex": _hex(df_env),
            "expected_ad_hex": "",
            "error_kind": "BAD_KEY",
        }
    )

    # 11. TSEAL-00103 (v2 internal AI review, coverage gap 2). Appended;
    # nothing above changes. OstrakonSeal v2 uses variant 0x06 (draft in
    # REGISTRY.md), and no v1 record showed a v1 decoder rejecting it.
    #  a. The synthetic header for 0x06, same shape as section 1 (0x06 is
    #     not in that list because it is appended here, at the end).
    #  b. A REAL v2 profile-0x01 envelope (see _v2_cross_rejection_envelope),
    #     rejected by peek_header and, with a valid suite-0x01 key derived
    #     from the very ML-KEM-1024 seed that opens its v2 stanza, by
    #     decrypt: the variant byte alone decides, before any key use.
    header_0x06 = bytes(
        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x01, 0x00, 0x00, 0x06, 0x20, 0x00, 0x00, 0x00, 0x00]
    )
    records.append(
        {
            "name": "variant_0x06_rejected",
            "op": "peek_header_should_fail",
            "envelope_hex": _hex(header_0x06 + b"\x00" * 1568 + b"\x00" * 12 + b"\x00" * 16 + b"\x00" * 32),
            "error_kind": "UNKNOWN_VARIANT",
        }
    )
    v2_env = _v2_cross_rejection_envelope()
    v1_priv, _ = ostrakon_seal.generate_keypair_from_seed(_V2_XREJ_SEED)
    for name, call in [
        ("v2_profile1_envelope_rejected", lambda: ostrakon_seal.peek_header(v2_env)),
        ("v2_profile1_envelope_decrypt_rejected",
         lambda: ostrakon_seal.decrypt(v2_env, v1_priv, expected_ad=b"")),
    ]:
        try:
            call()
            raise AssertionError(f"{name}: v1 accepted a v2 envelope")
        except ostrakon_seal.UnknownVariant:
            pass
    records.append(
        {
            "name": "v2_profile1_envelope_rejected",
            "op": "peek_header_should_fail",
            "envelope_hex": _hex(v2_env),
            "error_kind": "UNKNOWN_VARIANT",
        }
    )
    records.append(
        {
            "name": "v2_profile1_envelope_decrypt_rejected",
            "op": "decrypt_should_fail",
            "suite": ostrakon_seal.SUITE_MLKEM1024_AESGCM,
            "private_key_seed_hex": _hex(_V2_XREJ_SEED),
            "private_key_hex": _expanded_sk_hex(v1_priv),
            "envelope_hex": _hex(v2_env),
            "expected_ad_hex": "",
            "error_kind": "UNKNOWN_VARIANT",
        }
    )

    _write(VECTORS_DIR / "invalid.json", records)


# ---------------------------------------------------------------------------
# TSEAL-00103: a real OstrakonSeal v2 envelope for v1 cross-rejection.
#
# v2 sealing draws the file key, the payload salt and the HPKE encapsulation
# from the OS CSPRNG, and `cryptography` offers no derandomised HPKE. As with
# the hybrid X25519 ephemerals above, the one non-reproducible piece is a
# *captured input*: the 1620-byte profile-0x01 stanza (tag ‖ HPKE enc ‖
# wrapped file key), pinned in _PINNED_V2_STANZA. The file key and salt come
# from fixed SHAKE-256 labels and are swapped in through the v2 module's
# private seams (_random_file_key, _random_salt, _make_stanza; generator use
# only, as in generate_v2_draft.py), so every other byte (FIXED header,
# header MAC, payload commitment, chunks) is re-derived and --check compares
# the envelope byte for byte. The envelope is then opened by the v2 Python
# reference with the fixed-seed identity _V2_XREJ_SEED (the pinned stanza
# must really wrap the derived file key under that identity's key, or the
# header MAC fails), so the record is provably a real v2 envelope, and its
# variant byte is asserted to be 0x06. To re-pin (never needed for a shipped
# record), set _PINNED_V2_STANZA = None: the generator prints a fresh stanza.
_V2_XREJ_SEED = hashlib.shake_256(b"ostrakon-seal invalid.json v2 cross-rejection identity").digest(64)
_V2_XREJ_MESSAGE = b"OstrakonSeal v2 envelope: every v1 decoder must reject variant 0x06"
_PINNED_V2_STANZA = (
    "c8fcb34f79402915c23c4192f763b19c876afa6a95848f465e24f421902cca43e9bea0300b30473be5e692bd716b7070"
    "a5ba1929c8cb7b5a234c07553152dc5da527fd3be3a589dc65357c2fd6cecc8a0a8c7bb391150838108e5d5f5e45367a"
    "e2049854e4b91bb50b4646b857cceb7e1f538ca6340bc4a0f94afa93a3e8b6d3f1b73c50ec4642b02e55e03a67c83800"
    "a70da6e5095716ab195b03533cabc47aeb81cd21f2102b9463acf28ae59213eda1fa3890e304b050431ddba03be0b505"
    "644007a0aa30793e7a91d46d49fa219470597d452330a53f22890e34f4d89ec370353494fcbe9717ebd1dada094fc7d1"
    "05ab5487cba3f40deaa9f13cdd18d6e9dce148cec921c8d3012e3a274afda1b8ea43b2a41f6967cbb226b6420234202f"
    "6a49c80e76ef388c3b04e2a5006773b60095ba43b58c9fc130ec1df80bf66cad139d1a0ad2acbfa33a53471b22d18ad7"
    "91f6e4d235ec9434b7127d90b9e1b4e5a7b9f002d78a02ec76450bc8c5d0c23a68baf5c824a323cb7091057165b24d8e"
    "2dfa46e019702c65ddaa9a0a7d5515c6cf733ceb9859e8cb5ce9de0215087ed9a38a355fbef15d2ad9ff6b257de240ed"
    "8990c66507ebd09a785a10d28ad8b712f8a8abc482b5812d65523141b45227ba3e6262689e3217737c038ad1535cc095"
    "9d6d68b9ad879571c57bed09b06479c43ab4e20c9f22942a285b54bf87277b2aa0d4a8e0fdd2d4395a38e535930f4ada"
    "35d261c474573ee524f790796bccf75d4da5c850c3eefa75a7885cdb4a39efb932ce7f5b1f139c2eea531a3eab344e8e"
    "9136f3bfc4ea172fd239c7b6631735bcea5c4d966c736e182bcb53dc1e045d65d6d634ef29a77ab5041bf6f633f3f39b"
    "00167ccaffc1fd045d2bc40f53a3e3c7b01ba6678f425146dd8bfb037fcadfee20f910fea0fffb624bc03160111ba642"
    "a0dcca19f884386e2d1806ddbe50b5040a1a3fd671fcac7184b83abadf47b1bf5ad2e9991f111f907dd53a3146689df6"
    "cdc4a1af24bcd2a847f6f0189544bbc10a317eb41eb5b90c54db82392ef794981294562125f78cb452ac489d7a361069"
    "eb939506e61b35bda11c6e605c4e49b64fdbc6561e1c075d02e3cedf9ad9af790d0a2d1a3555334bd96d2220cf870508"
    "f0913c35100f24707d3371e10e92f13dfe1d7bf85820951f3f8d3dd863ef74d640b4a2010f7ec3f65d42bf25da781438"
    "fda6bfa2cf0824ad9cec751ef162130b0d90c91141612edadc40cdec7930ca65835f0e558f91d61d5bd04232e77586b5"
    "461c2fb8cf9032f642a6158ecabaa750508f14955973b5558e14257896ccad127989b6bca12834808539fb9b608d6326"
    "f9fe3daa8c389ec174adb07a3c1565fa0515fba54254787f32df29dc97922470c995bfb5f4f7dfff4a948ca5601fd09b"
    "157568075d0f7eb1e98ced1dd343c093b42c62c6e020376e0ecefb2b165783c5dd6cc923b2d472820526417bf0ab9da3"
    "f648aa23dec9a12486d92833e2f147dfd41c03a3b1a883aff30ab0d01d151236d47744c80003398697e72d0174f5cf56"
    "ae664daec43ccd30a794236b96c74c760bb052ab5f39f4d16b8456577c41103e3b5e45e6d492a196173920f892a5ffb5"
    "c222199e4c4860c2dc6d9bcf53b2246216b6f4521911d0bff3d90d4701f6be6b974ee8cc9b225b56e4faa57a620ad736"
    "993bb1e4a95f250202bf75e4a29ddf0c0b20a8b3decc136e3150ed94e1f5a5688ed13d2dc0e4be5cecdb2f96f881402c"
    "70cb43d91fb3fd67895c6e1eba363f9259f44c56ffba9e8e944216792a19b410c51a436243d598bb1daa13908d717cf7"
    "d38fd55ad9d46cfa158bc6233af796ac902f910f2b9e3fff9852e757b5b976147ee99a8b0a019ca04e9c9cae019f41a3"
    "1e81a8ed9dc01497b254bad289e417832f1048d3a4021b88f4900061a8a6ffe75e15d10a7189589ad30e5a7cdce933db"
    "a154a67b73e5ab81b8136b06735d40903654ae994c238297fb24a6eb500590c9242416086d9d8b85ee6e1389c58bd760"
    "8e6c463f3e1f8ef37c6686cb3295bf6ae9da576dc567e9b84dbb1543b2971c9f860333edb01fcdd11361ddb70a6ebb04"
    "14b77ed2d8e5d866b3c331859a8ecf77113150db91f5345480d6b8a7a74f1498e175f6d55e8581c55d5c86d2630ab58a"
    "111165c952c575968ea5b71ed3a885d729a31e8e0ecc441c25e7dd8ebfc20bc96d634be0356cacbf8fb0eaa2fb70d18b"
    "4d2418f474a4935a0ecce08b82ba2d8a078a07b2f5b47d0305481e19bb9ea5242322c85b"
)


def _v2_cross_rejection_envelope() -> bytes:
    import ostrakon_seal_v2 as v2

    ident = v2.Identity.from_seed(v2.PROFILE_MLKEM1024, _V2_XREJ_SEED)
    file_key = hashlib.shake_256(b"ostrakon-seal invalid.json v2 file key").digest(v2.FILE_KEY_LEN)
    salt = hashlib.shake_256(b"ostrakon-seal invalid.json v2 salt").digest(v2.SALT_LEN)
    saved = (v2._random_file_key, v2._random_salt, v2._make_stanza)
    made = []

    def make(fk, r, fixed, anon):
        assert fk == file_key and r == ident.public_key and not anon
        if _PINNED_V2_STANZA is None:
            made.append(saved[2](fk, r, fixed, anon))
            return made[-1]
        return bytes.fromhex(_PINNED_V2_STANZA)

    v2._random_file_key = lambda: file_key
    v2._random_salt = lambda: salt
    v2._make_stanza = make
    try:
        env = v2.seal(_V2_XREJ_MESSAGE, [ident.public_key], b"", ts_ms=KAT_TS_MS)
    finally:
        v2._random_file_key, v2._random_salt, v2._make_stanza = saved
    if made:
        print(f"_PINNED_V2_STANZA (new, paste into generate.py):\n{made[0].hex()}", file=sys.stderr)
    assert env[6] == v2.VARIANT == 0x06 and env[7] == v2.PROFILE_MLKEM1024
    msg, res = v2.open_envelope(env, ident, b"")
    assert msg == _V2_XREJ_MESSAGE and res.profile == v2.PROFILE_MLKEM1024
    return env


def make_kyberslash_regression_vectors():
    """
    Functional ML-KEM decapsulation-rejection vectors (append-only negative KAT).

    Each record is a well-formed suite 0x01 envelope with a corrupted ML-KEM-1024
    ciphertext that forces the full decaps path; every port must reject it with
    DecryptionError. The file name is historical: these records test functional
    rejection only, assert nothing about timing and are not KyberSlash coverage
    (TSEAL-00086). The KyberSlash mitigation is the pinned post-patch libraries.
    """
    path = VECTORS_DIR / "kyberslash_regression.json"

    # TSEAL-00053: every record is regenerated from its inputs (append new
    # cases at the end of this list). The earlier version copied existing
    # records out of the shipped file and only generated missing ones, so a
    # dry run or --check could never detect a drifted record.
    new_records = []
    cases = [
        # Byte 768 inside KEM_CT — mid-body decaps (distinct from invalid.json
        # flip_kem_ct_byte500). Dedicated seed namespace 910_001+.
        # (name, seed index, KEM_CT offset, xor mask, sender counter)
        ("mlkem_ct_corrupt_byte768", 910_001, 768, 0x42, 0),
    ]
    for name, seed_index, kem_rel, xor_byte, counter in cases:
        _reset_kat_drbg()
        seed = _kp_seed(seed_index)
        priv, pub = ostrakon_seal.generate_keypair_from_seed(seed)
        env = ostrakon_seal.encrypt(
            b"kyberslash regression KAT", pub, suite=ostrakon_seal.SUITE_MLKEM1024_AESGCM,
            associated_data=b"", sender_counter=counter,
        )
        tampered = bytearray(env)
        off = ostrakon_seal.HEADER_BYTES + kem_rel
        tampered[off] ^= xor_byte
        try:
            ostrakon_seal.decrypt(bytes(tampered), priv, expected_ad=b"")
        except ostrakon_seal.DecryptionError:
            pass
        else:
            raise SystemExit(f"kyberslash regression record {name!r} unexpectedly decrypted")
        new_records.append(
            {
                "name": name,
                "op": "decrypt_should_fail",
                "suite": ostrakon_seal.SUITE_MLKEM1024_AESGCM,
                "private_key_seed_hex": _hex(seed),
                "private_key_hex": _expanded_sk_hex(priv),
                "envelope_hex": _hex(bytes(tampered)),
                "expected_ad_hex": "",
                "error_kind": "DECRYPT_FAILED",
            }
        )

    _write(path, new_records)


def make_ad_binding_vectors():
    """
    Positive and negative cases for the canonical OstrakonID-as-AD pattern.

    Each record carries (private_key, envelope, the AD it was encrypted with).
    Positive cases pass `expected_ad = bound_ad` and assert decrypt succeeds.
    Negative cases pass a different `expected_ad` and assert DecryptionError.
    """
    _reset_kat_drbg()
    records = []

    seed = _kp_seed(300)
    priv, pub = ostrakon_seal.generate_keypair_from_seed(seed)
    priv_seed_hex = _hex(seed)
    priv_hex = _expanded_sk_hex(priv)
    # Simulate a 41-byte OstrakonID.
    ostrakon_id_a = bytes(range(41))
    ostrakon_id_b = bytes(range(1, 42))  # differs in every byte

    # TSEAL-00053: counters 8 and 9 are the implicit SenderContext values at
    # original generation, before bad_key_suite_mismatch (PQCK-00035) added
    # an implicit encrypt earlier in the run and shifted them to 9 and 10 —
    # which is why this file stopped reproducing. Pinned explicitly now.
    env_a = ostrakon_seal.encrypt(b"payload-A", pub, associated_data=ostrakon_id_a, sender_counter=8)
    env_b = ostrakon_seal.encrypt(b"payload-B", pub, associated_data=ostrakon_id_b, sender_counter=9)

    def _record(name, op, env, ad, extra=None):
        r = {
            "name": name,
            "op": op,
            "private_key_seed_hex": priv_seed_hex,
            "private_key_hex": priv_hex,
            "envelope_hex": _hex(env),
            "expected_ad_hex": _hex(ad),
        }
        if extra:
            r.update(extra)
        return r

    records.append(_record("positive_pqid_a", "decrypt", env_a, ostrakon_id_a,
                           {"expected_plaintext_hex": _hex(b"payload-A")}))
    records.append(_record("positive_pqid_b", "decrypt", env_b, ostrakon_id_b,
                           {"expected_plaintext_hex": _hex(b"payload-B")}))
    records.append(_record("negative_a_with_b", "decrypt_should_fail", env_a, ostrakon_id_b,
                           {"error_kind": "DECRYPT_FAILED"}))
    records.append(_record("negative_b_with_a", "decrypt_should_fail", env_b, ostrakon_id_a,
                           {"error_kind": "DECRYPT_FAILED"}))
    ostrakon_id_a_flipped = bytearray(ostrakon_id_a)
    ostrakon_id_a_flipped[0] ^= 0x01
    records.append(_record("negative_a_one_bit_flip", "decrypt_should_fail",
                           env_a, bytes(ostrakon_id_a_flipped),
                           {"error_kind": "DECRYPT_FAILED"}))
    records.append(_record("negative_a_short_ad", "decrypt_should_fail",
                           env_a, ostrakon_id_a[:-1],
                           {"error_kind": "DECRYPT_FAILED"}))

    _write(VECTORS_DIR / "ad_binding.json", records)


def make_commitment_vectors():
    """
    UtC commit tag KATs: given (K_commit, header, kem_ct, ad, aead_ct),
    the COMMIT is uniquely determined as HMAC-SHA3-256 over the concatenation.

    This file pins the HMAC-SHA3-256 binding so language ports cannot
    silently substitute a different commitment scheme.
    """
    records = []
    cases = [
        ("zero_key_empty_msg", bytes(32), b"", b"", b"", b""),
        (
            "tiny_inputs",
            bytes(range(32)),
            b"hdr-16-byte-pqcryp",  # 18-byte stand-in for header
            b"kem-ct-stand-in",
            b"ad",
            b"ct",
        ),
        (
            "large_msg",
            bytes(reversed(range(32))),
            b"\x00" * 16,
            b"K" * 1568,
            b"D" * 41,
            b"C" * 1024,
        ),
        # TSEAL-00067 (remediation T7.2): envelope-shaped inputs (a real
        # 16-byte header) so each port's own commitment function, whose header
        # argument is fixed at 16 bytes in C, can be fed every field as is.
        # The last two straddle the C port's 16 KiB stack buffer
        # (header + KEM_CT + AD + AEAD_CT = 16384, then 16385 -> heap path).
        (
            "header16_hybrid_shape",
            bytes(range(0x40, 0x60)),
            bytes.fromhex("018bcfe56800" "04" "06" "0007" "0640" "00000029"),
            bytes((i * 7) & 0xFF for i in range(1600)),
            bytes(range(41)),
            b"E" * (5 + 16),
        ),
        (
            "header16_total_16384",
            bytes(range(0x80, 0xA0)),
            bytes.fromhex("018bcfe56800" "04" "01" "0000" "0620" "00000000"),
            b"\x5a" * 1568,
            b"",
            b"\xa5" * (16384 - 16 - 1568),
        ),
        (
            "header16_total_16385",
            bytes(range(0xA0, 0xC0)),
            bytes.fromhex("018bcfe56800" "04" "02" "ffff" "0620" "00000001"),
            b"\x5a" * 1568,
            b"\x01",
            b"\xa5" * (16384 - 16 - 1568),
        ),
    ]
    for name, k_commit, hdr, kem_ct, ad, ct in cases:
        commit = ostrakon_seal._utc_commit(k_commit, hdr, kem_ct, ad, ct)
        records.append(
            {
                "name": name,
                "op": "utc_commit",
                "k_commit_hex": _hex(k_commit),
                "header_hex": _hex(hdr),
                "kem_ct_hex": _hex(kem_ct),
                "ad_hex": _hex(ad),
                "aead_ct_hex": _hex(ct),
                "expected_commit_hex": _hex(commit),
            }
        )
    _write(VECTORS_DIR / "commitment.json", records)


def make_min_timestamp_vectors():
    """validate_min_timestamp parallels ostrakon-id/ostrakon-hash analogues."""
    _reset_kat_drbg()
    records = []
    _, pub = ostrakon_seal.generate_keypair_from_seed(_kp_seed(500))
    env = ostrakon_seal.encrypt(b"x", pub, sender_counter=0)
    for name, min_ms, expected in [
        ("min_lt_ts", KAT_TS_MS - 1, True),
        ("min_eq_ts", KAT_TS_MS, True),
        ("min_gt_ts", KAT_TS_MS + 1, False),
        ("min_far_future", KAT_TS_MS * 2, False),
    ]:
        records.append(
            {
                "name": name,
                "op": "validate_min_timestamp",
                "envelope_hex": _hex(env),
                "min_ms": min_ms,
                "expected": expected,
            }
        )
    _write(VECTORS_DIR / "min_timestamp.json", records)


def make_hybrid_decrypt_vectors():
    """KAT pairs for the v1.2 hybrid suite 0x06.

    Each record carries:
      - private_key_seed_hex: 96-byte hybrid seed (FIPS 203 64 || X25519 32)
      - private_key_hex:       3200-byte expanded form (ML-KEM-1024 sk || X25519 sk)
      - envelope_hex
      - expected_ad_hex, expected_plaintext_hex

    Languages that don't yet support suite 0x06 should skip this file.
    """
    _reset_kat_drbg()
    records = []
    cases = [
        ("hybrid_empty", b"", b""),
        ("hybrid_short", b"hello hybrid", b""),
        ("hybrid_with_ad", b"with AD", b"pqid-like-41-byte-string-padded___........"),
        ("hybrid_medium", b"X" * 256, b""),
    ]
    suite = ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM
    for idx, (name, pt, ad) in enumerate(cases):
        seed = _hybrid_seed(idx)
        priv, pub = ostrakon_seal.generate_keypair_from_seed(seed, suite=suite)
        # Counters 10..13: implicit SenderContext values at original
        # generation, pinned since TSEAL-00053; ephemeral pinned (see
        # _PINNED_HYBRID_EPH_PK).
        env = _hybrid_encrypt_pinned(
            pt, pub, priv, associated_data=ad, sender_counter=10 + idx,
            eph_pk_hex=_PINNED_HYBRID_EPH_PK[name],
        )
        assert ostrakon_seal.decrypt(env, priv, expected_ad=ad) == pt
        records.append({
            "name": name,
            "op": "decrypt",
            "suite": suite,
            "private_key_seed_hex": _hex(seed),
            "private_key_hex": _expanded_sk_hex(priv),
            "public_key_hex": _hex(pub.to_bytes()),
            "envelope_hex": _hex(env),
            "expected_ad_hex": _hex(ad),
            "expected_plaintext_hex": _hex(pt),
        })
    _write(VECTORS_DIR / "hybrid_decrypt.json", records)


def make_hybrid_ad_binding_vectors():
    """OstrakonID-as-AD positive/negative for the hybrid suite."""
    _reset_kat_drbg()
    records = []
    suite = ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM
    seed = _hybrid_seed(100)
    priv, pub = ostrakon_seal.generate_keypair_from_seed(seed, suite=suite)
    seed_hex = _hex(seed)
    priv_hex = _expanded_sk_hex(priv)
    ostrakon_id_a = bytes(range(41))
    ostrakon_id_b = bytes(range(1, 42))
    # Counters 14/15 and the ephemerals are pinned (TSEAL-00053), as in
    # make_hybrid_decrypt_vectors.
    env_a = _hybrid_encrypt_pinned(
        b"payload-A", pub, priv, associated_data=ostrakon_id_a, sender_counter=14,
        eph_pk_hex=_PINNED_HYBRID_EPH_PK["hybrid_ad_binding_a"],
    )
    env_b = _hybrid_encrypt_pinned(
        b"payload-B", pub, priv, associated_data=ostrakon_id_b, sender_counter=15,
        eph_pk_hex=_PINNED_HYBRID_EPH_PK["hybrid_ad_binding_b"],
    )
    assert ostrakon_seal.decrypt(env_a, priv, expected_ad=ostrakon_id_a) == b"payload-A"
    assert ostrakon_seal.decrypt(env_b, priv, expected_ad=ostrakon_id_b) == b"payload-B"

    def _rec(name, op, env, ad, extra=None):
        r = {
            "name": name, "op": op, "suite": suite,
            "private_key_seed_hex": seed_hex,
            "private_key_hex": priv_hex,
            "envelope_hex": _hex(env),
            "expected_ad_hex": _hex(ad),
        }
        if extra:
            r.update(extra)
        return r

    records.append(_rec("hybrid_positive_a", "decrypt", env_a, ostrakon_id_a,
                        {"expected_plaintext_hex": _hex(b"payload-A")}))
    records.append(_rec("hybrid_positive_b", "decrypt", env_b, ostrakon_id_b,
                        {"expected_plaintext_hex": _hex(b"payload-B")}))
    records.append(_rec("hybrid_neg_a_with_b", "decrypt_should_fail", env_a, ostrakon_id_b,
                        {"error_kind": "DECRYPT_FAILED"}))
    records.append(_rec("hybrid_neg_flip_x25519_eph", "decrypt_should_fail",
                        bytes(bytearray(env_a)[:ostrakon_seal.HEADER_BYTES + ostrakon_seal.MLKEM1024_CT_BYTES + 5]
                              + bytes([env_a[ostrakon_seal.HEADER_BYTES + ostrakon_seal.MLKEM1024_CT_BYTES + 5] ^ 0x01])
                              + bytearray(env_a)[ostrakon_seal.HEADER_BYTES + ostrakon_seal.MLKEM1024_CT_BYTES + 6:]),
                        ostrakon_id_a, {"error_kind": "DECRYPT_FAILED"}))

    # TSEAL-00067 (remediation T7.2, finding harness-seal-scripts-1). The C
    # hybrid decrypt has its own acceptance condition, and until now the only
    # hybrid negatives were an AD mismatch and an X25519-ephemeral flip, so a
    # hybrid path that skipped the commitment, nonce or AEAD-tag check stayed
    # green. One-bit flips of env_a in every region, plus tampered seeds.
    # Appended after the frozen records; env_a is reused, so no new ephemeral
    # needs pinning and no DRBG draw moves.
    hdr = ostrakon_seal.HEADER_BYTES
    a_off = hdr + ostrakon_seal.HYBRID_CT_BYTES + len(ostrakon_id_a)  # nonce start
    hybrid_flips = [
        ("hybrid_neg_flip_header_ctr", 9),  # low byte of CTR
        ("hybrid_neg_flip_mlkem_ct_byte500", hdr + 500),
        ("hybrid_neg_flip_ad_byte0", hdr + ostrakon_seal.HYBRID_CT_BYTES),
        ("hybrid_neg_flip_nonce_byte0", a_off),
        ("hybrid_neg_flip_nonce_last", a_off + ostrakon_seal.AEAD_NONCE_BYTES - 1),
        ("hybrid_neg_flip_aead_ct_first", a_off + ostrakon_seal.AEAD_NONCE_BYTES),
        ("hybrid_neg_flip_aead_tag_last", len(env_a) - ostrakon_seal.COMMIT_BYTES - 1),
        ("hybrid_neg_flip_commit_first", len(env_a) - ostrakon_seal.COMMIT_BYTES),
        ("hybrid_neg_flip_commit_last", len(env_a) - 1),
    ]
    for name, idx in hybrid_flips:
        tampered = bytearray(env_a)
        tampered[idx] ^= 0x01
        tampered = bytes(tampered)
        try:
            ostrakon_seal.decrypt(tampered, priv, expected_ad=ostrakon_id_a)
            raise AssertionError(f"{name}: tampered hybrid envelope decrypted")
        except ostrakon_seal.DecryptionError:
            pass
        records.append(_rec(name, "decrypt_should_fail", tampered, ostrakon_id_a,
                            {"error_kind": "DECRYPT_FAILED"}))
    # Tampered hybrid private keys: one bit of the ML-KEM d half, and one bit
    # of the X25519 scalar (byte 65 = scalar byte 1, outside the RFC 7748
    # clamped bits). Each derives a different valid key, so decrypt fails
    # auth-class through implicit rejection / combiner divergence.
    for name, pos in [("hybrid_neg_tampered_seed_mlkem_d", 0),
                      ("hybrid_neg_tampered_seed_x25519", ostrakon_seal.KEYPAIR_SEED_BYTES + 1)]:
        bad_seed = bytearray(seed)
        bad_seed[pos] ^= 0x01
        bad_seed = bytes(bad_seed)
        bad_priv, _ = ostrakon_seal.generate_keypair_from_seed(bad_seed, suite=suite)
        try:
            ostrakon_seal.decrypt(env_a, bad_priv, expected_ad=ostrakon_id_a)
            raise AssertionError(f"{name}: tampered hybrid key decrypted")
        except ostrakon_seal.DecryptionError:
            pass
        r = _rec(name, "decrypt_should_fail", env_a, ostrakon_id_a, {"error_kind": "DECRYPT_FAILED"})
        r["private_key_seed_hex"] = _hex(bad_seed)
        r["private_key_hex"] = _expanded_sk_hex(bad_priv)
        records.append(r)

    # TSEAL-00087 (follow-up to TSEAL-00080, review finding RS-1). The
    # upstream_import.json low-order-ephemeral records swap the ephemeral of
    # an honest envelope, so the combiner diverges and every port fails the
    # AEAD/commitment check even if it accepted the all-zero X25519 secret.
    # These envelopes are built *over* the all-zero secret: combiner, nonce,
    # commitment and AEAD tag are all consistent with x_ss = 0^32, so only a
    # decrypt-side low-order check (a refused DH, or Rust's
    # was_contributory()) makes them fail. Appended after the frozen records;
    # the ML-KEM encapsulations are the next draws of the seeded DRBG, so no
    # earlier record moves.
    for name, eph_pk, ctr in [
        ("hybrid_neg_low_order_eph_zero_secret_u0", bytes(32), 16),
        ("hybrid_neg_low_order_eph_zero_secret_u1", (1).to_bytes(32, "little"), 17),
    ]:
        crafted = _hybrid_encrypt_zero_x25519(
            b"low-order", pub, associated_data=ostrakon_id_a, sender_counter=ctr, eph_pk=eph_pk,
        )
        try:
            ostrakon_seal.decrypt(crafted, priv, expected_ad=ostrakon_id_a)
            raise AssertionError(f"{name}: all-zero X25519 secret envelope decrypted")
        except ostrakon_seal.DecryptionError:
            pass
        records.append(_rec(name, "decrypt_should_fail", crafted, ostrakon_id_a,
                            {"error_kind": "DECRYPT_FAILED"}))
    _write(VECTORS_DIR / "hybrid_ad_binding.json", records)


def _hybrid_encrypt_zero_x25519(pt, pub, *, associated_data, sender_counter, eph_pk):
    """Hybrid encrypt whose KEM step uses `eph_pk` (a low-order X25519 point)
    as the ephemeral and the all-zero X25519 shared secret in the combiner —
    what a malicious sender who skips the DH would produce (TSEAL-00087).
    ML-KEM-1024 encaps comes from the seeded DRBG. The reference's own
    `_encaps` is restored before returning."""
    suite = ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM
    ml_kem_pk = pub.to_bytes()[: ostrakon_seal.MLKEM1024_PK_BYTES]
    real_encaps = ostrakon_seal._encaps

    def zero_encaps(enc_suite, recipient_pub):
        assert enc_suite == suite and recipient_pub.to_bytes() == pub.to_bytes()
        ss_mlkem, ml_kem_ct = _kat_mlkem_encaps(ml_kem_pk)
        return (ostrakon_seal._hybrid_combine(ss_mlkem, bytes(32), ml_kem_ct, eph_pk),
                ml_kem_ct + eph_pk)

    ostrakon_seal._encaps = zero_encaps
    try:
        return ostrakon_seal.encrypt(
            pt, pub, suite=suite, associated_data=associated_data,
            sender_counter=sender_counter,
        )
    finally:
        ostrakon_seal._encaps = real_encaps


def make_hybrid_peek_header_vectors():
    """Hybrid header parsing — kem_ct_len should report 1600."""
    _reset_kat_drbg()
    records = []
    suite = ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM
    _, pub = ostrakon_seal.generate_keypair_from_seed(_hybrid_seed(200), suite=suite)
    env = ostrakon_seal.encrypt(b"x", pub, suite=suite, associated_data=b"", sender_counter=0)
    records.append({
        "name": "hybrid_ctr0_ad0",
        "op": "peek_header",
        "header_hex": _hex(env[:ostrakon_seal.HEADER_BYTES]),
        "expected": {
            "timestamp_ms": KAT_TS_MS,
            "variant": 0x04,
            "suite": suite,
            "counter": 0,
            "kem_ct_len": 1600,
            "ad_len": 0,
        },
    })
    _write(VECTORS_DIR / "hybrid_peek_header.json", records)


# DER prefix of a seed-only ML-KEM-1024 PKCS#8 PrivateKeyInfo
# (draft-ietf-lamps-kyber-certificates, `seed [0] IMPLICIT OCTET STRING (SIZE 64)`):
#
#   30 54                      SEQUENCE, 84 bytes
#      02 01 00                  INTEGER 0 (version)
#      30 0b                     SEQUENCE (AlgorithmIdentifier)
#         06 09 608648016503040403   OID 2.16.840.1.101.3.4.4.3 (id-alg-ml-kem-1024)
#      04 42                     OCTET STRING, 66 bytes (privateKey)
#         80 40                    [0] IMPLICIT, 64 bytes: the seed d || z
#
# 22 bytes of prefix + 64 bytes of seed = 86 bytes. This is what OpenSSL 3.5+
# writes with `ml-kem.output_formats=seed-only` and what JDK 27 emits by
# default. OstrakonSeal ships no PKCS#8 API; the record documents the mapping
# so integrators can move a seed in and out of KMS/HSM tooling (TSEAL-00056).
PKCS8_MLKEM1024_SEED_PREFIX = bytes.fromhex("3054020100300b06096086480165030404030442" "8040")


def make_key_interchange_vectors():
    """The 64-byte (96-byte hybrid) seed is the only private-key interchange
    form (TSEAL-00056, remediation T6.2/T6.3).

    Records:
      - keypair_from_seed: seed -> public key, for the pure ML-KEM-1024 suites
        and for the hybrid suite 0x06.
      - decrypt: one envelope that carries ONLY the seed (no expanded key);
        every port must open it.
      - private_key_import_should_fail: an expanded-only private key (3168 B,
        or 3200 B hybrid) given to the port's private-key import entry must
        be refused as BAD_KEY. Ports may keep an explicitly named legacy
        entry for expanded keys; the default entry never accepts one.
      - keypair_import_should_fail: a seed presented with a public key that
        does not belong to it must be refused as BAD_KEY (re-derive and
        compare; on a runtime that cannot re-derive, encapsulate to the
        claimed public key and decapsulate with the seed's key).
      - pkcs8_seed_only: the 86-byte seed-only PKCS#8 encoding of a seed
        (22-byte DER prefix || seed), documented, not an API.

    Expanded keys are computed from kyber-py's key_derive directly (not from
    PrivateKey.to_bytes()) so this file does not depend on which private-key
    form the reference's PrivateKey exposes.
    """
    _reset_kat_drbg()
    records = []
    s_aes = _kp_seed(1000)
    s_chacha = _kp_seed(1001)
    s_hyb = _hybrid_seed(1000)
    seeds = [
        ("seed_to_public_key_aesgcm", ostrakon_seal.SUITE_MLKEM1024_AESGCM, s_aes),
        ("seed_to_public_key_chacha", ostrakon_seal.SUITE_MLKEM1024_CHACHA, s_chacha),
        ("seed_to_public_key_hybrid", ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM, s_hyb),
    ]
    pubs = {}
    for name, suite, seed in seeds:
        _, pub = ostrakon_seal.generate_keypair_from_seed(seed, suite=suite)
        pubs[name] = pub
        records.append({
            "name": name,
            "op": "keypair_from_seed",
            "suite": suite,
            "private_key_seed_hex": _hex(seed),
            "expected_public_key_hex": _hex(pub.to_bytes()),
        })

    # One envelope every port must open from the seed alone.
    suite = ostrakon_seal.SUITE_MLKEM1024_AESGCM
    priv, pub = ostrakon_seal.generate_keypair_from_seed(s_aes, suite=suite)
    pt = b"the seed is the only private-key interchange form"
    ad = b"ostrakon-seal key_interchange"
    env = ostrakon_seal.encrypt(pt, pub, suite=suite, associated_data=ad, sender_counter=0)
    assert ostrakon_seal.decrypt(env, priv, expected_ad=ad) == pt
    records.append({
        "name": "seed_only_envelope_aesgcm",
        "op": "decrypt",
        "suite": suite,
        "private_key_seed_hex": _hex(s_aes),
        "public_key_hex": _hex(pub.to_bytes()),
        "envelope_hex": _hex(env),
        "expected_ad_hex": _hex(ad),
        "expected_plaintext_hex": _hex(pt),
    })

    # Expanded-only private keys: refused by the default import entry.
    _, dk_aes = _KAT_MLKEM.key_derive(s_aes)
    assert len(dk_aes) == ostrakon_seal.MLKEM1024_SK_BYTES
    records.append({
        "name": "expanded_only_private_key_rejected",
        "op": "private_key_import_should_fail",
        "suite": ostrakon_seal.SUITE_MLKEM1024_AESGCM,
        "private_key_hex": _hex(dk_aes),
        "error_kind": "BAD_KEY",
    })
    _, dk_hyb = _KAT_MLKEM.key_derive(s_hyb[:ostrakon_seal.KEYPAIR_SEED_BYTES])
    hyb_expanded = dk_hyb + s_hyb[ostrakon_seal.KEYPAIR_SEED_BYTES:]
    assert len(hyb_expanded) == 3200
    records.append({
        "name": "expanded_only_private_key_rejected_hybrid",
        "op": "private_key_import_should_fail",
        "suite": ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM,
        "private_key_hex": _hex(hyb_expanded),
        "error_kind": "BAD_KEY",
    })

    # A seed presented with somebody else's public key.
    other = pubs["seed_to_public_key_chacha"].to_bytes()
    assert other != pub.to_bytes()
    records.append({
        "name": "mismatched_public_key_rejected",
        "op": "keypair_import_should_fail",
        "suite": ostrakon_seal.SUITE_MLKEM1024_AESGCM,
        "private_key_seed_hex": _hex(s_aes),
        "public_key_hex": _hex(other),
        "error_kind": "BAD_KEY",
    })

    # Seed-only PKCS#8 (documentation vector; no PKCS#8 API in any port).
    pkcs8 = PKCS8_MLKEM1024_SEED_PREFIX + s_aes
    assert len(PKCS8_MLKEM1024_SEED_PREFIX) == 22 and len(pkcs8) == 86
    records.append({
        "name": "pkcs8_seed_only_aesgcm",
        "op": "pkcs8_seed_only",
        "suite": ostrakon_seal.SUITE_MLKEM1024_AESGCM,
        "private_key_seed_hex": _hex(s_aes),
        "pkcs8_prefix_hex": _hex(PKCS8_MLKEM1024_SEED_PREFIX),
        "pkcs8_hex": _hex(pkcs8),
        "expected_public_key_hex": _hex(pub.to_bytes()),
    })

    # TSEAL-00067 (remediation T7.2): a hybrid seed presented with a public key
    # whose ML-KEM-1024 half is its own but whose X25519 half belongs to a
    # different scalar. A check that compares only the ML-KEM half accepts it.
    hyb_pk = pubs["seed_to_public_key_hybrid"].to_bytes()
    _, other_hyb = ostrakon_seal.generate_keypair_from_seed(
        _hybrid_seed(1001), suite=ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM
    )
    spliced = hyb_pk[: ostrakon_seal.MLKEM1024_PK_BYTES] + other_hyb.to_bytes()[ostrakon_seal.MLKEM1024_PK_BYTES:]
    assert spliced != hyb_pk and len(spliced) == ostrakon_seal.HYBRID_PK_BYTES
    records.append({
        "name": "mismatched_x25519_half_rejected_hybrid",
        "op": "keypair_import_should_fail",
        "suite": ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM,
        "private_key_seed_hex": _hex(s_hyb),
        "public_key_hex": _hex(spliced),
        "error_kind": "BAD_KEY",
    })
    _write(VECTORS_DIR / "key_interchange.json", records)


def make_key_id_vectors():
    """Key identifier helper and routing recipe (TSEAL-00058, remediation
    T6.4). key_id = SHA-384("ostrakon key id v1" || suite || public_key),
    48 bytes. No wire change.

    Records:
      - key_id: public key + suite -> expected 48-byte key id. The same
        ML-KEM-1024 public key is listed under 0x01 and 0x02 to pin that the
        suite byte is part of the hash.
      - key_id_should_fail: a public key under an unallocated suite byte is
        refused (UNKNOWN_SUITE); no key id exists for it.
      - key_id_route: the routing recipe end to end. The envelope's AD starts
        with the 8-byte hint (key_id[:8]); the runner checks key_id(pub), reads
        the hint back with peek_ad() and decrypts with the seed.
    """
    _reset_kat_drbg()
    records = []
    s_aes = _kp_seed(1100)
    s_hyb = _hybrid_seed(1100)
    aes = ostrakon_seal.SUITE_MLKEM1024_AESGCM
    chacha = ostrakon_seal.SUITE_MLKEM1024_CHACHA
    hyb = ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM

    priv_aes, pub_aes = ostrakon_seal.generate_keypair_from_seed(s_aes, suite=aes)
    pub_chacha = ostrakon_seal.PublicKey(pub_aes.to_bytes(), suite=chacha)
    _, pub_hyb = ostrakon_seal.generate_keypair_from_seed(s_hyb, suite=hyb)
    cases = [
        ("key_id_aesgcm", pub_aes),
        ("key_id_chacha_same_public_key", pub_chacha),
        ("key_id_hybrid", pub_hyb),
    ]
    ids = {}
    for name, pub in cases:
        kid = ostrakon_seal.key_id(pub)
        assert len(kid) == ostrakon_seal.KEY_ID_BYTES == 48
        ids[name] = kid
        records.append({
            "name": name,
            "op": "key_id",
            "suite": pub.suite,
            "public_key_hex": _hex(pub.to_bytes()),
            "expected_key_id_hex": _hex(kid),
        })
    assert ids["key_id_aesgcm"] != ids["key_id_chacha_same_public_key"]

    records.append({
        "name": "key_id_unallocated_suite_rejected",
        "op": "key_id_should_fail",
        "suite": 0x03,
        "public_key_hex": _hex(pub_aes.to_bytes()),
        "error_kind": "UNKNOWN_SUITE",
    })

    # Routing recipe: AD = key_id[:8] || application AD.
    kid = ids["key_id_aesgcm"]
    hint = kid[:ostrakon_seal.KEY_ID_HINT_BYTES]
    ad = hint + b"ostrakon-seal key_id routing"
    pt = b"routed by the first 8 bytes of the key id"
    env = ostrakon_seal.encrypt(pt, pub_aes, suite=aes, associated_data=ad, sender_counter=0)
    assert ostrakon_seal.peek_ad(env)[:8] == hint
    assert ostrakon_seal.decrypt(env, priv_aes, expected_ad=ad) == pt
    records.append({
        "name": "routing_hint_envelope_aesgcm",
        "op": "key_id_route",
        "suite": aes,
        "private_key_seed_hex": _hex(s_aes),
        "public_key_hex": _hex(pub_aes.to_bytes()),
        "expected_key_id_hex": _hex(kid),
        "key_id_hint_hex": _hex(hint),
        "envelope_hex": _hex(env),
        "expected_ad_hex": _hex(ad),
        "expected_plaintext_hex": _hex(pt),
    })
    _write(VECTORS_DIR / "key_id.json", records)


# ---------------------------------------------------------------------------
# Encrypt direction (TSEAL-00063, remediation T7.3)
#
# The runner-facing files (encrypt.json, hybrid_encrypt.json) carry INPUTS
# only: each port's conformance runner encrypts them twice through its public
# API with fresh OS randomness and prints both envelopes; the harness judge
# (tools/conformance/seal_encrypt_judge.py) checks the header fields against
# the inputs and opens the envelopes with this Python reference. No runner
# can fix the KEM randomness, so no runner reproduces an envelope byte for
# byte.
#
# Byte-exact encrypt KATs live in vectors/unit/encrypt_kat.json, which the
# harness does not read: the ML-KEM randomness m (32 B) and, for 0x06, the
# X25519 ephemeral scalar (32 B) are inputs, and each port's own unit suite
# consumes them through a private test seam only (Python: the module-private
# `_mlkem_encaps` / `_x25519_ephemeral`, swapped here and checked by
# --check; Go: crypto/mlkem/mlkemtest in a _test.go file; Rust: a private
# function reached from a #[cfg(test)] module; C: builds with
# OSTRAKON_SEAL_TEST_SEAMS only). Reason: with fixed KEM randomness,
# timestamp and counter, two plaintexts share key and nonce
# (ct1 xor ct2 = pt1 xor pt2), so no exported symbol may take m.
# ---------------------------------------------------------------------------

ENCRYPT_TS_MS = KAT_TS_MS
MAX_TS_MS = (1 << 48) - 1
# The reference's own OS-randomness encapsulation, captured before
# _reset_kat_drbg() replaces it: the encrypt-direction sanity checks below run
# on the runtime `cryptography` backend, exactly as a caller would.
_RUNTIME_MLKEM_ENCAPS = ostrakon_seal._mlkem_encaps


def _use_runtime_encaps() -> None:
    ostrakon_seal._mlkem_encaps = _RUNTIME_MLKEM_ENCAPS
_AD41 = b"pqid-like-41-byte-string-padded___........"


def _coefficient_ge_q(pk: bytes) -> bytes:
    """Return `pk` with its first 12-bit coefficient set to 0xFFF (4095 >= q =
    3329), which fails the FIPS 203 section 7.2 encapsulation-key check."""
    b = bytearray(pk)
    b[0] = 0xFF
    b[1] |= 0x0F
    return bytes(b)


MLKEM_Q = 3329


def _coefficient_eq_q_first(pk: bytes) -> bytes:
    """Return `pk` with its first 12-bit coefficient set to exactly q = 3329,
    the smallest value the FIPS 203 section 7.2 modulus check must refuse
    (TSEAL-00067). Coefficient 0 is the low 12 bits of bytes 0..1."""
    b = bytearray(pk)
    b[0] = MLKEM_Q & 0xFF
    b[1] = (b[1] & 0xF0) | (MLKEM_Q >> 8)
    return bytes(b)


def _coefficient_ge_q_last(pk: bytes) -> bytes:
    """Return `pk` with the LAST 12-bit coefficient of t (index 1023, the high
    12 bits of bytes 1534..1535, just before rho) set to q = 3329
    (TSEAL-00067): a check that stops early, or forgets the final polynomial,
    passes the first-coefficient records but not this one."""
    b = bytearray(pk)
    b[1534] = (b[1534] & 0x0F) | ((MLKEM_Q & 0x0F) << 4)
    b[1535] = MLKEM_Q >> 4
    return bytes(b)


def _expect_encrypt_error(pub_bytes, pub_suite, suite, pt, ad, ts, ctr, kind):
    """Assert the reference refuses this encryption with error class `kind`."""
    classes = {
        "BAD_KEY": ostrakon_seal.BadKey,
        "UNKNOWN_SUITE": ostrakon_seal.UnknownSuite,
        "INVALID_LEN": ostrakon_seal.InvalidLength,
    }
    ostrakon_seal._set_now_ms_for_testing(ts)
    try:
        pub = ostrakon_seal.PublicKey(pub_bytes, suite=pub_suite)
        ostrakon_seal.encrypt(pt, pub, suite=suite, associated_data=ad, sender_counter=ctr)
    except ostrakon_seal.OstrakonSealError as e:
        assert type(e) is classes[kind], (kind, type(e), e)
    else:
        raise AssertionError(f"reference accepted a must-fail encryption ({kind})")
    finally:
        ostrakon_seal._set_now_ms_for_testing(KAT_TS_MS)


def _encrypt_record(name, suite, seed, pt, ad, ts, ctr):
    priv, pub = ostrakon_seal.generate_keypair_from_seed(seed, suite=suite)
    # Sanity: the reference round-trips these inputs with OS randomness.
    ostrakon_seal._set_now_ms_for_testing(ts)
    try:
        env = ostrakon_seal.encrypt(pt, pub, suite=suite, associated_data=ad, sender_counter=ctr)
    finally:
        ostrakon_seal._set_now_ms_for_testing(KAT_TS_MS)
    h = ostrakon_seal.peek_header(env)
    assert (h.timestamp_ms, h.suite, h.counter, h.ad_len) == (ts, suite, ctr, len(ad))
    assert ostrakon_seal.decrypt(env, priv, expected_ad=ad) == pt
    return {
        "name": name,
        "op": "encrypt",
        "suite": suite,
        "private_key_seed_hex": _hex(seed),
        "public_key_hex": _hex(pub.to_bytes()),
        "plaintext_hex": _hex(pt),
        "ad_hex": _hex(ad),
        "timestamp_ms": ts,
        "counter": ctr,
    }


def _encrypt_fail_record(name, suite, pub_suite, pub_bytes, pt, ad, ts, ctr, kind):
    _expect_encrypt_error(pub_bytes, pub_suite, suite, pt, ad, ts, ctr, kind)
    return {
        "name": name,
        "op": "encrypt_should_fail",
        "suite": suite,
        "public_key_suite": pub_suite,
        "public_key_hex": _hex(pub_bytes),
        "plaintext_hex": _hex(pt),
        "ad_hex": _hex(ad),
        "timestamp_ms": ts,
        "counter": ctr,
        "error_kind": kind,
    }


def make_encrypt_vectors():
    """Encrypt direction for suites 0x01/0x02 (TSEAL-00063).

    Records:
      - encrypt: (public key, plaintext, AD, suite, timestamp, counter). The
        runner encrypts twice with the port's public API and reports both
        envelopes; the judge checks the header fields equal the inputs, the
        envelope length and on-wire AD, that the two KEM ciphertexts differ,
        and that the Python reference decrypts both under the record's seed.
      - encrypt_should_fail: the port must refuse with error_kind. The public
        key is imported under public_key_suite, then sealed under suite.
    """
    _use_runtime_encaps()
    aes = ostrakon_seal.SUITE_MLKEM1024_AESGCM
    chacha = ostrakon_seal.SUITE_MLKEM1024_CHACHA
    records = [
        _encrypt_record("encrypt_empty_aesgcm", aes, _kp_seed(1200), b"", b"", ENCRYPT_TS_MS, 0),
        _encrypt_record("encrypt_short_aesgcm", aes, _kp_seed(1201), b"hello encrypt", b"", ENCRYPT_TS_MS, 1),
        _encrypt_record("encrypt_ad_aesgcm", aes, _kp_seed(1202), b"encrypt with AD", _AD41, ENCRYPT_TS_MS, 0x1234),
        _encrypt_record("encrypt_medium_chacha", chacha, _kp_seed(1203), b"Y" * 256, b"", ENCRYPT_TS_MS, 2),
        _encrypt_record("encrypt_ad_chacha", chacha, _kp_seed(1204), b"chacha encrypt + AD", _AD41, ENCRYPT_TS_MS, 3),
        _encrypt_record("encrypt_max_timestamp_counter_aesgcm", aes, _kp_seed(1205),
                        b"edge of the header fields", b"", MAX_TS_MS, 0xFFFF),
        _encrypt_record("encrypt_min_timestamp_chacha", chacha, _kp_seed(1206), b"timestamp one", b"", 1, 0),
        _encrypt_record("encrypt_ad_at_max_aesgcm", aes, _kp_seed(1207), bytes(range(256)) * 4,
                        bytes(range(256)) * 256, ENCRYPT_TS_MS, 4),
    ]
    _, pub_aes = ostrakon_seal.generate_keypair_from_seed(_kp_seed(1210), suite=aes)
    pk = pub_aes.to_bytes()
    pt = b"must not be sealed"
    over = bytes(ostrakon_seal.MAX_AD_LEN + 1)
    records += [
        _encrypt_fail_record("encrypt_aesgcm_key_as_chacha", chacha, aes, pk, pt, b"", ENCRYPT_TS_MS, 0, "BAD_KEY"),
        _encrypt_fail_record("encrypt_chacha_key_as_aesgcm", aes, chacha, pk, pt, b"", ENCRYPT_TS_MS, 0, "BAD_KEY"),
        _encrypt_fail_record("encrypt_unallocated_suite_0x03", 0x03, aes, pk, pt, b"", ENCRYPT_TS_MS, 0, "UNKNOWN_SUITE"),
        _encrypt_fail_record("encrypt_reserved_suite_0x07", 0x07, aes, pk, pt, b"", ENCRYPT_TS_MS, 0, "UNKNOWN_SUITE"),
        _encrypt_fail_record("encrypt_ad_over_max_aesgcm", aes, aes, pk, pt, over, ENCRYPT_TS_MS, 0, "INVALID_LEN"),
        _encrypt_fail_record("encrypt_timestamp_overflow_aesgcm", aes, aes, pk, pt, b"", MAX_TS_MS + 1, 0, "INVALID_LEN"),
        _encrypt_fail_record("encrypt_coefficient_ge_q_aesgcm", aes, aes, _coefficient_ge_q(pk), pt, b"",
                             ENCRYPT_TS_MS, 0, "BAD_KEY"),
        _encrypt_fail_record("encrypt_coefficient_ge_q_chacha", chacha, chacha, _coefficient_ge_q(pk), pt, b"",
                             ENCRYPT_TS_MS, 0, "BAD_KEY"),
        # TSEAL-00067 (T7.2): the modulus-check boundary (coefficient == q)
        # and the last coefficient of t. Appended; earlier records unchanged.
        _encrypt_fail_record("encrypt_coefficient_eq_q_aesgcm", aes, aes, _coefficient_eq_q_first(pk), pt, b"",
                             ENCRYPT_TS_MS, 0, "BAD_KEY"),
        _encrypt_fail_record("encrypt_last_coefficient_eq_q_chacha", chacha, chacha, _coefficient_ge_q_last(pk),
                             pt, b"", ENCRYPT_TS_MS, 0, "BAD_KEY"),
        # TSEAL-00092 (T9.7, seal-interop-matrix-7 / GO-8): TS = 0 is a valid
        # header value that every port must be able to write on purpose (Go
        # used 0 as its read-the-clock sentinel). Appended.
        _encrypt_record("encrypt_zero_timestamp_aesgcm", aes, _kp_seed(1208), b"timestamp zero", b"", 0, 5),
    ]
    _write(VECTORS_DIR / "encrypt.json", records)


def make_hybrid_encrypt_vectors():
    """Encrypt direction for the hybrid suite 0x06 (TSEAL-00063). Same
    schema as encrypt.json; fed only to runners listed in run.sh's
    hybrid_supported(). A recipient X25519 key that is a low-order point
    (all-zero shared secret) is BAD_KEY, like an ML-KEM-1024 key that fails
    the FIPS 203 input check."""
    _use_runtime_encaps()
    hyb =ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM
    aes = ostrakon_seal.SUITE_MLKEM1024_AESGCM
    records = [
        _encrypt_record("hybrid_encrypt_empty", hyb, _hybrid_seed(1200), b"", b"", ENCRYPT_TS_MS, 0),
        _encrypt_record("hybrid_encrypt_short", hyb, _hybrid_seed(1201), b"hello hybrid encrypt", b"", ENCRYPT_TS_MS, 1),
        _encrypt_record("hybrid_encrypt_ad", hyb, _hybrid_seed(1202), b"hybrid encrypt with AD", _AD41, ENCRYPT_TS_MS, 0x1234),
        _encrypt_record("hybrid_encrypt_max_timestamp_counter", hyb, _hybrid_seed(1203), b"Z" * 256, b"",
                        MAX_TS_MS, 0xFFFF),
    ]
    _, pub_h = ostrakon_seal.generate_keypair_from_seed(_hybrid_seed(1210), suite=hyb)
    _, pub_a = ostrakon_seal.generate_keypair_from_seed(_kp_seed(1211), suite=aes)
    pk = pub_h.to_bytes()
    ml = pk[: ostrakon_seal.MLKEM1024_PK_BYTES]
    pt = b"must not be sealed"
    low_order_u1 = (1).to_bytes(32, "little")
    over = bytes(ostrakon_seal.MAX_AD_LEN + 1)
    records += [
        _encrypt_fail_record("hybrid_encrypt_hybrid_key_as_aesgcm", aes, hyb, pk, pt, b"", ENCRYPT_TS_MS, 0, "BAD_KEY"),
        _encrypt_fail_record("hybrid_encrypt_aesgcm_key_as_hybrid", hyb, aes, pub_a.to_bytes(), pt, b"",
                             ENCRYPT_TS_MS, 0, "BAD_KEY"),
        _encrypt_fail_record("hybrid_encrypt_x25519_all_zero", hyb, hyb, ml + bytes(32), pt, b"",
                             ENCRYPT_TS_MS, 0, "BAD_KEY"),
        _encrypt_fail_record("hybrid_encrypt_x25519_low_order_u1", hyb, hyb, ml + low_order_u1, pt, b"",
                             ENCRYPT_TS_MS, 0, "BAD_KEY"),
        _encrypt_fail_record("hybrid_encrypt_coefficient_ge_q", hyb, hyb, _coefficient_ge_q(ml) + pk[len(ml):], pt, b"",
                             ENCRYPT_TS_MS, 0, "BAD_KEY"),
        _encrypt_fail_record("hybrid_encrypt_ad_over_max", hyb, hyb, pk, pt, over, ENCRYPT_TS_MS, 0, "INVALID_LEN"),
        # TSEAL-00067 (T7.2): modulus-check boundary in the ML-KEM half of a
        # hybrid key (coefficient == q, first and last coefficient). Appended.
        _encrypt_fail_record("hybrid_encrypt_coefficient_eq_q", hyb, hyb, _coefficient_eq_q_first(ml) + pk[len(ml):],
                             pt, b"", ENCRYPT_TS_MS, 0, "BAD_KEY"),
        _encrypt_fail_record("hybrid_encrypt_last_coefficient_eq_q", hyb, hyb,
                             _coefficient_ge_q_last(ml) + pk[len(ml):], pt, b"", ENCRYPT_TS_MS, 0, "BAD_KEY"),
    ]
    _write(VECTORS_DIR / "hybrid_encrypt.json", records)


def _kat_m(index: int) -> bytes:
    """Fixed 32-byte ML-KEM encapsulation randomness m for encrypt KAT `index`."""
    return hashlib.shake_256(b"ostrakon-seal encrypt kat m" + index.to_bytes(4, "big")).digest(32)


def _kat_x25519_eph(index: int) -> bytes:
    """Fixed 32-byte X25519 ephemeral scalar for hybrid encrypt KAT `index`."""
    return hashlib.shake_256(b"ostrakon-seal encrypt kat x25519" + index.to_bytes(4, "big")).digest(32)


def make_encrypt_kat_vectors():
    """Byte-exact encrypt KATs (TSEAL-00063): unit-suite only.

    Written to vectors/unit/encrypt_kat.json, which the harness does not read.
    Each record fixes every encrypt input, including the ML-KEM-1024
    encapsulation randomness m (FIPS 203 ML-KEM.Encaps_internal) and, for
    suite 0x06, the X25519 ephemeral scalar, and pins the whole envelope.
    Generated by swapping the reference's module-private `_mlkem_encaps` and
    `_x25519_ephemeral`; ports consume it only through private test seams.
    """
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    aes = ostrakon_seal.SUITE_MLKEM1024_AESGCM
    chacha = ostrakon_seal.SUITE_MLKEM1024_CHACHA
    hyb = ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM
    cases = [
        ("encrypt_kat_empty_aesgcm", aes, b"", b"", ENCRYPT_TS_MS, 0),
        ("encrypt_kat_ad_aesgcm", aes, b"byte-exact encrypt", _AD41, ENCRYPT_TS_MS, 0x1234),
        ("encrypt_kat_short_chacha", chacha, b"byte-exact chacha", b"", ENCRYPT_TS_MS, 7),
        ("encrypt_kat_max_header_aesgcm", aes, b"Q" * 100, b"", MAX_TS_MS, 0xFFFF),
        ("encrypt_kat_empty_hybrid", hyb, b"", b"", ENCRYPT_TS_MS, 0),
        ("encrypt_kat_ad_hybrid", hyb, b"byte-exact hybrid", _AD41, ENCRYPT_TS_MS, 9),
    ]
    real_mlkem, real_eph = ostrakon_seal._mlkem_encaps, ostrakon_seal._x25519_ephemeral
    records = []
    try:
        for idx, (name, suite, pt, ad, ts, ctr) in enumerate(cases):
            seed = _hybrid_seed(1300 + idx) if suite == hyb else _kp_seed(1300 + idx)
            priv, pub = ostrakon_seal.generate_keypair_from_seed(seed, suite=suite)
            m = _kat_m(idx)
            eph = _kat_x25519_eph(idx) if suite == hyb else None
            ostrakon_seal._mlkem_encaps = lambda ek, m=m: _KAT_MLKEM._encaps_internal(bytes(ek), m)
            if eph is not None:
                ostrakon_seal._x25519_ephemeral = lambda eph=eph: X25519PrivateKey.from_private_bytes(eph)
            else:
                ostrakon_seal._x25519_ephemeral = real_eph
            ostrakon_seal._set_now_ms_for_testing(ts)
            env = ostrakon_seal.encrypt(pt, pub, suite=suite, associated_data=ad, sender_counter=ctr)
            # Deterministic under fixed inputs, and opens under the runtime backend.
            assert env == ostrakon_seal.encrypt(pt, pub, suite=suite, associated_data=ad, sender_counter=ctr)
            assert ostrakon_seal.decrypt(env, priv, expected_ad=ad) == pt
            rec = {
                "name": name,
                "op": "encrypt_kat",
                "suite": suite,
                "private_key_seed_hex": _hex(seed),
                "public_key_hex": _hex(pub.to_bytes()),
                "plaintext_hex": _hex(pt),
                "ad_hex": _hex(ad),
                "timestamp_ms": ts,
                "counter": ctr,
                "mlkem_m_hex": _hex(m),
            }
            if eph is not None:
                rec["x25519_eph_sk_hex"] = _hex(eph)
            rec["expected_envelope_hex"] = _hex(env)
            records.append(rec)
    finally:
        ostrakon_seal._mlkem_encaps, ostrakon_seal._x25519_ephemeral = real_mlkem, real_eph
        ostrakon_seal._set_now_ms_for_testing(KAT_TS_MS)
    _write(VECTORS_DIR / "unit" / "encrypt_kat.json", records)
# Pinned upstream subsets (TESS-00053): tools/upstream-vectors/data/, derived
# by tools/upstream-vectors/extract.py from Wycheproof at a pinned commit.
UPSTREAM_DIR = PROJECT_ROOT.parent / "tools" / "upstream-vectors"


def _upstream_records(name: str):
    path = UPSTREAM_DIR / "data" / name
    return [ln.split() for ln in path.read_text(encoding="ascii").splitlines()
            if ln and not ln.startswith("#")]


def _upstream_source(source_id: str) -> str:
    man = json.loads((UPSTREAM_DIR / "manifest.json").read_text(encoding="utf-8"))
    src = next(s for s in man["sources"] if s["id"] == source_id)
    return f"{src['repo']}@{src['commit'][:12]}:{src['path']}"


def _upstream_encrypt_fields(suite: int, pk_hex: str) -> dict:
    """The encrypt_should_fail inputs of encrypt.json (TSEAL-00063) for an
    upstream key case: the key is imported under its own suite and sealed with
    an empty plaintext and AD at the KAT clock, counter 0."""
    return {
        "public_key_suite": suite,
        "public_key_hex": pk_hex,
        "plaintext_hex": "",
        "ad_hex": "",
        "timestamp_ms": ENCRYPT_TS_MS,
        "counter": 0,
    }


def make_upstream_import_vectors():
    """Wycheproof key-import cases as port-level records (TESS-00053, T7.5).

    Every record carries `source` (upstream repo@commit:path) and `tc_id`.

      - keypair_from_seed (0x01): Wycheproof mlkem_1024_keygen_seed, seed ->
        encapsulation key (FIPS 203 KeyGen_internal).
      - encrypt_should_fail (0x01): Wycheproof mlkem_1024_encaps invalid
        encapsulation keys (coefficients not reduced mod q, wrong length)
        given as the recipient public key -> BAD_KEY (FIPS 203 §7.2 input
        check at key import or encapsulation).
      - private_key_import_should_fail (0x01): Wycheproof
        mlkem_1024_semi_expanded_decaps invalid decapsulation keys at the
        default (seed-only) private-key import entry -> BAD_KEY.
      - encrypt_should_fail (0x06): a valid ML-KEM-1024 half followed by a
        Wycheproof x25519 ZeroSharedSecret public value (low-order point) as
        the recipient X25519 key -> BAD_KEY (no all-zero DH output is used).
      - decrypt_should_fail (0x06): the frozen hybrid_decrypt.json record
        `hybrid_empty` with the X25519 ephemeral (last 32 bytes of KEM_CT)
        replaced by the same low-order values -> DECRYPT_FAILED, the single
        authentication-class error; no other error class may surface.
    """
    # No record depends on encapsulation randomness (every encrypt here must
    # fail), so run the reference's runtime ML-KEM backend, not the seeded one:
    # the records are checked against the runtime backend's key validation.
    _use_runtime_encaps()
    try:
        records = _upstream_import_records()
    finally:
        _reset_kat_drbg()
    _write(VECTORS_DIR / "upstream_import.json", records)


def _upstream_import_records():
    records = []
    aes = ostrakon_seal.SUITE_MLKEM1024_AESGCM
    hyb = ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM

    src = _upstream_source("wycheproof-mlkem-1024-keygen-seed")
    for tc, seed, ek in _upstream_records("wycheproof-mlkem-1024-keygen-seed.txt"):
        _, pub = ostrakon_seal.generate_keypair_from_seed(bytes.fromhex(seed), suite=aes)
        assert pub.to_bytes().hex() == ek, tc
        records.append({
            "name": f"wycheproof_mlkem1024_keygen_seed_tc{tc}",
            "op": "keypair_from_seed",
            "suite": aes,
            "source": src,
            "tc_id": int(tc),
            "private_key_seed_hex": seed,
            "expected_public_key_hex": ek,
        })

    src = _upstream_source("wycheproof-mlkem-1024-encaps")
    for tc, reason, ek in _upstream_records("wycheproof-mlkem-1024-encaps-invalid.txt"):
        _expect_encrypt_error(bytes.fromhex(ek), aes, aes, b"", b"", ENCRYPT_TS_MS, 0, "BAD_KEY")
        records.append({
            "name": f"wycheproof_mlkem1024_encaps_tc{tc}_{reason.lower()}",
            "op": "encrypt_should_fail",
            "suite": aes,
            "source": src,
            "tc_id": int(tc),
            **_upstream_encrypt_fields(aes, ek),
            "error_kind": "BAD_KEY",
        })

    src = _upstream_source("wycheproof-mlkem-1024-semi-expanded-decaps")
    for tc, flag, dk in _upstream_records("wycheproof-mlkem-1024-invalid-dk.txt"):
        try:
            ostrakon_seal.generate_keypair_from_seed(bytes.fromhex(dk), suite=aes)
        except ostrakon_seal.BadKey:
            pass
        else:
            raise AssertionError(f"decaps-key tcId {tc} accepted by the reference")
        records.append({
            "name": f"wycheproof_mlkem1024_dk_tc{tc}_{flag.lower()}",
            "op": "private_key_import_should_fail",
            "suite": aes,
            "source": src,
            "tc_id": int(tc),
            "private_key_hex": dk,
            "error_kind": "BAD_KEY",
        })

    src = _upstream_source("wycheproof-x25519")
    low_order = _upstream_records("wycheproof-x25519-low-order.txt")
    _, pub_hyb = ostrakon_seal.generate_keypair_from_seed(_hybrid_seed(1200), suite=hyb)
    ml_half = pub_hyb.to_bytes()[:ostrakon_seal.MLKEM1024_PK_BYTES]
    for tc, point in low_order:
        pk = ml_half + bytes.fromhex(point)
        _expect_encrypt_error(pk, hyb, hyb, b"", b"", ENCRYPT_TS_MS, 0, "BAD_KEY")
        records.append({
            "name": f"wycheproof_x25519_tc{tc}_low_order_recipient",
            "op": "encrypt_should_fail",
            "suite": hyb,
            "source": src,
            "tc_id": int(tc),
            **_upstream_encrypt_fields(hyb, _hex(pk)),
            "error_kind": "BAD_KEY",
        })

    base = next(r for r in json.loads((VECTORS_DIR / "hybrid_decrypt.json").read_text())
                if r["name"] == "hybrid_empty")
    env = bytes.fromhex(base["envelope_hex"])
    eph_off = ostrakon_seal.HEADER_BYTES + ostrakon_seal.MLKEM1024_CT_BYTES
    priv, _ = ostrakon_seal.generate_keypair_from_seed(
        bytes.fromhex(base["private_key_seed_hex"]), suite=hyb)
    ad = bytes.fromhex(base["expected_ad_hex"])
    for tc, point in low_order:
        bad = env[:eph_off] + bytes.fromhex(point) + env[eph_off + ostrakon_seal.X25519_PK_BYTES:]
        assert len(bad) == len(env) and bad != env
        try:
            ostrakon_seal.decrypt(bad, priv, expected_ad=ad)
        except ostrakon_seal.DecryptionError:
            pass
        else:
            raise AssertionError(f"x25519 tcId {tc} envelope did not fail as DecryptionError")
        records.append({
            "name": f"wycheproof_x25519_tc{tc}_low_order_ephemeral",
            "op": "decrypt_should_fail",
            "suite": hyb,
            "source": src,
            "tc_id": int(tc),
            "private_key_seed_hex": base["private_key_seed_hex"],
            "envelope_hex": _hex(bad),
            "expected_ad_hex": base["expected_ad_hex"],
            "error_kind": "DECRYPT_FAILED",
        })
    return records


def main(argv=None):
    global _WRITE, _CHECK
    parser = argparse.ArgumentParser(
        description=(
            "Regenerate the OstrakonSeal conformance vectors from the Python "
            "reference. Default is a dry run that only reports what would "
            "change; pass --write to actually rewrite vectors/*.json, or "
            "--check to compare every generated record with the shipped one "
            "and exit non-zero on any difference. Committed vector records "
            "are FROZEN append-only — verify with "
            "tools/scripts/check-vector-freeze.sh after any --write. Every "
            "shipped record is reproducible byte for byte (TSEAL-00053); the "
            "only captured inputs besides seeds and counters are the X25519 "
            "ephemeral public keys of the 8 hybrid envelope records "
            "(_PINNED_HYBRID_EPH_PK)."
        )
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--write",
        action="store_true",
        help="actually write the vector files (default: dry run, no writes)",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help=(
            "regenerate in memory and compare with the shipped vectors/*.json "
            "record by record and byte for byte; exit 1 on any difference"
        ),
    )
    args = parser.parse_args(argv)
    _WRITE = args.write
    _CHECK = args.check

    if not _CHECK:
        VECTORS_DIR.mkdir(parents=True, exist_ok=True)
    ostrakon_seal._set_now_ms_for_testing(KAT_TS_MS)
    try:
        make_decrypt_vectors()
        make_peek_header_vectors()
        make_invalid_vectors()
        make_kyberslash_regression_vectors()
        make_ad_binding_vectors()
        make_commitment_vectors()
        make_min_timestamp_vectors()
        # v1.2 hybrid (PQCK-00021)
        make_hybrid_decrypt_vectors()
        make_hybrid_ad_binding_vectors()
        make_hybrid_peek_header_vectors()
        # Seed-only key interchange (TSEAL-00056)
        make_key_interchange_vectors()
        # Key identifier + routing recipe (TSEAL-00058)
        make_key_id_vectors()
        # Encrypt direction (TSEAL-00063): runner inputs + unit-suite KATs
        make_encrypt_vectors()
        make_hybrid_encrypt_vectors()
        make_encrypt_kat_vectors()
        # Wycheproof key-import cases (TESS-00053)
        make_upstream_import_vectors()
    finally:
        ostrakon_seal._set_now_ms_for_testing(None)
    if _CHECK:
        return _report_check()
    if _WRITE:
        print(f"\nAll vectors written under {VECTORS_DIR}.")
    else:
        print("\ndry run complete — re-run with --write to apply, or --check to verify")
    return 0


def _report_check() -> int:
    covered = {f for f, *_ in _CHECK_RESULTS}
    # Recursive: the unit-suite-only vectors/unit/ tree is covered too.
    uncovered = sorted(
        str(p.relative_to(VECTORS_DIR)) for p in VECTORS_DIR.rglob("*.json")
        if str(p.relative_to(PROJECT_ROOT)) not in covered
    )
    shipped = sum(r[1] for r in _CHECK_RESULTS)
    identical = sum(r[2] for r in _CHECK_RESULTS)
    extra = sum(len(r[4]) for r in _CHECK_RESULTS)
    files_differ = [r[0] for r in _CHECK_RESULTS if not r[5]]
    print(f"\n{identical}/{shipped} shipped records reproduced byte for byte")
    for name in uncovered:
        print(f"  SHIPPED FILE NOT PRODUCED BY THE GENERATOR: {name}")
    if extra:
        print(f"  {extra} generated record(s) not in the shipped files")
    for name in files_differ:
        print(f"  FILE NOT BYTE-IDENTICAL: {name}")
    ok = identical == shipped and not uncovered and not extra and not files_differ
    print("check: OK" if ok else "check: FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
