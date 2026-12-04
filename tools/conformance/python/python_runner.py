#!/usr/bin/env python3
"""
Python conformance runner. Usage: python_runner.py <vectors.json>

Emits one line per vector:
    PASS <name>
    FAIL <name> got=<x> want=<y>
    SKIP <name> <reason>        (doc pseudo-records)

Exits 0 if every vector passes, 1 otherwise.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent.parent  # tools/conformance/python/ → repo root
sys.path.insert(0, str(REPO_ROOT / "ostrakon-id" / "python"))
sys.path.insert(0, str(REPO_ROOT / "ostrakon-hash" / "python"))
sys.path.insert(0, str(REPO_ROOT / "ostrakon-seal" / "python"))

import ostrakon_id  # noqa: E402
import ostrakon_hash  # noqa: E402

# ostrakon_seal is imported LAZILY (TESS-00007 / TP-010): it pulls crypto
# dependencies (cryptography >= 51; TSEAL-00055) that id/hash-only
# environments — e.g. python.yml CI legs — do not need. The import happens on
# first dispatch of an OstrakonSeal op; ostrakon-id/ostrakon-hash vector files
# never trigger it.
ostrakon_seal = None  # type: ignore[assignment]


def _ensure_ostrakon_seal():
    """Import ostrakon_seal on first OstrakonSeal-op dispatch (lazy, TP-010)."""
    global ostrakon_seal
    if ostrakon_seal is None:
        import importlib

        ostrakon_seal = importlib.import_module("ostrakon_seal")
    return ostrakon_seal


def run_decode(rec: dict) -> tuple[bool, str]:
    raw = bytes.fromhex(rec["input_hex"])
    try:
        d = ostrakon_id.decode(raw)
    except Exception as e:
        return False, f"raised {type(e).__name__}: {e}"
    exp = rec["expected"]
    got = {
        "variant": d.variant,
        "timestamp_ms": d.timestamp_ms,
        "counter": d.counter,
        "random_hex": d.random.hex(),
    }
    if got != exp:
        return False, f"got={got} want={exp}"
    return True, ""


def run_encode_b64(rec: dict) -> tuple[bool, str]:
    raw = bytes.fromhex(rec["input_hex"])
    s = ostrakon_id.encode_b64(raw)
    if s != rec["expected_str"]:
        return False, f"got={s!r} want={rec['expected_str']!r}"
    return True, ""


def run_decode_b64(rec: dict) -> tuple[bool, str]:
    try:
        raw = ostrakon_id.decode_b64(rec["input_str"])
    except Exception as e:
        return False, f"raised {type(e).__name__}: {e}"
    if raw.hex() != rec["expected_hex"]:
        return False, f"got={raw.hex()} want={rec['expected_hex']}"
    return True, ""


def run_encode_crockford(rec: dict) -> tuple[bool, str]:
    raw = bytes.fromhex(rec["input_hex"])
    s = ostrakon_id.encode_b32(raw)
    if s != rec["expected_str"]:
        return False, f"got={s!r} want={rec['expected_str']!r}"
    return True, ""


def run_decode_crockford(rec: dict) -> tuple[bool, str]:
    try:
        raw = ostrakon_id.decode_b32(rec["input_str"])
    except Exception as e:
        return False, f"raised {type(e).__name__}: {e}"
    if raw.hex() != rec["expected_hex"]:
        return False, f"got={raw.hex()} want={rec['expected_hex']}"
    return True, ""


def run_validate_invalid(rec: dict) -> tuple[bool, str]:
    """Ensure the implementation raises *some* error of the right family.
    We accept any exception under OstrakonIDError, since error-class names differ
    across languages but the contract is "MUST reject"."""
    kind = rec["input_kind"]
    try:
        if kind == "binary_hex":
            ostrakon_id.decode(bytes.fromhex(rec["input_hex"]))
        elif kind == "b64":
            raw = ostrakon_id.decode_b64(rec["input_str"])
            # decode_b64 returns bytes; if it succeeded, run decode for variant
            # check (which is where Unknown/Variant errors come from for the
            # variant-byte invalid vectors).
            ostrakon_id.decode(raw)
        elif kind == "crockford":
            raw = ostrakon_id.decode_b32(rec["input_str"])
            ostrakon_id.decode(raw)
        else:
            return False, f"unknown input_kind {kind!r}"
    except ostrakon_id.OstrakonIDError:
        return True, ""
    except Exception as e:
        return False, f"raised non-OstrakonIDError: {type(e).__name__}: {e}"
    return False, "expected error, got success"


def run_hlc_overflow(rec: dict) -> tuple[bool, str]:
    """Drive an HLC generator through a (state, observation) step.

    Two record shapes share this op (hlc_overflow.json and hlc_drift.json):
      - "expected": {l_new, c_new} — generation must succeed with that state.
      - "expects_error": "HLC_DRIFT" — generation MUST raise HLCDriftError
        and produce no output (TESS-00009 / TP-043); success is a FAIL.
    'doc' pseudo-records never reach this handler — main() emits SKIP for them.
    """
    expects_error = rec.get("expects_error")
    g = ostrakon_id.HLCGenerator()
    g._state.l = rec["start"]["l_old"]
    g._state.c = rec["start"]["c_old"]

    # Pin physical time.
    orig = ostrakon_id._now_ms
    ostrakon_id._now_ms = lambda: rec["physical_time_ms"]
    try:
        if rec["observe"] is None:
            raw = g.new()
        else:
            peer = (
                rec["observe"]["l_msg"].to_bytes(6, "big")
                + bytes([0x02])
                + rec["observe"]["c_msg"].to_bytes(2, "big")
                + b"\x00" * 32
            )
            raw = g.new(observe=peer)
    except ostrakon_id.HLCDriftError:
        if expects_error == "HLC_DRIFT":
            return True, ""
        return False, "raised HLCDriftError unexpectedly"
    finally:
        ostrakon_id._now_ms = orig

    if expects_error is not None:
        return False, f"expected {expects_error} error, got success"

    d = ostrakon_id.decode(raw)
    # TID-00026: an HLC generator emits variant 0x02, never 0x01.
    if d.variant != 0x02:
        return False, f"HLC output variant 0x{d.variant:02x}, want 0x02"
    exp = rec["expected"]
    if d.timestamp_ms != exp["l_new"] or d.counter != exp["c_new"]:
        return False, (
            f"got=(l={d.timestamp_ms}, c={d.counter}) "
            f"want=(l={exp['l_new']}, c={exp['c_new']})"
        )
    return True, ""


def run_validate_min_timestamp(rec):
    raw = bytes.fromhex(rec["input_hex"])
    got = ostrakon_id.validate_min_timestamp(raw)
    want = rec["expected"]
    if got != want:
        return False, f"got={got} want={want}"
    return True, ""


# ---------------------------------------------------------------------------
# OstrakonHash ops
# ---------------------------------------------------------------------------

def run_ostrakon_hash_hash_only(rec):
    content = bytes.fromhex(rec["input_hex"])
    got = ostrakon_hash.hash_only(content)
    if got.hex() != rec["expected_tail_hex"]:
        return False, f"tail mismatch"
    return True, ""


def run_ostrakon_hash_decode(rec):
    raw = bytes.fromhex(rec["input_hex"])
    try:
        d = ostrakon_hash.decode(raw)
    except Exception as e:
        return False, f"raised {type(e).__name__}: {e}"
    exp = rec["expected"]
    got = {
        "variant": d.variant,
        "timestamp_ms": d.timestamp_ms,
        "counter": d.counter,
        "tail_hex": d.tail.hex(),
    }
    if got != exp:
        return False, f"got={got} want={exp}"
    return True, ""


def run_ostrakon_hash_encode_b64(rec):
    raw = bytes.fromhex(rec["input_hex"])
    s = ostrakon_hash.encode_b64(raw)
    if s != rec["expected_str"]:
        return False, f"got={s!r} want={rec['expected_str']!r}"
    return True, ""


def run_ostrakon_hash_decode_b64(rec):
    try:
        raw = ostrakon_hash.decode_b64(rec["input_str"])
    except Exception as e:
        return False, f"raised {type(e).__name__}: {e}"
    if raw.hex() != rec["expected_hex"]:
        return False, f"got={raw.hex()} want={rec['expected_hex']}"
    return True, ""


def run_ostrakon_hash_encode_crockford(rec):
    raw = bytes.fromhex(rec["input_hex"])
    s = ostrakon_hash.encode_b32(raw)
    if s != rec["expected_str"]:
        return False, f"got={s!r} want={rec['expected_str']!r}"
    return True, ""


def run_ostrakon_hash_decode_crockford(rec):
    try:
        raw = ostrakon_hash.decode_b32(rec["input_str"])
    except Exception as e:
        return False, f"raised {type(e).__name__}: {e}"
    if raw.hex() != rec["expected_hex"]:
        return False, f"got={raw.hex()} want={rec['expected_hex']}"
    return True, ""


def run_ostrakon_hash_validate_invalid(rec):
    kind = rec["input_kind"]
    try:
        if kind == "binary_hex":
            ostrakon_hash.decode(bytes.fromhex(rec["input_hex"]))
        elif kind == "b64":
            raw = ostrakon_hash.decode_b64(rec["input_str"])
            ostrakon_hash.decode(raw)
        elif kind == "crockford":
            raw = ostrakon_hash.decode_b32(rec["input_str"])
            ostrakon_hash.decode(raw)
        else:
            return False, f"unknown input_kind {kind!r}"
    except ostrakon_hash.OstrakonHashError:
        return True, ""
    except Exception as e:
        return False, f"non-OstrakonHashError: {type(e).__name__}: {e}"
    return False, "expected error, got success"


def run_ostrakon_hash_verify(rec):
    raw = bytes.fromhex(rec["input_hex"])
    content = bytes.fromhex(rec["content_hex"])
    got = ostrakon_hash.verify(raw, content)
    if got != rec["expected"]:
        return False, f"got={got} want={rec['expected']}"
    return True, ""


# ---------------------------------------------------------------------------
# OstrakonSeal ops
# ---------------------------------------------------------------------------

def _seal_error_kind(exc) -> str:
    """Map an ostrakon_seal exception to the vector schema's error_kind enum
    (TESS-00007 / TP-022). The harness asserts this per should-fail record so
    the normative BAD_KEY-vs-auth-class distinction is mechanically enforced."""
    if isinstance(exc, ostrakon_seal.UnknownVariant):
        return "UNKNOWN_VARIANT"
    if isinstance(exc, ostrakon_seal.UnknownSuite):
        return "UNKNOWN_SUITE"
    if isinstance(exc, ostrakon_seal.InvalidLength):
        return "INVALID_LEN"
    if isinstance(exc, ostrakon_seal.BadKey):
        return "BAD_KEY"
    if isinstance(exc, ostrakon_seal.DecryptionError):
        return "DECRYPT_FAILED"
    return f"<unmapped {type(exc).__name__}>"


def _check_error_kind(rec, exc):
    """Return (ok, detail) for a should-fail record, asserting error_kind
    when the vector carries one."""
    want = rec.get("error_kind")
    if want is None:
        return True, ""
    got = _seal_error_kind(exc)
    if got != want:
        return False, f"error_kind got={got} want={want}"
    return True, ""


def _pqc_priv(rec):
    """Reconstruct an OstrakonSeal PrivateKey from the record's key form."""
    if "private_key_seed_hex" in rec:
        seed = bytes.fromhex(rec["private_key_seed_hex"])
        priv, _ = ostrakon_seal.generate_keypair_from_seed(
            seed, suite=rec.get("suite", ostrakon_seal.SUITE_MLKEM1024_AESGCM)
        )
        return priv
    return ostrakon_seal.PrivateKey(
        bytes.fromhex(rec["private_key_hex"]),
        suite=rec.get("suite", ostrakon_seal.SUITE_MLKEM1024_AESGCM),
    )


def run_ostrakon_seal_decrypt(rec):
    _ensure_ostrakon_seal()
    env = bytes.fromhex(rec["envelope_hex"])
    ad = bytes.fromhex(rec.get("expected_ad_hex", ""))
    try:
        pt = ostrakon_seal.decrypt(env, _pqc_priv(rec), expected_ad=ad)
    except Exception as e:
        return False, f"raised {type(e).__name__}: {e}"
    want = bytes.fromhex(rec["expected_plaintext_hex"])
    if pt != want:
        return False, f"plaintext mismatch"
    return True, ""


def run_ostrakon_seal_decrypt_should_fail(rec):
    _ensure_ostrakon_seal()
    env = bytes.fromhex(rec["envelope_hex"])
    ad = bytes.fromhex(rec.get("expected_ad_hex", ""))
    if "private_key_hex" in rec or "private_key_seed_hex" in rec:
        try:
            ostrakon_seal.decrypt(env, _pqc_priv(rec), expected_ad=ad)
        except (ostrakon_seal.DecryptionError, ostrakon_seal.UnknownVariant,
                ostrakon_seal.UnknownSuite, ostrakon_seal.InvalidLength, ostrakon_seal.BadKey) as e:
            return _check_error_kind(rec, e)
        except Exception as e:
            return False, f"non-OstrakonSealError: {type(e).__name__}: {e}"
        return False, "expected failure, got success"
    # No key — exercise peek_header / validate.
    try:
        ostrakon_seal.peek_header(env)
    except (ostrakon_seal.UnknownVariant, ostrakon_seal.UnknownSuite, ostrakon_seal.InvalidLength) as e:
        return _check_error_kind(rec, e)
    except Exception as e:
        return False, f"non-OstrakonSealError: {type(e).__name__}: {e}"
    return False, "expected failure, got success"


def run_ostrakon_seal_peek_header(rec):
    _ensure_ostrakon_seal()
    # The vector stores header_hex (16 bytes); pad with zeros for the runner.
    header = bytes.fromhex(rec["header_hex"]) + b"\x00" * 2000
    try:
        h = ostrakon_seal.peek_header(header)
    except Exception as e:
        return False, f"raised {type(e).__name__}: {e}"
    exp = rec["expected"]
    for k in ("timestamp_ms", "variant", "suite", "counter", "kem_ct_len", "ad_len"):
        if getattr(h, k) != exp[k]:
            return False, f"field {k}: got {getattr(h, k)} want {exp[k]}"
    return True, ""


def run_ostrakon_seal_peek_header_should_fail(rec):
    _ensure_ostrakon_seal()
    env = bytes.fromhex(rec["envelope_hex"])
    try:
        ostrakon_seal.peek_header(env)
    except (ostrakon_seal.UnknownVariant, ostrakon_seal.UnknownSuite, ostrakon_seal.InvalidLength) as e:
        return _check_error_kind(rec, e)
    except Exception as e:
        return False, f"non-OstrakonSealError: {type(e).__name__}: {e}"
    return False, "expected failure, got success"


def run_ostrakon_seal_utc_commit(rec):
    _ensure_ostrakon_seal()
    got = ostrakon_seal._utc_commit(
        bytes.fromhex(rec["k_commit_hex"]),
        bytes.fromhex(rec["header_hex"]),
        bytes.fromhex(rec["kem_ct_hex"]),
        bytes.fromhex(rec["ad_hex"]),
        bytes.fromhex(rec["aead_ct_hex"]),
    )
    if got.hex() != rec["expected_commit_hex"]:
        return False, "commit mismatch"
    return True, ""


def run_ostrakon_seal_validate_min_timestamp(rec):
    _ensure_ostrakon_seal()
    env = bytes.fromhex(rec["envelope_hex"])
    got = ostrakon_seal.validate_min_timestamp(env, rec["min_ms"])
    if got != rec["expected"]:
        return False, f"got={got} want={rec['expected']}"
    return True, ""


# --- Key interchange ops (TSEAL-00056) -------------------------------------
#
# The seed (64 B, or 96 B hybrid) is the only private-key interchange form;
# generate_keypair_from_seed() is the reference's private-key import entry.

def _rec_suite(rec):
    return rec.get("suite", ostrakon_seal.SUITE_MLKEM1024_AESGCM)


def run_ostrakon_seal_keypair_from_seed(rec):
    _ensure_ostrakon_seal()
    _, pub = ostrakon_seal.generate_keypair_from_seed(
        bytes.fromhex(rec["private_key_seed_hex"]), suite=_rec_suite(rec)
    )
    if pub.to_bytes() != bytes.fromhex(rec["expected_public_key_hex"]):
        return False, "public key mismatch"
    return True, ""


def run_ostrakon_seal_private_key_import_should_fail(rec):
    """An expanded-only private key handed to the import entry must be
    refused as BAD_KEY."""
    _ensure_ostrakon_seal()
    key = bytes.fromhex(rec["private_key_hex"])
    try:
        ostrakon_seal.generate_keypair_from_seed(key, suite=_rec_suite(rec))
    except ostrakon_seal.OstrakonSealError as e:
        # Since TSEAL-00055 the reference's seed-only import raises BadKey on
        # any non-seed length; any other error class fails the error_kind check.
        return _check_error_kind(rec, e)
    return False, "expanded key accepted by the seed entry"


def run_ostrakon_seal_keypair_import_should_fail(rec):
    """A seed presented with a public key that is not its own is refused."""
    _ensure_ostrakon_seal()
    try:
        _, pub = ostrakon_seal.generate_keypair_from_seed(
            bytes.fromhex(rec["private_key_seed_hex"]), suite=_rec_suite(rec)
        )
    except ostrakon_seal.OstrakonSealError as e:
        return _check_error_kind(rec, e)
    if pub.to_bytes() == bytes.fromhex(rec["public_key_hex"]):
        return False, "mismatched public key accepted"
    return _check_error_kind(rec, ostrakon_seal.BadKey("public key does not belong to the seed"))


def run_ostrakon_seal_pkcs8_seed_only(rec):
    """Seed-only PKCS#8 = 22-byte DER prefix || 64-byte seed (documentation
    vector; no PKCS#8 API)."""
    _ensure_ostrakon_seal()
    seed = bytes.fromhex(rec["private_key_seed_hex"])
    prefix = bytes.fromhex(rec["pkcs8_prefix_hex"])
    der = bytes.fromhex(rec["pkcs8_hex"])
    if len(prefix) != 22 or len(der) != 86 or der != prefix + seed:
        return False, "pkcs8 != 22-byte prefix || seed"
    _, pub = ostrakon_seal.generate_keypair_from_seed(der[len(prefix):], suite=_rec_suite(rec))
    if pub.to_bytes() != bytes.fromhex(rec["expected_public_key_hex"]):
        return False, "public key mismatch"
    return True, ""


# --- Key identifier ops (TSEAL-00058) --------------------------------------

def run_ostrakon_seal_key_id(rec):
    _ensure_ostrakon_seal()
    try:
        pub = ostrakon_seal.PublicKey(bytes.fromhex(rec["public_key_hex"]), suite=rec["suite"])
        kid = ostrakon_seal.key_id(pub)
    except Exception as e:
        return False, f"raised {type(e).__name__}: {e}"
    if kid.hex() != rec["expected_key_id_hex"]:
        return False, "key id mismatch"
    return True, ""


def run_ostrakon_seal_key_id_should_fail(rec):
    _ensure_ostrakon_seal()
    try:
        pub = ostrakon_seal.PublicKey(bytes.fromhex(rec["public_key_hex"]), suite=rec["suite"])
        ostrakon_seal.key_id(pub)
    except ostrakon_seal.OstrakonSealError as e:
        return _check_error_kind(rec, e)
    return False, "expected failure, got a key id"


def run_ostrakon_seal_key_id_route(rec):
    _ensure_ostrakon_seal()
    try:
        pub = ostrakon_seal.PublicKey(bytes.fromhex(rec["public_key_hex"]), suite=rec["suite"])
        kid = ostrakon_seal.key_id(pub)
        hint = bytes.fromhex(rec["key_id_hint_hex"])
        if kid.hex() != rec["expected_key_id_hex"]:
            return False, "key id mismatch"
        if len(hint) != ostrakon_seal.KEY_ID_HINT_BYTES or kid[:len(hint)] != hint:
            return False, "hint != key_id[:8]"
        env = bytes.fromhex(rec["envelope_hex"])
        ad = ostrakon_seal.peek_ad(env)
        if ad.hex() != rec["expected_ad_hex"] or ad[:len(hint)] != hint:
            return False, "peek_ad does not start with the hint"
        pt = ostrakon_seal.decrypt(env, _pqc_priv(rec), expected_ad=ad)
    except Exception as e:
        return False, f"raised {type(e).__name__}: {e}"
    if pt.hex() != rec["expected_plaintext_hex"]:
        return False, "plaintext mismatch"
    return True, ""


# --- Encrypt direction (TSEAL-00063) ---------------------------------------
#
# The runner encrypts through the public API (test clock + explicit
# sender_counter) twice with fresh OS randomness and REPORTS both envelopes;
# tools/conformance/seal_encrypt_judge.py decides. Returning ("ENC", text)
# prints `ENC <name> <text>`.

def _seal_encrypt(rec, pub):
    ostrakon_seal.set_now_ms_for_testing(rec["timestamp_ms"])
    try:
        return ostrakon_seal.encrypt(
            bytes.fromhex(rec["plaintext_hex"]), pub, suite=rec["suite"],
            associated_data=bytes.fromhex(rec["ad_hex"]),
            sender_counter=rec["counter"],
        )
    finally:
        ostrakon_seal.set_now_ms_for_testing(None)


def run_ostrakon_seal_encrypt(rec):
    _ensure_ostrakon_seal()
    try:
        pub = ostrakon_seal.PublicKey(bytes.fromhex(rec["public_key_hex"]), suite=rec["suite"])
        envs = [_seal_encrypt(rec, pub) for _ in range(2)]
    except Exception as e:
        return False, f"encrypt raised {type(e).__name__}: {e}"
    return "ENC", " ".join(e.hex() for e in envs)


def run_ostrakon_seal_encrypt_should_fail(rec):
    _ensure_ostrakon_seal()
    try:
        pub = ostrakon_seal.PublicKey(
            bytes.fromhex(rec["public_key_hex"]),
            suite=rec.get("public_key_suite", rec["suite"]),
        )
        _seal_encrypt(rec, pub)
    except ostrakon_seal.OstrakonSealError as e:
        return _check_error_kind(rec, e)
    return False, "expected failure, got an envelope"


DISPATCH = {
    "decode": run_decode,
    "encode_b64": run_encode_b64,
    "decode_b64": run_decode_b64,
    "encode_crockford": run_encode_crockford,
    "decode_crockford": run_decode_crockford,
    "validate_invalid": run_validate_invalid,
    "hlc_overflow": run_hlc_overflow,
    "validate_min_timestamp": run_validate_min_timestamp,
    "tessera_hash_hash_only": run_ostrakon_hash_hash_only,
    "tessera_hash_decode": run_ostrakon_hash_decode,
    "tessera_hash_encode_b64": run_ostrakon_hash_encode_b64,
    "tessera_hash_decode_b64": run_ostrakon_hash_decode_b64,
    "tessera_hash_encode_crockford": run_ostrakon_hash_encode_crockford,
    "tessera_hash_decode_crockford": run_ostrakon_hash_decode_crockford,
    "tessera_hash_validate_invalid": run_ostrakon_hash_validate_invalid,
    "tessera_hash_verify": run_ostrakon_hash_verify,
    # OstrakonSeal ops (PQCK-00009)
    "decrypt": run_ostrakon_seal_decrypt,
    "decrypt_should_fail": run_ostrakon_seal_decrypt_should_fail,
    "peek_header": run_ostrakon_seal_peek_header,
    "peek_header_should_fail": run_ostrakon_seal_peek_header_should_fail,
    "utc_commit": run_ostrakon_seal_utc_commit,
    # Key interchange (TSEAL-00056)
    "keypair_from_seed": run_ostrakon_seal_keypair_from_seed,
    "private_key_import_should_fail": run_ostrakon_seal_private_key_import_should_fail,
    "keypair_import_should_fail": run_ostrakon_seal_keypair_import_should_fail,
    "pkcs8_seed_only": run_ostrakon_seal_pkcs8_seed_only,
    # Key identifier (TSEAL-00058)
    "key_id": run_ostrakon_seal_key_id,
    "key_id_should_fail": run_ostrakon_seal_key_id_should_fail,
    "key_id_route": run_ostrakon_seal_key_id_route,
    # Encrypt direction (TSEAL-00063); encrypt_should_fail also runs the
    # Wycheproof key-import cases in upstream_import.json (TESS-00053)
    "encrypt": run_ostrakon_seal_encrypt,
    "encrypt_should_fail": run_ostrakon_seal_encrypt_should_fail,
    # NB: validate_min_timestamp is already mapped above for OstrakonID; OstrakonSeal
    # vectors use the SAME op name and the same {envelope_hex, min_ms, expected}
    # schema. The OstrakonID handler accidentally works only because of name overlap;
    # we replace the binding here to use the OstrakonSeal handler when called from
    # ostrakon-seal vector files.
}

# The same op name "validate_min_timestamp" appears in OstrakonID and OstrakonSeal
# vector files but with slightly different payload shapes. OstrakonID's expects an
# "input_hex" field; OstrakonSeal uses "envelope_hex". We dispatch by which key
# is present.
_orig_min_ts = DISPATCH["validate_min_timestamp"]


def _dispatch_validate_min_timestamp(rec):
    if "envelope_hex" in rec:
        return run_ostrakon_seal_validate_min_timestamp(rec)
    return _orig_min_ts(rec)


DISPATCH["validate_min_timestamp"] = _dispatch_validate_min_timestamp


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python_runner.py <vectors.json>", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as f:
        records = json.load(f)

    failures = 0
    for rec in records:
        # 'doc' pseudo-records are documentation, not executable tests. Emit an
        # explicit SKIP line so the harness can reconcile record counts (TP-021).
        if rec.get("name") == "doc":
            print(f"SKIP {rec['name']} (doc pseudo-record)")
            continue
        op = rec.get("op")
        if op not in DISPATCH:
            print(f"FAIL {rec.get('name', '?')} unknown op {op!r}")
            failures += 1
            continue
        ok, detail = DISPATCH[op](rec)
        if ok == "ENC":
            # Report only; seal_encrypt_judge.py decides (TSEAL-00063).
            print(f"ENC {rec['name']} {detail}")
        elif ok is None:
            # A handler may return (None, reason): an explicit SKIP that the
            # pinned skip allow-list in tools/conformance/expected.json must
            # name, or the harness fails.
            print(f"SKIP {rec['name']} ({detail})")
        elif ok:
            print(f"PASS {rec['name']}")
        else:
            print(f"FAIL {rec['name']} {detail}")
            failures += 1
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
