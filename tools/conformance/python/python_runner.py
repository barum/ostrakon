#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""
Python conformance runner. Usage: python_runner.py <vectors.json>

OstrakonID / OstrakonHash vector files (TESS-00061, remediation T7.1): the
runner only REPORTS what the Python reference returned, one line per record,

    <name> ok <value>...  |  <name> err <CLASS> [detail]  |  <name> unsupported <why>

and always exits 0 (2 on a usage or JSON error). Pipe the output through
tools/conformance/judge.py, which owns the expected values, the closed error
enum and the verdict:

    python_runner.py X.json | python3 tools/conformance/judge.py records X.json

OstrakonSeal vector files keep the self-asserting format until their judge
PR: PASS <name> / FAIL <name> <detail> / SKIP <name> <reason>, plus
ENC <name> <env1> <env2> for `encrypt` records (seal_encrypt_judge.py);
exit 1 if any record FAILed.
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


# ---------------------------------------------------------------------------
# OstrakonID / OstrakonHash ops: report only (TESS-00061, T7.1)
#
# These handlers never compare against the vector. Each returns the report
# for one record, "ok <value>..." or "err <CLASS> [detail]", and
# tools/conformance/judge.py decides (expected values, error classes, SKIPs).
# ---------------------------------------------------------------------------


class HarnessError(Exception):
    """The vector record itself is unusable (missing key, bad hex)."""


def _in(rec: dict, key: str):
    if key not in rec:
        raise HarnessError(f"no {key}")
    return rec[key]


def _in_hex(rec: dict, key: str) -> bytes:
    try:
        return bytes.fromhex(_in(rec, key))
    except (TypeError, ValueError) as e:
        raise HarnessError(f"bad {key}: {e}") from None


def _error_class(exc: Exception) -> str:
    """Map a library exception to the closed ID/Hash error enum (judge.py)."""
    if isinstance(exc, HarnessError):
        return f"HARNESS {exc}"
    if isinstance(exc, ostrakon_id.HLCDriftError):
        return "HLC_DRIFT"
    if isinstance(exc, (ostrakon_id.InvalidEncoding, ostrakon_hash.InvalidEncoding)):
        return "INVALID_ENCODING"
    if isinstance(exc, (ostrakon_id.UnknownVariant, ostrakon_hash.UnknownVariant)):
        return "UNKNOWN_VARIANT"
    return f"UNMAPPED {type(exc).__name__}: {exc}".replace("\n", " ")


def _b(v: bool) -> str:
    return "true" if v else "false"


def report_decode(rec):
    d = ostrakon_id.decode(_in_hex(rec, "input_hex"))
    return f"ok {d.variant} {d.timestamp_ms} {d.counter} {d.random.hex()}"


def report_encode_b64(rec):
    return f"ok {ostrakon_id.encode_b64(_in_hex(rec, 'input_hex'))}"


def report_decode_b64(rec):
    return f"ok {ostrakon_id.decode_b64(_in(rec, 'input_str')).hex()}"


def report_encode_crockford(rec):
    return f"ok {ostrakon_id.encode_b32(_in_hex(rec, 'input_hex'))}"


def report_decode_crockford(rec):
    return f"ok {ostrakon_id.decode_b32(_in(rec, 'input_str')).hex()}"


def _report_reject(rec, decode, decode_b64, decode_b32):
    """Hand a reject record to the one entry point its input_kind names.
    The text decoder alone must reject: no decode() chained after it
    (TESS-00058, harness-core-7)."""
    kind = _in(rec, "input_kind")
    if kind == "binary_hex":
        return f"ok {decode(_in_hex(rec, 'input_hex')).variant}"
    if kind == "b64":
        return f"ok {decode_b64(_in(rec, 'input_str')).hex()}"
    if kind == "crockford":
        return f"ok {decode_b32(_in(rec, 'input_str')).hex()}"
    raise HarnessError(f"unknown input_kind {kind!r}")


def report_validate_invalid(rec):
    return _report_reject(rec, ostrakon_id.decode, ostrakon_id.decode_b64, ostrakon_id.decode_b32)


def report_hlc_overflow(rec):
    """Drive an HLC generator through one (state, clock, observation) step and
    report the generated ID; the judge checks variant, l and c, or the
    HLC_DRIFT refusal (hlc_drift.json / hlc_merge.json)."""
    start = _in(rec, "start")
    pt = _in(rec, "physical_time_ms")
    observe = _in(rec, "observe")
    g = ostrakon_id.HLCGenerator()
    g._state.l = start["l_old"]
    g._state.c = start["c_old"]
    orig = ostrakon_id._now_ms
    ostrakon_id._now_ms = lambda: pt
    try:
        if observe is None:
            raw = g.new()
        else:
            peer = (
                observe["l_msg"].to_bytes(6, "big")
                + bytes([0x02])
                + observe["c_msg"].to_bytes(2, "big")
                + b"\x00" * 32
            )
            raw = g.new(observe=peer)
    finally:
        ostrakon_id._now_ms = orig
    return f"ok {raw.hex()}"


def report_validate_min_timestamp(rec):
    return f"ok {_b(ostrakon_id.validate_min_timestamp(_in_hex(rec, 'input_hex')))}"


def report_hash_hash_only(rec):
    return f"ok {ostrakon_hash.hash_only(_in_hex(rec, 'input_hex')).hex()}"


def report_hash_decode(rec):
    d = ostrakon_hash.decode(_in_hex(rec, "input_hex"))
    return f"ok {d.variant} {d.timestamp_ms} {d.counter} {d.tail.hex()}"


def report_hash_encode_b64(rec):
    return f"ok {ostrakon_hash.encode_b64(_in_hex(rec, 'input_hex'))}"


def report_hash_decode_b64(rec):
    return f"ok {ostrakon_hash.decode_b64(_in(rec, 'input_str')).hex()}"


def report_hash_encode_crockford(rec):
    return f"ok {ostrakon_hash.encode_b32(_in_hex(rec, 'input_hex'))}"


def report_hash_decode_crockford(rec):
    return f"ok {ostrakon_hash.decode_b32(_in(rec, 'input_str')).hex()}"


def report_hash_validate_invalid(rec):
    return _report_reject(rec, ostrakon_hash.decode, ostrakon_hash.decode_b64, ostrakon_hash.decode_b32)


def report_hash_verify(rec):
    raw = _in_hex(rec, "input_hex")
    content = _in_hex(rec, "content_hex")
    return f"ok {_b(ostrakon_hash.verify(raw, content))}"


def report(handler, rec) -> str:
    try:
        return handler(rec)
    except Exception as e:  # noqa: BLE001 - every exception is reported, the judge decides
        return f"err {_error_class(e)}"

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
    ostrakon_seal._set_now_ms_for_testing(rec["timestamp_ms"])
    try:
        return ostrakon_seal.encrypt(
            bytes.fromhex(rec["plaintext_hex"]), pub, suite=rec["suite"],
            associated_data=bytes.fromhex(rec["ad_hex"]),
            sender_counter=rec["counter"],
        )
    finally:
        ostrakon_seal._set_now_ms_for_testing(None)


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


# OstrakonID / OstrakonHash ops: report-only handlers, judged by judge.py.
REPORT = {
    "decode": report_decode,
    "encode_b64": report_encode_b64,
    "decode_b64": report_decode_b64,
    "encode_crockford": report_encode_crockford,
    "decode_crockford": report_decode_crockford,
    "validate_invalid": report_validate_invalid,
    "hlc_overflow": report_hlc_overflow,
    "validate_min_timestamp": report_validate_min_timestamp,
    "tessera_hash_hash_only": report_hash_hash_only,
    "tessera_hash_decode": report_hash_decode,
    "tessera_hash_encode_b64": report_hash_encode_b64,
    "tessera_hash_decode_b64": report_hash_decode_b64,
    "tessera_hash_encode_crockford": report_hash_encode_crockford,
    "tessera_hash_decode_crockford": report_hash_decode_crockford,
    "tessera_hash_validate_invalid": report_hash_validate_invalid,
    "tessera_hash_verify": report_hash_verify,
}

# OstrakonSeal ops: the seal runner still asserts each record itself
# (error_kind included); `encrypt` records are reported (ENC) and judged by
# seal_encrypt_judge.py.
DISPATCH = {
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
    # validate_min_timestamp: the OstrakonSeal records carry envelope_hex;
    # the OstrakonID records of the same op name are report-only (REPORT).
    "validate_min_timestamp": run_ostrakon_seal_validate_min_timestamp,
}


def _is_report_record(rec: dict) -> bool:
    return rec.get("op") in REPORT and "envelope_hex" not in rec


# OstrakonSeal v2 DRAFT ops (TSEAL-00070, remediation V2.6), consumed from
# ostrakon-seal/conformance/vectors-v2-draft/. The handlers live in
# seal_v2_ops.py and import ostrakon_seal_v2 lazily, like ostrakon_seal above.
_V2_OPS = (
    "v2_open", "v2_open_should_fail", "v2_inspect", "v2_inspect_should_fail",
    "v2_rewrap_then_open", "v2_rewrap_should_fail", "v2_seal_open", "v2_seal_should_fail",
    "v2_key_id", "v2_identity_from_seed", "v2_identity_should_fail", "v2_signer_from_seed",
    "v2_recipient_key", "v2_recipient_key_should_fail", "v2_padme",
)


def _v2_handler(op: str):
    def run(rec):
        import seal_v2_ops

        return seal_v2_ops.DISPATCH[op](rec)

    return run


for _op in _V2_OPS:
    DISPATCH[_op] = _v2_handler(_op)

# Epoch-bundle ops (SPEC-v2.md 13; TSEAL-00078), in seal_v2_epoch_ops.py.
_V2_EPOCH_OPS = (
    "v2_epoch_recipient", "v2_epoch_recipient_should_fail", "v2_epoch_identity_should_fail",
    "v2_epoch_open", "v2_epoch_open_should_fail", "v2_epoch_rewrap_then_open",
)


def _v2_epoch_handler(op: str):
    def run(rec):
        import seal_v2_epoch_ops

        return seal_v2_epoch_ops.DISPATCH[op](rec)

    return run


for _op in _V2_EPOCH_OPS:
    DISPATCH[_op] = _v2_epoch_handler(_op)

# Random-access ops (SPEC-v2.md 11; TSEAL-00099), in seal_v2_range_ops.py.
_V2_RANGE_OPS = ("v2_open_range", "v2_open_range_should_fail")


def _v2_range_handler(op: str):
    def run(rec):
        import seal_v2_range_ops

        return seal_v2_range_ops.DISPATCH[op](rec)

    return run


for _op in _V2_RANGE_OPS:
    DISPATCH[_op] = _v2_range_handler(_op)


def seal_v2_matrix(path: str) -> int:
    """`--v2-seal <cases.json>`: the sealing side of the OstrakonSeal v2
    cross-port matrix (TSEAL-00073, tools/conformance/seal_v2_matrix.py).
    One envelope per v2_seal_open record: SEALED <name> <hex>."""
    import seal_v2_ops

    with open(path, encoding="utf-8") as f:
        records = json.load(f)
    failures = 0
    for rec in records:
        if rec.get("op") != "v2_seal_open":
            continue
        try:
            env = seal_v2_ops.seal_once(rec)
        except Exception as e:  # noqa: BLE001 - any raise is a failure here
            print(f"FAIL {rec['name']} seal: {type(e).__name__}: {e}")
            failures += 1
            continue
        print(f"SEALED {rec['name']} {env.hex()}")
    return 1 if failures else 0


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[1] == "--v2-seal":
        return seal_v2_matrix(argv[2])
    if len(argv) != 2:
        print("usage: python_runner.py <vectors.json> | --v2-seal <cases.json>", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as f:
        records = json.load(f)

    # An OstrakonID / OstrakonHash file is REPORTED, one line per record, and
    # judged by tools/conformance/judge.py (TESS-00061). An OstrakonSeal file
    # keeps the self-asserting PASS/FAIL path.
    if any(_is_report_record(r) for r in records if r.get("name") != "doc"):
        for rec in records:
            name = rec.get("name", "?")
            if name == "doc":
                print(f"{name} unsupported doc pseudo-record")
            elif _is_report_record(rec):
                print(f"{name} {report(REPORT[rec['op']], rec)}")
            else:
                print(f"{name} unsupported unknown op {rec.get('op')!r}")
        return 0

    failures = 0
    # OstrakonSeal v2 draft records may spell their envelope as slices of
    # other records' envelopes in the same file (TSEAL-00070).
    by_name = {r.get("name"): r for r in records if isinstance(r, dict) and "envelope_hex" in r}
    for rec in records:
        if isinstance(rec, dict) and "envelope_segments" in rec:
            rec["envelope_hex"] = b"".join(
                bytes.fromhex(s["hex"]) if "hex" in s
                else bytes.fromhex(by_name[s["from"]]["envelope_hex"])[s["start"]: s["end"]]
                for s in rec["envelope_segments"]
            ).hex()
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
