#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""differential_fuzz_gen.py — input generator for tools/scripts/differential-fuzz.sh.

TESS-00016 / TP-097, extended by TESS-00079 (remediation T7.9, closes
`harness-core-11` and `harness-seal-scripts-13`).

Writes one throwaway vector file of random structured records whose expected
result is exactly what the Python reference does with each input (repo
authority order: whitepaper -> Python -> the rest). Every record is checked
against the Python reference before it is written; an input the reference
treats differently from what the mutation intended is either re-labelled with
the reference's real outcome (seal leg) or dropped (OstrakonID/OstrakonHash
leg), so the file never claims something Python does not do.

Two legs:

  idhash   OstrakonID and OstrakonHash decode surfaces, for all eight
           conformance runners (ops of tools/conformance/judge.py):
             - random valid binary, Base64URL and Crockford inputs;
             - wrong / reserved variant byte; truncated and over-long binary;
             - non-canonical Base64URL and Crockford pad bits;
             - Crockford confusable folding: `1` written as I/i/L/l, `0` as O/o,
               any letter in lower case — the reference decodes these to the
               same bytes, so every port must too (decode_crockford records);
             - bad alphabet: one character replaced by a character outside the
               alphabet (Crockford `U`/`u` and punctuation, Base64URL `+` `/`
               `=` and punctuation, and non-ASCII look-alikes such as U+0131
               DOTLESS I, U+017F LONG S, U+00DF SHARP S, fullwidth letters) —
               every port must reject (validate_invalid records).

  seal     OstrakonSeal v1 decrypt side, for the seal conformance runners
           (default: the Tier 1 ports Python, Go, Rust). Every valid `decrypt`
           record of the frozen decrypt.json, hybrid_decrypt.json,
           ad_binding.json and hybrid_ad_binding.json (suites 0x01, 0x02, 0x06)
           is a seed envelope; each generated record applies one structural
           mutation: truncation (random or at a section boundary +/- 1),
           trailing bytes, variant byte, suite byte (including another
           assigned suite, which is BAD_KEY), kem_ct_len and ad_len fields,
           single bit flips, a random byte run, header-only flips, a different
           expected AD, a different key of the same suite, or none (positive
           control). The Python reference decides each one: a clean decrypt
           becomes a `decrypt` record with the plaintext, a rejection becomes a
           `decrypt_should_fail` record carrying the reference's error_kind, so
           the runners compare both accept/reject and the error class.

Seed envelopes come from the frozen vectors and every choice from
random.Random(seed), so a seed reproduces the same file byte for byte.

Usage (normally called by differential-fuzz.sh):
  python3 -B tools/scripts/differential_fuzz_gen.py idhash OUT.json N SEED
  python3 -B tools/scripts/differential_fuzz_gen.py seal   OUT.json N SEED
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
CROCK = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

# Characters outside each alphabet. Non-ASCII entries are the Unicode
# characters whose case mapping lands on an alphabet letter (TID-00024 /
# THASH-00009) plus fullwidth look-alikes.
BAD_CROCK = ["U", "u", "!", "=", "-", "_", "*", "~", " ", "+", "/", ".",
             "ı", "ſ", "ß", "Ｉ", "Ｌ", "Ｏ", "İ"]
BAD_B64 = ["+", "/", "=", ".", "!", " ", "*", "~", "é", "ı",
           "Ａ", "０", "‐"]

# Crockford confusables the reference folds (ostrakon_id._CROCKFORD_DECODE).
FOLD = {"1": "1IiLl", "0": "0Oo"}


class GeneratorError(Exception):
    """A bug in the generator or the reference; never emit a vector then."""


# ---------------------------------------------------------------------------
# OstrakonID / OstrakonHash leg
# ---------------------------------------------------------------------------

def gen_idhash(n: int, rng: random.Random) -> list[dict]:
    sys.path.insert(0, str(ROOT / "ostrakon-id" / "python"))
    sys.path.insert(0, str(ROOT / "ostrakon-hash" / "python"))
    import ostrakon_hash
    import ostrakon_id

    records: list[dict] = []

    def rand_id(variant: int) -> bytes:
        ts = rng.getrandbits(48).to_bytes(6, "big")
        ctr = rng.getrandbits(16).to_bytes(2, "big")
        tail = bytes(rng.getrandbits(8) for _ in range(32))
        return ts + bytes([variant]) + ctr + tail

    def rand_hash() -> bytes:
        ts = rng.getrandbits(48).to_bytes(6, "big")
        ctr = rng.getrandbits(16).to_bytes(2, "big")
        tail = bytes(rng.getrandbits(8) for _ in range(64))
        return ts + bytes([0x03]) + ctr + tail

    def id_decode_record(name: str, raw: bytes) -> None:
        d = ostrakon_id.decode(raw)
        records.append({
            "name": name, "op": "decode", "input_hex": raw.hex(),
            "expected": {"variant": d.variant, "timestamp_ms": d.timestamp_ms,
                         "counter": d.counter, "random_hex": d.random.hex()},
        })

    def hash_decode_record(name: str, raw: bytes) -> None:
        d = ostrakon_hash.decode(raw)
        records.append({
            "name": name, "op": "tessera_hash_decode", "input_hex": raw.hex(),
            "expected": {"variant": d.variant, "timestamp_ms": d.timestamp_ms,
                         "counter": d.counter, "tail_hex": d.tail.hex()},
        })

    def text_record(mod, prefix: str, name: str, kind: str, s: str, raw: bytes) -> None:
        """A text input the reference must decode to `raw` (dropped if not)."""
        dec = mod.decode_b64 if kind == "b64" else mod.decode_b32
        try:
            got = dec(s)
        except Exception:  # noqa: BLE001 - reference rejects: not a valid-decode record
            return
        if got != raw:
            raise GeneratorError(f"{name}: reference decoded {s!r} to other bytes")
        op = "decode_b64" if kind == "b64" else "decode_crockford"
        records.append({"name": name, "op": prefix + op, "input_str": s,
                        "expected_hex": raw.hex()})

    def invalid_record(mod, err_base, prefix: str, name: str, kind: str, value: str) -> None:
        """A should-reject input, recorded only if the reference rejects it,
        with the reference's error class (judge.py, TESS-00061)."""
        try:
            if kind == "binary_hex":
                mod.decode(bytes.fromhex(value))
            elif kind == "b64":
                mod.decode_b64(value)  # text decoder alone (harness-core-7)
            else:
                mod.decode_b32(value)
        except err_base as e:
            rec = {"name": name, "op": prefix + "validate_invalid", "input_kind": kind,
                   "expected_error": type(e).__name__}
            rec["input_hex" if kind == "binary_hex" else "input_str"] = value
            records.append(rec)
        # The reference accepted it: not invalid, drop it (keep the oracle honest).

    def flip_pad_b64(s: str) -> str:
        return s[:-1] + B64_ALPHABET[B64_ALPHABET.index(s[-1]) | 0x03]

    def flip_pad_crock(s: str) -> str:
        return s[:-1] + CROCK[CROCK.index(s[-1].upper()) | 0x03]

    def confusable_fold(s: str) -> str:
        """Rewrite a canonical Crockford string with the aliases the spec
        folds; guarantees at least one changed character."""
        out = []
        for ch in s:
            if ch in FOLD and rng.random() < 0.6:
                out.append(rng.choice(FOLD[ch][1:]))
            elif ch.isalpha() and rng.random() < 0.5:
                out.append(ch.lower())
            else:
                out.append(ch)
        t = "".join(out)
        if t == s:  # no 0/1 and every coin landed on "keep": force one lower-case letter
            for k, ch in enumerate(s):
                if ch.isalpha():
                    return s[:k] + ch.lower() + s[k + 1:]
        return t

    def bad_alphabet(s: str, bad: list[str]) -> str:
        k = rng.randrange(len(s))
        return s[:k] + rng.choice(bad) + s[k + 1:]

    ID = (ostrakon_id, ostrakon_id.OstrakonIDError, "")
    HASH = (ostrakon_hash, ostrakon_hash.OstrakonHashError, "tessera_hash_")

    i = 0
    while len(records) < n:
        i += 1
        if i > 50 * n + 100:
            raise GeneratorError("too many dropped inputs; generator is broken")
        nm = f"diff_{i:04d}"
        choice = rng.randrange(18)
        if choice == 0:
            id_decode_record(f"{nm}_id_std", rand_id(0x01))
        elif choice == 1:
            id_decode_record(f"{nm}_id_hlc", rand_id(0x02))
        elif choice == 2:
            raw = rand_id(rng.choice([1, 2]))
            text_record(ostrakon_id, "", f"{nm}_id_b64", "b64", ostrakon_id.encode_b64(raw), raw)
        elif choice == 3:
            raw = rand_id(rng.choice([1, 2]))
            text_record(ostrakon_id, "", f"{nm}_id_crock", "crockford", ostrakon_id.encode_b32(raw), raw)
        elif choice == 4:
            v = rng.choice([0x00, 0x03, 0x04, 0x05, 0x06, 0x10, 0x7F, 0xFE, 0xFF])
            invalid_record(*ID, f"{nm}_id_badvar", "binary_hex", rand_id(v).hex())
        elif choice == 5:
            raw = rand_id(0x01)
            cut = rng.choice([0, 1, 40, 42, 80])
            bad = raw[:cut] if cut <= 41 else raw + raw[:cut - 41]
            invalid_record(*ID, f"{nm}_id_badlen", "binary_hex", bad.hex())
        elif choice == 6:
            s = ostrakon_id.encode_b64(rand_id(0x01))
            invalid_record(*ID, f"{nm}_id_b64pad", "b64", flip_pad_b64(s))
        elif choice == 7:
            s = ostrakon_id.encode_b32(rand_id(0x01))
            invalid_record(*ID, f"{nm}_id_crockpad", "crockford", flip_pad_crock(s))
        elif choice == 8:
            raw = rand_id(rng.choice([1, 2]))
            text_record(ostrakon_id, "", f"{nm}_id_crockfold", "crockford",
                        confusable_fold(ostrakon_id.encode_b32(raw)), raw)
        elif choice == 9:
            raw = rand_id(rng.choice([1, 2]))
            if rng.random() < 0.5:
                invalid_record(*ID, f"{nm}_id_crockalpha", "crockford",
                               bad_alphabet(ostrakon_id.encode_b32(raw), BAD_CROCK))
            else:
                invalid_record(*ID, f"{nm}_id_b64alpha", "b64",
                               bad_alphabet(ostrakon_id.encode_b64(raw), BAD_B64))
        elif choice == 10:
            hash_decode_record(f"{nm}_hash", rand_hash())
        elif choice == 11:
            raw = rand_hash()
            text_record(ostrakon_hash, "tessera_hash_", f"{nm}_hash_b64", "b64",
                        ostrakon_hash.encode_b64(raw), raw)
        elif choice == 12:
            raw = rand_hash()
            text_record(ostrakon_hash, "tessera_hash_", f"{nm}_hash_crock", "crockford",
                        ostrakon_hash.encode_b32(raw), raw)
        elif choice == 13:
            raw = bytearray(rand_hash())
            raw[6] = rng.choice([0x00, 0x01, 0x02, 0x04, 0x05, 0x06, 0xFF])
            invalid_record(*HASH, f"{nm}_hash_badvar", "binary_hex", bytes(raw).hex())
        elif choice == 14:
            raw = rand_hash()
            cut = rng.choice([0, 1, 72, 74])
            bad = raw[:cut] if cut <= 73 else raw + raw[:1]
            invalid_record(*HASH, f"{nm}_hash_badlen", "binary_hex", bad.hex())
        elif choice == 15:
            if rng.random() < 0.5:
                s = ostrakon_hash.encode_b32(rand_hash())
                invalid_record(*HASH, f"{nm}_hash_crockpad", "crockford", flip_pad_crock(s))
            else:
                s = ostrakon_hash.encode_b64(rand_hash())
                invalid_record(*HASH, f"{nm}_hash_b64pad", "b64", flip_pad_b64(s))
        elif choice == 16:
            raw = rand_hash()
            text_record(ostrakon_hash, "tessera_hash_", f"{nm}_hash_crockfold", "crockford",
                        confusable_fold(ostrakon_hash.encode_b32(raw)), raw)
        else:
            raw = rand_hash()
            if rng.random() < 0.5:
                invalid_record(*HASH, f"{nm}_hash_crockalpha", "crockford",
                               bad_alphabet(ostrakon_hash.encode_b32(raw), BAD_CROCK))
            else:
                invalid_record(*HASH, f"{nm}_hash_b64alpha", "b64",
                               bad_alphabet(ostrakon_hash.encode_b64(raw), BAD_B64))
    return records[:n]


# ---------------------------------------------------------------------------
# OstrakonSeal leg
# ---------------------------------------------------------------------------

SEAL_SEED_FILES = ("decrypt.json", "hybrid_decrypt.json", "ad_binding.json", "hybrid_ad_binding.json")
KEY_FIELDS = ("suite", "private_key_seed_hex", "private_key_hex", "public_key_hex")
HEADER_BYTES = 16
ASSIGNED_SUITES = (0x01, 0x02, 0x06)


def gen_seal(n: int, rng: random.Random) -> list[dict]:
    sys.path.insert(0, str(ROOT / "ostrakon-seal" / "python"))
    import ostrakon_seal

    def error_kind(exc: Exception) -> str:
        # Same mapping as tools/conformance/python/python_runner.py:_seal_error_kind.
        for cls, kind in ((ostrakon_seal.UnknownVariant, "UNKNOWN_VARIANT"),
                          (ostrakon_seal.UnknownSuite, "UNKNOWN_SUITE"),
                          (ostrakon_seal.InvalidLength, "INVALID_LEN"),
                          (ostrakon_seal.BadKey, "BAD_KEY"),
                          (ostrakon_seal.DecryptionError, "DECRYPT_FAILED")):
            if isinstance(exc, cls):
                return kind
        raise GeneratorError(f"reference raised an unmapped {type(exc).__name__}: {exc}")

    vec_dir = ROOT / "ostrakon-seal" / "conformance" / "vectors"
    corpus = []
    for fname in SEAL_SEED_FILES:
        for rec in json.loads((vec_dir / fname).read_text()):
            if rec.get("op") == "decrypt" and "private_key_seed_hex" in rec:
                corpus.append(rec)
    if not corpus:
        raise GeneratorError("no seed envelopes found")

    key_cache: dict[tuple, object] = {}

    def priv_of(rec: dict):
        suite = rec.get("suite", ostrakon_seal.SUITE_MLKEM1024_AESGCM)
        key = (rec["private_key_seed_hex"], str(suite))
        if key not in key_cache:
            key_cache[key], _ = ostrakon_seal.generate_keypair_from_seed(
                bytes.fromhex(rec["private_key_seed_hex"]), suite=suite)
        return key_cache[key]

    def suite_byte(rec: dict) -> int:
        return int(rec.get("suite", 1))

    records: list[dict] = []
    for i in range(1, n + 1):
        base = rng.choice(corpus)
        env = bytearray(bytes.fromhex(base["envelope_hex"]))
        ad = bytes.fromhex(base.get("expected_ad_hex", ""))
        keyrec = base
        kem_ct_len = int.from_bytes(env[10:12], "big")
        ad_len = int.from_bytes(env[12:16], "big")
        choice = rng.randrange(13)
        if choice == 0:
            tag = "control"
        elif choice == 1:
            tag = "trunc"
            env = env[:rng.randrange(len(env))]
        elif choice == 2:
            tag = "trunc_boundary"
            marks = [HEADER_BYTES, HEADER_BYTES + kem_ct_len, HEADER_BYTES + kem_ct_len + ad_len,
                     len(env) - 32, len(env) - 16, len(env) - 1]
            cut = max(0, rng.choice(marks) + rng.choice([-1, 0, 1]))
            env = env[:min(cut, len(env) - 1)]
        elif choice == 3:
            tag = "extend"
            env += bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 64)))
        elif choice == 4:
            tag = "variant"
            env[6] = rng.choice([v for v in range(256) if v != 0x04])
        elif choice == 5:
            tag = "suite"
            cur = env[7]
            pool = [s for s in ASSIGNED_SUITES if s != cur] if rng.random() < 0.5 else list(range(256))
            env[7] = rng.choice([s for s in pool if s != cur])
        elif choice == 6:
            tag = "kem_ct_len"
            v = rng.choice([kem_ct_len - 1, kem_ct_len + 1, 0, 0xFFFF, 1568, 1600, rng.getrandbits(16)])
            env[10:12] = (v & 0xFFFF).to_bytes(2, "big")
        elif choice == 7:
            tag = "ad_len"
            v = rng.choice([ad_len + 1, max(ad_len - 1, 0), 0, 0xFFFFFFFF, len(env), rng.getrandbits(32)])
            env[12:16] = (v & 0xFFFFFFFF).to_bytes(4, "big")
        elif choice == 8:
            tag = "bitflip"
            pos = rng.randrange(len(env))
            env[pos] ^= 1 << rng.randrange(8)
        elif choice == 9:
            tag = "byterun"
            start = rng.randrange(len(env))
            run = rng.randint(1, 32)
            for k in range(start, min(start + run, len(env))):
                env[k] = rng.getrandbits(8)
        elif choice == 10:
            tag = "header"
            pos = rng.choice([0, 1, 2, 3, 4, 5, 8, 9])  # timestamp and counter bytes
            env[pos] ^= 1 << rng.randrange(8)
        elif choice == 11:
            tag = "ad"
            sub = rng.randrange(3)
            if sub == 0:
                ad = ad + bytes([rng.getrandbits(8)])
            elif sub == 1 and ad:
                ad = ad[:-1]
            else:
                ad = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 48)))
        else:
            tag = "wrong_key"
            others = [r for r in corpus
                      if suite_byte(r) == suite_byte(base)
                      and r["private_key_seed_hex"] != base["private_key_seed_hex"]]
            if others:
                keyrec = rng.choice(others)
            else:
                tag = "control"

        env_b = bytes(env)
        rec: dict = {"name": f"diff_seal_{i:04d}_{tag}_{base['name']}"}
        for f in KEY_FIELDS:
            if f in keyrec:
                rec[f] = keyrec[f]
        rec["envelope_hex"] = env_b.hex()
        rec["expected_ad_hex"] = ad.hex()
        try:
            pt = ostrakon_seal.decrypt(env_b, priv_of(keyrec), expected_ad=ad)
        except ostrakon_seal.OstrakonSealError as e:
            rec["op"] = "decrypt_should_fail"
            rec["error_kind"] = error_kind(e)
        except Exception as e:  # noqa: BLE001 - a crash in the reference is a bug, not a record
            raise GeneratorError(f"{rec['name']}: reference crashed: {type(e).__name__}: {e}") from e
        else:
            rec["op"] = "decrypt"
            rec["expected_plaintext_hex"] = pt.hex()
        records.append(rec)
    return records


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("leg", choices=("idhash", "seal"))
    ap.add_argument("out", type=Path)
    ap.add_argument("n", type=int)
    ap.add_argument("seed")
    args = ap.parse_args()
    if args.n < 1:
        ap.error("n must be >= 1")
    # The reference's Base64URL decoder sits on base64.urlsafe_b64decode, which
    # warns about '+' and '/' (still rejected by the canonical re-encode check).
    warnings.simplefilter("ignore", FutureWarning)
    rng = random.Random(f"{args.leg}:{args.seed}")
    try:
        records = gen_idhash(args.n, rng) if args.leg == "idhash" else gen_seal(args.n, rng)
    except GeneratorError as e:
        print(f"generator error: {e}", file=sys.stderr)
        return 3
    args.out.write_text(json.dumps(records, indent=0))
    print(f"generated {len(records)} {args.leg} differential records", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
