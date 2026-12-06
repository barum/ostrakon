#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""generate_v2_draft.py — OstrakonSeal v2 DRAFT conformance vectors (TSEAL-00070, remediation V2.3).

Writes ostrakon-seal/conformance/vectors-v2-draft/ from the Python draft
reference ostrakon-seal/python/ostrakon_seal_v2.py (SPEC-v2.md draft-00).

DRAFT, NOT FROZEN. The directory sits outside the freeze glob
(<project>/conformance/vectors/**, tools/scripts/check_vector_freeze.py) and
its pins live in the "_draft" section of tools/conformance/expected.json,
which check-expected-growth.sh does not hold to growth. Records may be
rewritten or removed until remediation task V2.12 freezes v2; at that point
the files move under conformance/vectors/ and become append-only.

Why the files are not reproducible byte for byte: HPKE encapsulation
randomness comes from `cryptography` (OpenSSL), which offers no
derandomised entry, and ML-DSA-87 signing is hedged. Every envelope is
therefore sealed once with fresh randomness and recorded; what is pinned is
its opening (a byte-exact open KAT). Key material is deterministic (seeds
derived from fixed labels), the profile 0x02 identity H included: since
TSEAL-00098 the reference imports a 32-byte MLKEM1024-P384 seed, and since
TSEAL-00103 H has a fixed seed and profile 0x02 envelopes are opened in
open.json / open_should_fail.json (ports without profile 0x02 SKIP those
records, allow-listed by name).

Files (harness input, `*.json` in the directory; op names carry a `v2_`
prefix so they never collide with v1 ops in the same runner):

  open.json              v2_open                byte-exact opens: sizes around the chunk
                                                boundary, maximal AD, multi-recipient,
                                                anonymous, padded, signed (verified and
                                                unverified), re-wrapped
  open_should_fail.json  v2_open_should_fail    structural and limit negatives, the tamper
                                                matrix (stanza, tag, header MAC, AD, salt,
                                                commitment, each chunk, truncation, reorder,
                                                splice, extension), equivocating sender,
                                                profile/key mismatch, padding framing,
                                                signer rejects (forwarded, stripped, swapped,
                                                malformed trailer, require_signer); since
                                                TSEAL-00102 the tagged-mode bound (four
                                                attempts per identity), the anonymous bound 0
                                                and a supplied recipient kid with two
                                                identities; since TSEAL-00103 profile 0x02
                                                opens (invalid P-384 point, HPKE_ENC flips,
                                                0x02 identity on a 0x01 envelope), the
                                                MAC-failure stop, Padme length-prefix
                                                overflow, trailer structure, AD edge cases
                                                and truncation corners; since TSEAL-00108
                                                padding in chunk 0 with an empty final
                                                chunk and the Padme rule alone
  inspect.json           v2_inspect, v2_inspect_should_fail
  rewrap.json            v2_rewrap_then_open, v2_rewrap_should_fail
  seal.json              v2_seal_open (seal through the public API, then open),
                         v2_seal_should_fail
  keys.json              v2_key_id, v2_identity_from_seed, v2_identity_should_fail,
                         v2_signer_from_seed, v2_recipient_key_should_fail
  padme.json             v2_padme
  upstream_hpke.json     v2_recipient_key, v2_recipient_key_should_fail from the pinned
                         Wycheproof hpke_mlkem1024_encap subset; since TSEAL-00113 also
                         v2_identity_from_seed and v2_recipient_key for profile 0x02
                         from the pinned draft-ietf-hpke-pq-05 KEM 0x0051 vector
  epoch.json             v2_epoch_recipient, v2_epoch_recipient_should_fail (expired,
                         not yet valid, wrong-identity, tampered, rollback bundles;
                         since TSEAL-00102 also epoch.previous_bundle_hex, the
                         previous-bundle SEQ rules of SPEC-v2.md 13),
                         v2_epoch_identity_should_fail, v2_epoch_open,
                         v2_epoch_open_should_fail, v2_epoch_rewrap_then_open
                         (SPEC-v2.md 13, TSEAL-00078); epoch-specific inputs sit
                         under each record's "epoch" object
  range.json             v2_open_range, v2_open_range_should_fail: random-access
                         opening (SPEC-v2.md 11, TSEAL-00099): reads inside, across
                         and past chunk boundaries, padded and signed messages,
                         truncation and extension at open, a tampered middle chunk
                         that fails only the read touching it; since TSEAL-00108
                         crafted payloads (padding over several chunks, padding in
                         chunk 0 with an empty final chunk, trailer structure, the
                         Padme rule alone, PADDED payloads under 8 bytes); reads and
                         fail_read sit under each record's "range" object

NOT written by this script but checked by --check (file set + Python runner):

  signed_kat.json        v2_open, v2_open_should_fail: byte-exact signed envelopes
                         (TSEAL-00077, V2.7) with FIPS 204 deterministic ML-DSA-87
                         signatures, written by the Rust port's cfg(test) seam
                         (OSTRAKON_SEAL_V2_WRITE_SIGNED_KAT=1 cargo test --lib signed_kat
                         in ostrakon-seal/rust) because `cryptography` cannot fix HPKE
                         or ML-DSA randomness; forwarded-, stripped- and swapped-
                         signature rejects; signatures recomputed by Go's
                         go/v2/signed_kat_test.go

and, NOT harness input (run.sh reads only the top level):

  unit/seal_kat.json     v2_seal_kat: byte-exact sealing with a fixed file key, salt,
                         stanza order, recorded stanzas and recorded signature,
                         replayed only by python/test_ostrakon_seal_v2.py through the
                         module-private seams _random_file_key, _random_salt, _shuffle,
                         _make_stanza and SignerKey._sign. Includes a synthetic
                         stream of 2^32 + 17 bytes (message generated, envelope pinned
                         by SHA-512), replayed only with OSTRAKON_SEAL_V2_SLOW=1.

Modes:
  (default)  dry run: generate in memory and report what --write would change
  --write    rewrite every file in the directory (all records regenerated)
  --write --only FILE [--only FILE ...]
             rewrite only the named files (the others keep their bytes)
  --write --append [--only FILE ...]
             keep every shipped record byte for byte and append only the
             generator's records the shipped file lacks (TSEAL-00108); they
             must come last in the generator's order and carry no
             envelope_segments. Fails closed, writing no file, unless the
             shipped record names are unique and a prefix of the generator's,
             every kept record agrees with two independent generations (a
             value equal in both must match exactly: key material, outcomes,
             fixed envelopes, every envelope_segments cut point, and a hex
             literal's delta against the base bytes it replaces; a value that
             differs between them is random and must match in type and
             length), and the resulting file passes the Python runner
             (unit/seal_kat.json: the seam replay; its synthetic_4gib_plus_17
             record is carried over unchanged and checked only by the unit
             suite with OSTRAKON_SEAL_V2_SLOW=1, or regenerated with --slow)
             (TSEAL-00111). Files are written only after every check passed,
             each through a temporary file and a rename. Without --write the
             same checks run as a dry run.
  --check    the shipped files hold exactly the generator's record names, every
             harness file passes the Python runner, and the unit KATs replay
             (the 4 GiB one only with --slow)

Run from anywhere: python3 ostrakon-seal/conformance/scripts/generate_v2_draft.py --check
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
SEAL = HERE.parent.parent
REPO = SEAL.parent
OUT = SEAL / "conformance" / "vectors-v2-draft"
UPSTREAM = REPO / "tools" / "upstream-vectors" / "data"
RUNNER = REPO / "tools" / "conformance" / "python" / "python_runner.py"
sys.path.insert(0, str(SEAL / "python"))

import ostrakon_seal_v2 as v  # noqa: E402

CHUNK = v.CHUNK_SIZE
E = CHUNK + v.AEAD_TAG_LEN
AD = b"ostrakon-seal v2 draft vector AD"
TS = 1_764_892_800_000          # 2025-12-05T00:00:00Z, a fixed sealing time
SYNTH_LEN = (1 << 32) + 17      # > 4 GiB, the v1 plaintext cap
WYCHEPROOF = "C2SP/wycheproof@c0cfeee0654850a5f407628a00381e6e685227cd"
HPKE_PQ = "hpkewg/hpke-pq@6433c8fce0b8b749dfc86c1095081a88698ccfab"  # tag draft-ietf-hpke-pq-05

ERROR_KIND = {
    "InvalidFormat": "INVALID_FORMAT",
    "BadKey": "BAD_KEY",
    "NoMatchingRecipient": "NO_MATCHING_RECIPIENT",
    "CustodyError": "CUSTODY_ERROR",
    "DecryptionError": "DECRYPT_FAILED",
    "SignerError": "SIGNER_ERROR",
}


# ---------------------------------------------------------------------------
# Deterministic key material
# ---------------------------------------------------------------------------


def _seed(label: str, n: int) -> bytes:
    return hashlib.shake_256(b"ostrakon-seal v2 draft vectors " + label.encode()).digest(n)


class Keys:
    def __init__(self) -> None:
        self.ids = {k: v.Identity.from_seed(1, _seed(f"identity {k}", 64)) for k in "ABCD"}
        self.signers = {k: v.SignerKey.from_seed(_seed(f"signer {k}", 32)) for k in ("S", "S2")}
        # Profile 0x02 identity H: a fixed 32-byte MLKEM1024-P384 seed
        # (seed import since TSEAL-00098), so its records can open
        # (TSEAL-00103). Ports without profile 0x02 (C, TypeScript, Java)
        # SKIP every record that builds H, allow-listed by name.
        self.h = v.Identity.from_seed(v.PROFILE_MLKEM1024_P384, _seed("identity H", 32))

    def pk(self, k):
        return self.ids[k].public_key

    def kid(self, k) -> bytes:
        return v.key_id(self.ids[k].public_key)


def ident(I: v.Identity) -> dict:
    return {"profile": I.profile, "seed_hex": I.seed().hex()}


def pkspec(pub: v.RecipientPublicKey) -> dict:
    return {"profile": pub.profile, "public_key_hex": pub.to_bytes().hex()}


# ---------------------------------------------------------------------------
# Envelope helpers (generator side only; these use module-private parts to
# build envelopes the public API refuses to make)
# ---------------------------------------------------------------------------


def _flip(env: bytes, off: int, mask: int = 0x01) -> bytes:
    t = bytearray(env)
    t[off] ^= mask
    return bytes(t)


def _set(env: bytes, off: int, data: bytes) -> bytes:
    t = bytearray(env)
    t[off: off + len(data)] = data
    return bytes(t)


def raw_envelope(payload_plaintext: bytes, recipients, ad: bytes = b"", flags: int = 0,
                 profile: int = 1, file_keys=None, ts: int = TS, corrupt=(), mac_index: int = 0,
                 enc_edit=None) -> bytes:
    """Envelope with a caller-chosen payload plaintext (padding / trailer
    framing included by the caller), stanzas in the given order; `file_keys`
    gives each recipient its own file key (an equivocating sender), and
    `mac_index` names the stanza whose file key keys the header MAC and the
    payload. The stanzas at the indices in `corrupt` get one HPKE_CT bit
    flipped (tag kept, so the tag still matches; the header MAC covers the
    flipped bytes, so it stays valid). `enc_edit` maps a stanza index to a
    function rewriting its HPKE_ENC; the tag is then recomputed for that
    stanza's recipient (zero under ANONYMOUS), so the stanza stays a
    candidate and only the KEM step can reject it."""
    fixed = v._fixed(ts, profile, flags, len(ad), len(recipients))
    fks = file_keys or [os.urandom(32)] * len(recipients)
    anonymous = bool(flags & v.FLAG_ANONYMOUS)
    stanzas = [v._make_stanza(fk, r, fixed, anonymous) for fk, r in zip(fks, recipients)]
    nenc = v._PROFILES[profile].nenc
    for k in corrupt:
        stanzas[k] = _flip(stanzas[k], v.TAG_LEN + nenc + 3)
    for k, edit in (enc_edit or {}).items():
        enc = edit(stanzas[k][v.TAG_LEN: v.TAG_LEN + nenc])
        assert len(enc) == nenc
        tag = bytes(v.TAG_LEN) if anonymous else v._stanza_tag(recipients[k].to_bytes(), enc)
        stanzas[k] = tag + enc + stanzas[k][v.TAG_LEN + nenc:]
    fk = fks[mac_index]
    out = io.BytesIO()
    out.write(fixed + b"".join(stanzas) + v._header_mac(fk, fixed, stanzas, ad) + ad)
    salt = os.urandom(v.SALT_LEN)
    key, base, commitment = v._cobblestone_keys(fk, salt, v._payload_context(fixed[:14], ad))
    out.write(salt + commitment)
    w = v._ChunkWriter(out, key, base)
    w.write(payload_plaintext)
    w.finish()
    return out.getvalue()


def signed_raw(keys: Keys, m: bytes, kids, recipients, ad: bytes = AD, sig_m=None, tweak=None,
               signer: str = "S") -> bytes:
    S = keys.signers[signer]
    kids = sorted(kids)
    skid = v.key_id(S.public_key)
    sig_m = m if sig_m is None else sig_m
    sig = S._sign(v._sigmsg(1, skid, ad, kids, hashlib.sha512(sig_m).digest(), len(sig_m)))
    trailer = skid + b"".join(kids) + len(kids).to_bytes(2, "big") + sig
    if tweak:
        trailer = tweak(trailer)
    return raw_envelope(m + trailer, recipients, ad, flags=v.FLAG_SIGNED)


def padded_plaintext(body: bytes, total=None, pad_byte: int = 0) -> bytes:
    total = v.padme(8 + len(body)) if total is None else total
    return len(body).to_bytes(8, "big") + body + bytes([pad_byte]) * (total - 8 - len(body))


def msg(n: int, label: str) -> bytes:
    return hashlib.shake_256(b"message " + label.encode()).digest(n) if n else b""


def open_ref(env: bytes, identities, ad: bytes, **kw):
    """Open with the reference; returns (outcome, released bytes, result)."""
    out = io.BytesIO()
    try:
        r = v.open_stream(io.BytesIO(env), out, identities, ad, **kw)
        return "OK", out.getvalue(), r
    except v.SealV2Error as e:
        return ERROR_KIND[type(e).__name__], out.getvalue(), None


# ---------------------------------------------------------------------------
# open.json
# ---------------------------------------------------------------------------


# Expected plaintexts longer than this are pinned by SHA-512 (with the length
# in message_length) instead of inline hex, to keep the files small.
INLINE_PT = 1024


def expected_plaintext(pt: bytes) -> dict:
    if len(pt) <= INLINE_PT:
        return {"plaintext_hex": pt.hex()}
    return {"plaintext_sha512": hashlib.sha512(pt).hexdigest()}


def open_record(name: str, desc: str, env: bytes, identities, ad: bytes, expect_pt: bytes, same_as=None,
                **kw) -> dict:
    """`same_as` names an earlier record of the same file with this envelope;
    the record then refers to it through envelope_segments."""
    outcome, pt, r = open_ref(env, identities, ad, **kw)
    if outcome != "OK" or pt != expect_pt:
        raise SystemExit(f"generator bug: {name} does not open ({outcome})")
    rec = {"name": name, "op": "v2_open", "description": desc}
    if same_as is None:
        rec["envelope_hex"] = env.hex()
    else:
        rec["envelope_segments"] = [{"from": same_as, "start": 0, "end": len(env)}]
    rec.update({"identities": [ident(i) for i in identities], "expected_ad_hex": ad.hex()})
    if "trusted_signers" in kw:
        rec["trusted_signers_hex"] = [p.to_bytes().hex() for p in kw["trusted_signers"]]
    if kw.get("require_signer"):
        rec["require_signer"] = True
    if "recipient_kid" in kw:
        rec["recipient_kid_hex"] = kw["recipient_kid"].hex()
    if "max_anonymous_stanzas" in kw:
        rec["max_anonymous_stanzas"] = kw["max_anonymous_stanzas"]
    rec["expected"] = {
        **expected_plaintext(pt), "profile": r.profile, "flags": r.flags, "ts_ms": r.ts_ms,
        "nrecip": r.nrecip, "recipient_kid_hex": r.recipient_kid.hex(),
        "message_length": r.message_length, "signer": r.signer,
        "signer_kid_hex": None if r.signer_kid is None else r.signer_kid.hex(),
    }
    return rec


def gen_open(keys: Keys, shared: dict) -> list:
    A, B, C, D = (keys.ids[k] for k in "ABCD")
    S = keys.signers["S"]
    pk = keys.pk
    recs = []

    def add(name, desc, m, recipients, ad=AD, open_with=None, seal_kw=None, **open_kw):
        env = v.seal(m, recipients, ad, ts_ms=(seal_kw or {}).pop("ts_ms", TS), **(seal_kw or {}))
        recs.append(open_record(name, desc, env, open_with, ad, m, **open_kw))
        return env

    add("single_empty_message_empty_ad", "one recipient, empty message, empty AD, TS = 0",
        b"", [pk("A")], b"", [A], seal_kw={"ts_ms": 0})
    add("single_short", "one recipient, short message", msg(29, "short"), [pk("A")], AD, [A])
    for n in (CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK):
        add(f"single_len_{n}", f"one recipient, {n}-byte message (chunk boundary at {CHUNK})",
            msg(n, str(n)), [pk("A")], AD, [A])
    add("ad_max_65536", "AD of exactly 65 536 bytes (the limit)", msg(5, "admax"), [pk("A")],
        bytes(range(256)) * 256, [A])
    add("ts_max", "TS = 2^48 - 1", msg(3, "tsmax"), [pk("A")], AD, [A],
        seal_kw={"ts_ms": (1 << 48) - 1})

    m3 = msg(3_000, "multi")
    env3 = v.seal(m3, [pk("A"), pk("B"), pk("C")], AD, ts_ms=TS)
    shared["multi3"] = (env3, m3)
    for k in "ABC":
        recs.append(open_record(f"multi_recipient_3_open_{k}", f"three recipients A, B, C; opened by {k}",
                                env3, [keys.ids[k]], AD, m3,
                                same_as=None if k == "A" else "multi_recipient_3_open_A"))
    recs.append(open_record("multi_recipient_identity_list", "identities [D, B]: D holds no stanza, B opens",
                            env3, [D, B], AD, m3, same_as="multi_recipient_3_open_A"))

    ma = msg(1000, "anon")
    enva = v.seal(ma, [pk("A"), pk("B"), pk("C")], AD, anonymous=True, ts_ms=TS)
    shared["anon3"] = (enva, ma)
    recs.append(open_record("anonymous_3_open_C", "ANONYMOUS, three zero-tag stanzas, opened by C "
                            "(trial decapsulation)", enva, [C], AD, ma))
    recs.append(open_record("anonymous_3_bound_3", "ANONYMOUS with max_anonymous_stanzas = 3 (the bound itself)",
                            enva, [B], AD, ma, same_as="anonymous_3_open_C", max_anonymous_stanzas=3))

    add("padded_small", "PADDED, 250-byte message", msg(250, "pad"), [pk("A")], AD, [A], seal_kw={"pad": True})
    add("padded_multi_chunk", "PADDED, 17 000-byte message", msg(17_000, "pad2"), [pk("A")], AD, [A],
        seal_kw={"pad": True})
    add("padded_empty", "PADDED, empty message", b"", [pk("A")], AD, [A], seal_kw={"pad": True})
    add("padded_anonymous", "PADDED and ANONYMOUS, two recipients", msg(77, "padanon"),
        [pk("A"), pk("B")], AD, [B], seal_kw={"pad": True, "anonymous": True})

    ms = msg(20_000, "signed")
    envs = v.seal(ms, [pk("A"), pk("B")], AD, signer=S, ts_ms=TS)
    shared["signed"] = (envs, ms)
    recs.append(open_record("signed_verified", "SIGNED by S, S trusted, opened by B", envs, [B], AD, ms,
                            trusted_signers=[S.public_key]))
    recs.append(open_record("signed_verified_require_signer", "SIGNED, S trusted, require_signer", envs, [A],
                            AD, ms, same_as="signed_verified", trusted_signers=[S.public_key],
                            require_signer=True))
    recs.append(open_record("signed_unverified", "SIGNED, no trusted signers: reported unverified", envs, [A],
                            AD, ms, same_as="signed_verified"))
    recs.append(open_record("signed_untrusted_other_signer", "SIGNED by S, only S2 trusted: unverified",
                            envs, [A], AD, ms, same_as="signed_verified",
                            trusted_signers=[keys.signers["S2"].public_key]))
    add("signed_padded", "SIGNED and PADDED, S trusted", msg(3000, "sp"), [pk("A")], AD, [A],
        seal_kw={"signer": S, "pad": True}, trusted_signers=[S.public_key])
    add("signed_empty_message", "SIGNED, empty message", b"", [pk("A")], AD, [A],
        seal_kw={"signer": S}, trusted_signers=[S.public_key])
    add("signed_short_message", "SIGNED, message shorter than the 53 829-byte hold-back",
        msg(10, "ss"), [pk("A")], AD, [A], seal_kw={"signer": S}, trusted_signers=[S.public_key])

    # Re-encrypted to a recipient listed by the signer: accepted.
    env = signed_raw(keys, b"listed", [keys.kid("A"), keys.kid("B")], [pk("B")])
    recs.append(open_record("signed_reencrypted_to_listed_recipient",
                            "B re-encrypts the message and trailer (listing A and B) to B only: verified",
                            env, [B], AD, b"listed", trusted_signers=[S.public_key]))

    # Forwarded to an unlisted recipient, signer not trusted: the trailer is
    # unauthenticated, so recipient binding is skipped and the open reports
    # "unverified" (SPEC-v2.md 9.3 step 3, TSEAL-00102). With S trusted the
    # same envelope is SIGNER_ERROR (open_should_fail.json).
    fwd = signed_raw(keys, b"m", [keys.kid("B")], [pk("C")])
    shared["forwarded"] = fwd
    recs.append(open_record("signer_forwarded_unlisted_untrusted_unverified",
                            "B forwards M and the trailer (listing only B) to C; nothing trusted: binding "
                            "skipped, reported unverified", fwd, [C], AD, b"m"))

    # Tagged-mode opener bound (SPEC-v2.md 6.5, TSEAL-00102): three stanzas
    # whose tags match A but whose HPKE_CT is corrupted, then A's real one
    # (the fourth tag-matching stanza): A opens.
    mt = msg(500, "tagged bound")
    envt = raw_envelope(mt, [pk("A")] * 4, AD, corrupt=(0, 1, 2))
    recs.append(open_record("tagged_bound_fourth_opens",
                            "four stanzas whose tags match A, the first three with a corrupted HPKE_CT: "
                            "the fourth is within MAX_TAGGED_CANDIDATES = 4 and opens", envt, [A], AD, mt))

    # Re-wrapped signed envelope opened through the archive-recorded kid.
    new = v.rewrap(envs, A, [pk("C")])
    recs.append(open_record("signed_after_rewrap_recipient_kid",
                            "SIGNED to A, B; re-wrapped by A to C; C opens with recipient_kid = kid(A)",
                            new, [C], AD, ms, trusted_signers=[S.public_key], recipient_kid=keys.kid("A")))

    # Equivocating sender: the stanza for A carries the payload key.
    P = msg(2 * CHUNK + 3, "equiv")
    enve = raw_envelope(P, [pk("A"), pk("B")], AD, file_keys=[os.urandom(32), os.urandom(32)])
    shared["equivocating"] = (enve, P)
    recs.append(open_record("equivocating_sender_open_A",
                            "different file keys per stanza; A's file key keys the MAC and payload: A opens",
                            enve, [A], AD, P))

    # Profile 0x02 (MLKEM1024-P384) opens with the fixed-seed identity H
    # (TSEAL-00103). C, TypeScript and Java have no profile 0x02 and SKIP
    # these records (allow-listed by name).
    H = keys.h
    m2 = msg(2 * CHUNK + 11, "p2 open")
    env2 = v.seal(m2, [H.public_key], AD, v.PROFILE_MLKEM1024_P384, ts_ms=TS)
    shared["p2_single"] = (env2, m2)
    recs.append(open_record("p2_single_open_H", "profile 0x02, one recipient H (fixed seed), opened by H",
                            env2, [H], AD, m2))
    recs.append(open_record("p2_identity_list_A_H", "profile 0x02 envelope, identities [A (profile 0x01), H]: "
                            "A is set aside by profile, H opens", env2, [A, H], AD, m2,
                            same_as="p2_single_open_H"))
    m1 = msg(40, "p1 list")
    recs.append(open_record("p1_identity_list_H_A", "profile 0x01 envelope, identities [H (profile 0x02), A]: "
                            "H is set aside by profile, A opens",
                            v.seal(m1, [pk("A")], AD, ts_ms=TS), [H, A], AD, m1))
    # Issue I2: an invalid P-384 point (tag recomputed, so it is a
    # candidate) is a failed candidate; the next stanza for H still opens.
    mi = msg(300, "p2 invalid then valid")
    for name, flags, desc in (
        ("p2_invalid_point_first_then_valid", 0, "tagged"),
        ("p2_anonymous_invalid_point_first_then_valid", v.FLAG_ANONYMOUS, "ANONYMOUS"),
    ):
        e = raw_envelope(mi, [H.public_key, H.public_key], AD, flags=flags, profile=v.PROFILE_MLKEM1024_P384,
                         enc_edit={0: p384_off_curve})
        recs.append(open_record(name, f"profile 0x02, {desc}, stanzas [H with an off-curve P-384 point "
                                "(tag recomputed), H valid]: the first is a failed candidate (I2), the second "
                                "opens", e, [H], AD, mi))
    return recs


def p384_off_curve(enc: bytes) -> bytes:
    """HPKE_ENC of profile 0x02 with its P-384 point moved off the curve
    (last y byte flipped)."""
    out = _flip(enc, len(enc) - 1)
    assert not v._valid_p384_enc(out)
    return out


# ---------------------------------------------------------------------------
# open_should_fail.json
# ---------------------------------------------------------------------------


def segments(new: bytes, bases: dict):
    """Encode `new` as `envelope_segments` over the named base envelopes:
    a list of {"from": name, "start": a, "end": b} slices and {"hex": ...}
    literals. Greedy longest match on 8-byte anchors. Returns None when
    the encoding would not save much (the record then carries envelope_hex)."""
    G, MIN = 8, 32
    index = {}
    for name, b in bases.items():
        for j in range(0, len(b) - G + 1):
            lst = index.setdefault(b[j: j + G], [])
            if len(lst) < 8:
                lst.append((name, j))
    out, lit, i = [], bytearray(), 0
    while i < len(new):
        best = None
        for name, j in index.get(new[i: i + G], ()):
            b = bases[name]
            n = 0
            while i + n < len(new) and j + n < len(b) and new[i + n] == b[j + n]:
                n += 1
            if best is None or n > best[2]:
                best = (name, j, n)
        if best is not None and best[2] >= MIN:
            if lit:
                out.append({"hex": bytes(lit).hex()})
                lit = bytearray()
            out.append({"from": best[0], "start": best[1], "end": best[1] + best[2]})
            i += best[2]
        else:
            lit.append(new[i])
            i += 1
    if lit:
        out.append({"hex": bytes(lit).hex()})
    if sum(len(x.get("hex", "")) // 2 for x in out) > len(new) // 2:
        return None
    assert resolve_segments(out, bases) == new
    return out


def resolve_segments(segs, bases: dict) -> bytes:
    return b"".join(bytes.fromhex(x["hex"]) if "hex" in x else bases[x["from"]][x["start"]: x["end"]]
                    for x in segs)


def fail_record(name: str, desc: str, env: bytes, identities, ad: bytes, kind: str, released: int = 0,
                bases=None, **kw) -> dict:
    outcome, pt, _ = open_ref(env, identities, ad, **kw)
    if outcome != kind or len(pt) > released:
        raise SystemExit(f"generator bug: {name}: got {outcome} after {len(pt)} bytes, want {kind} <= {released}")
    rec = {"name": name, "op": "v2_open_should_fail", "description": desc}
    segs = segments(env, bases) if bases else None
    if segs is None:
        rec["envelope_hex"] = env.hex()
    else:
        rec["envelope_segments"] = segs
    rec.update({"identities": [ident(i) for i in identities], "expected_ad_hex": ad.hex()})
    if "trusted_signers" in kw:
        rec["trusted_signers_hex"] = [p.to_bytes().hex() for p in kw["trusted_signers"]]
    if kw.get("require_signer"):
        rec["require_signer"] = True
    if "recipient_kid" in kw:
        rec["recipient_kid_hex"] = kw["recipient_kid"].hex()
    if "max_anonymous_stanzas" in kw:
        rec["max_anonymous_stanzas"] = kw["max_anonymous_stanzas"]
    rec["error_kind"] = kind
    rec["max_released_bytes"] = released
    return rec


def gen_open_should_fail(keys: Keys, shared: dict) -> list:
    A, B, C, D = (keys.ids[k] for k in "ABCD")
    S, S2 = keys.signers["S"], keys.signers["S2"]
    pk = keys.pk
    recs = []

    bases: dict = {}

    def add(name, desc, env, identities, kind, released=0, ad=AD, **kw):
        if isinstance(identities, v.Identity):
            identities = [identities]
        recs.append(fail_record(name, desc, env, identities, ad, kind, released, bases=bases, **kw))

    # --- tamper matrix (SPEC-v2.md 18 "V2.3 tamper matrix") ---------------
    # The two base envelopes are ordinary v2_open records in this file; the
    # tampered envelopes refer to them through envelope_segments.
    P = msg(3 * CHUNK + 777, "tamper")
    env = raw_envelope(P, [pk("A"), pk("B")], AD)
    other = raw_envelope(msg(len(P), "other"), [pk("A"), pk("B")], AD)
    bases["tamper_baseline"] = env
    bases["tamper_other"] = other
    St = v._PROFILES[1].stanza_len
    sa, sb = 16, 16 + St
    mac = 16 + 2 * St
    ad = mac + 64
    salt = ad + len(AD)
    com = salt + 24
    c0 = com + 32
    ch = [env[c0 + i * E: c0 + (i + 1) * E] for i in range(3)]
    fin = env[c0 + 3 * E:]
    encA = env[sa + 4: sa + 4 + 1568]
    recs.append(open_record("tamper_baseline", "the untampered envelope of the tamper matrix (A opens)",
                            env, [A], AD, P))
    recs.append(open_record("tamper_other", "a second envelope to A and B, source of the splices",
                            other, [B], AD, msg(len(P), "other")))
    T = "tamper_"
    add(T + "fixed_ts_bit", "FIXED: TS bit flipped (header MAC)", _flip(env, 5), A, "DECRYPT_FAILED")
    add(T + "fixed_variant", "FIXED: variant byte 0x06 -> 0x07", _flip(env, 6), A, "INVALID_FORMAT")
    add(T + "fixed_profile_03", "FIXED: profile -> 0x03 (unallocated)", _set(env, 7, b"\x03"), A,
        "INVALID_FORMAT")
    add(T + "fixed_reserved_flag_bit15", "FIXED: reserved FLAGS bit 15", _flip(env, 8, 0x80), A, "INVALID_FORMAT")
    add(T + "fixed_reserved_flag_bit3", "FIXED: reserved FLAGS bit 3", _flip(env, 9, 0x08), A, "INVALID_FORMAT")
    add(T + "fixed_anonymous_set_with_tags", "FIXED: ANONYMOUS set on a tagged envelope", _flip(env, 9, 0x02),
        A, "INVALID_FORMAT")
    add(T + "fixed_padded_set", "FIXED: PADDED set (header MAC)", _flip(env, 9, 0x04), A, "DECRYPT_FAILED")
    add(T + "fixed_signed_set", "FIXED: SIGNED set (header MAC)", _flip(env, 9, 0x01), A, "DECRYPT_FAILED")
    add(T + "fixed_ad_len_plus_1", "FIXED: AD_LEN + 1", _flip(env, 13), A, "DECRYPT_FAILED")
    add(T + "fixed_nrecip_2_to_1", "FIXED: NRECIP 2 -> 1", _set(env, 14, b"\x00\x01"), A, "DECRYPT_FAILED")
    add(T + "stanza_tag", "stanza A: tag bit", _flip(env, sa), A, "NO_MATCHING_RECIPIENT")
    add(T + "stanza_enc_tag_mismatch", "stanza A: HPKE enc bit (the tag no longer matches)",
        _flip(env, sa + 4 + 9), A, "NO_MATCHING_RECIPIENT")
    add(T + "stanza_hpke_ct", "stanza A: HPKE ct bit", _flip(env, sa + 4 + 1568 + 3), A, "DECRYPT_FAILED")
    add(T + "stanza_other_recipient_enc", "stanza B: HPKE enc bit, opened by A (header MAC)",
        _flip(env, sb + 4 + 9), A, "DECRYPT_FAILED")
    add(T + "stanza_from_other_envelope", "stanza A replaced by A's stanza of another envelope",
        env[:sa] + other[sa: sa + St] + env[sa + St:], A, "DECRYPT_FAILED")
    add(T + "stanza_dropped_nrecip_decremented", "an outsider drops stanza B and decrements NRECIP",
        _set(env, 14, b"\x00\x01")[:sb] + env[sb + St:], A, "DECRYPT_FAILED")
    add(T + "wrong_identity_forged_tag", "C's tag forged onto stanza A: C's HPKE open fails",
        _set(env, sa, v._stanza_tag(pk("C").to_bytes(), encA)), C, "DECRYPT_FAILED")
    add(T + "header_mac_first_byte", "header MAC: first byte", _flip(env, mac), A, "DECRYPT_FAILED")
    add(T + "header_mac_last_byte", "header MAC: last byte", _flip(env, mac + 63), A, "DECRYPT_FAILED")
    add(T + "ad_byte", "AD byte on the wire", _flip(env, ad), A, "DECRYPT_FAILED")
    add(T + "wrong_expected_ad", "expected AD differs from the envelope's", env, A, "DECRYPT_FAILED",
        ad=AD[:-1] + b"X")
    add(T + "expected_ad_shorter", "expected AD is a prefix of the envelope's", env, A, "DECRYPT_FAILED",
        ad=AD[:-1])
    add(T + "payload_salt", "payload salt", _flip(env, salt), A, "DECRYPT_FAILED")
    add(T + "payload_commitment", "payload commitment", _flip(env, com), A, "DECRYPT_FAILED")
    add(T + "chunk0_body", "chunk 0 body", _flip(env, c0 + 10), A, "DECRYPT_FAILED")
    add(T + "chunk0_tag", "chunk 0 tag", _flip(env, c0 + E - 1), A, "DECRYPT_FAILED")
    add(T + "chunk1_body", "chunk 1 body", _flip(env, c0 + E + 10), A, "DECRYPT_FAILED", CHUNK)
    add(T + "chunk2_tag", "chunk 2 tag", _flip(env, c0 + 3 * E - 1), A, "DECRYPT_FAILED", 2 * CHUNK)
    add(T + "final_chunk_body", "final chunk body", _flip(env, len(env) - 20), A, "DECRYPT_FAILED", 3 * CHUNK)
    add(T + "final_chunk_tag", "final chunk tag", _flip(env, len(env) - 1), A, "DECRYPT_FAILED", 3 * CHUNK)
    add(T + "reorder_chunks_0_1", "chunks 0 and 1 swapped", env[:c0] + ch[1] + ch[0] + ch[2] + fin, A,
        "DECRYPT_FAILED")
    add(T + "duplicate_chunk_1", "chunk 1 duplicated", env[:c0] + ch[0] + ch[1] + ch[1] + ch[2] + fin, A,
        "DECRYPT_FAILED", 2 * CHUNK)
    add(T + "delete_chunk_1", "chunk 1 deleted", env[:c0] + ch[0] + ch[2] + fin, A, "DECRYPT_FAILED", CHUNK)
    add(T + "splice_chunk_1", "chunk 1 spliced from another envelope",
        env[:c0] + ch[0] + other[c0 + E: c0 + 2 * E] + ch[2] + fin, A, "DECRYPT_FAILED", CHUNK)
    add(T + "truncate_drop_final_chunk", "the final (short) chunk dropped", env[:c0] + ch[0] + ch[1] + ch[2],
        A, "DECRYPT_FAILED", 3 * CHUNK)
    add(T + "truncate_inside_chunk2", "truncated inside chunk 2", env[: c0 + 2 * E + 100], A,
        "DECRYPT_FAILED", 2 * CHUNK)
    add(T + "truncate_after_header", "header only, no payload", env[:c0 - 56], A, "DECRYPT_FAILED")
    add(T + "truncate_after_commitment", "salt and commitment, no chunk", env[:c0], A, "DECRYPT_FAILED")
    add(T + "truncate_inside_commitment", "truncated inside the commitment", env[: com + 10], A,
        "DECRYPT_FAILED")
    add(T + "truncate_inside_stanza_B", "truncated inside stanza B", env[: sb + 100], A, "INVALID_FORMAT")
    add(T + "truncate_inside_header_mac", "truncated inside the header MAC", env[: mac + 10], A,
        "INVALID_FORMAT")
    add(T + "truncate_inside_ad", "truncated inside the AD", env[: ad + 3], A, "INVALID_FORMAT")
    add(T + "extension_trailing_bytes", "16 bytes appended", env + bytes(16), A, "DECRYPT_FAILED", 3 * CHUNK)
    add(T + "extension_final_chunk_repeated", "the final chunk appended again", env + fin, A,
        "DECRYPT_FAILED", 3 * CHUNK)
    add(T + "extension_one_byte", "one byte appended", env + b"\x00", A, "DECRYPT_FAILED", 3 * CHUNK)

    # --- structural and limit negatives -----------------------------------
    small = v.seal(b"m", [pk("A")], AD, ts_ms=TS)
    for n in (0, 5, 15):
        add(f"structural_short_fixed_{n}", f"{n} bytes of FIXED", small[:n], A, "INVALID_FORMAT")
    for b in (0x00, 0x04, 0x05, 0xFF):
        add(f"structural_variant_{b:02x}", f"variant byte 0x{b:02x}", _set(small, 6, bytes([b])), A,
            "INVALID_FORMAT")
    for b in (0x00, 0x03, 0xFF):
        add(f"structural_profile_{b:02x}", f"profile 0x{b:02x}", _set(small, 7, bytes([b])), A, "INVALID_FORMAT")
    add("structural_ad_len_65537", "AD_LEN = 65 537", _set(small, 10, (65_537).to_bytes(4, "big")), A,
        "INVALID_FORMAT")
    add("structural_ad_len_max_u32", "AD_LEN = 2^32 - 1", _set(small, 10, b"\xff\xff\xff\xff"), A,
        "INVALID_FORMAT")
    add("structural_nrecip_0", "NRECIP = 0", _set(small, 14, b"\x00\x00"), A, "INVALID_FORMAT")
    add("structural_nrecip_1025", "NRECIP = 1 025", _set(small, 14, (1025).to_bytes(2, "big")), A,
        "INVALID_FORMAT")
    add("structural_nrecip_65535", "NRECIP = 65 535", _set(small, 14, b"\xff\xff"), A, "INVALID_FORMAT")
    add("structural_nrecip_2_one_stanza", "NRECIP = 2 with one stanza (truncated stanzas)",
        _set(small, 14, b"\x00\x02"), A, "INVALID_FORMAT")
    enva, _ = shared["anon3"]
    add("structural_anonymous_bound_exceeded", "ANONYMOUS with three stanzas, max_anonymous_stanzas = 2",
        enva, C, "INVALID_FORMAT", max_anonymous_stanzas=2)
    add("anonymous_bound_zero", "ANONYMOUS envelope, max_anonymous_stanzas = 0 refuses every anonymous "
        "envelope (SPEC-v2.md 6.3)", enva, C, "INVALID_FORMAT", max_anonymous_stanzas=0)
    add("structural_anonymous_nonzero_tag", "ANONYMOUS with a non-zero tag", _flip(enva, 16), A, "INVALID_FORMAT")
    add("structural_precedence_variant_before_bad_key",
        "variant byte wrong AND no identity of the profile: InvalidFormat wins",
        _flip(small, 6), [], "INVALID_FORMAT")

    # --- profile / key mismatch -------------------------------------------
    envh = v.seal(b"hybrid", [keys.h.public_key], AD, v.PROFILE_MLKEM1024_P384, ts_ms=TS)
    shared["profile2"] = envh
    add("profile_mismatch_p2_envelope_p1_identity", "profile 0x02 envelope, only a profile 0x01 identity",
        envh, A, "BAD_KEY")
    add("profile_mismatch_no_identity", "no identity at all", small, [], "BAD_KEY")
    add("profile2_variant_flip", "profile 0x02 envelope with the variant byte flipped", _flip(envh, 6), A,
        "INVALID_FORMAT")
    add("profile2_truncated_stanza", "profile 0x02 envelope truncated inside its 1 717-byte stanza",
        envh[:16 + 1000], A, "INVALID_FORMAT")
    add("wrong_identity_no_tag_matches", "C holds no stanza of a tagged envelope", small, C,
        "NO_MATCHING_RECIPIENT")
    add("wrong_identities_none_match", "identities [C, D], neither holds a stanza", small, [C, D],
        "NO_MATCHING_RECIPIENT")
    add("anonymous_wrong_identity", "ANONYMOUS envelope, D holds no stanza: every trial fails", enva, D,
        "DECRYPT_FAILED")

    # --- tagged-mode opener bound (SPEC-v2.md 6.5, TSEAL-00102) -----------
    add("tagged_bound_fifth_not_attempted", "five stanzas whose tags match A, the first four with a "
        "corrupted HPKE_CT, the fifth A's real one: only the first MAX_TAGGED_CANDIDATES = 4 are "
        "attempted, so DECRYPT_FAILED", raw_envelope(msg(500, "tagged bound 5"), [pk("A")] * 5, AD,
                                                     corrupt=(0, 1, 2, 3)), A, "DECRYPT_FAILED")

    # --- supplied recipient kid (SPEC-v2.md 9.3 step 3, TSEAL-00102) ------
    add("recipient_kid_two_identities", "a supplied recipient_kid with two identities [A, B]: "
        "INVALID_FORMAT before any secret is used", shared["signed"][0], [A, B], "INVALID_FORMAT",
        trusted_signers=[S.public_key], recipient_kid=keys.kid("A"))

    # --- equivocating sender ----------------------------------------------
    enve, _ = shared["equivocating"]
    add("equivocating_sender_open_B", "different file keys per stanza: B's file key fails the header MAC "
        "before any payload byte", enve, B, "DECRYPT_FAILED")
    fixed = v._fixed(TS, 1, 0, len(AD), 1)
    fk_hdr, fk_payload = os.urandom(32), os.urandom(32)
    st = [v._make_stanza(fk_hdr, pk("B"), fixed, False)]
    out = io.BytesIO()
    out.write(fixed + st[0] + v._header_mac(fk_hdr, fixed, st, AD) + AD)
    s_ = os.urandom(24)
    key, base, c = v._cobblestone_keys(fk_payload, s_, v._payload_context(fixed[:14], AD))
    out.write(s_ + c)
    w = v._ChunkWriter(out, key, base)
    w.write(b"secret")
    w.finish()
    add("equivocating_payload_under_other_key", "header MAC consistent for B, payload under another key: "
        "the commitment fails", out.getvalue(), B, "DECRYPT_FAILED")

    # --- padding framing (SPEC-v2.md 9.2) ---------------------------------
    body = b"x" * 1000
    cases = {
        "short": b"\x00" * 7,
        "len_too_big": (2000).to_bytes(8, "big") + body + bytes(v.padme(1008) - 1008),
        "not_padme": padded_plaintext(body, total=v.padme(1008) + 1),
        "nonzero_pad": padded_plaintext(body, pad_byte=1),
        "empty_payload": b"",
    }
    for k, P2 in cases.items():
        add(f"padding_{k}", f"PADDED with invalid framing: {k}",
            raw_envelope(P2, [pk("A")], AD, flags=v.FLAG_PADDED), A, "DECRYPT_FAILED", len(P2))

    # --- signer (SPEC-v2.md 9.3) ------------------------------------------
    envs, ms = shared["signed"]
    trusted = [S.public_key]
    add("signer_require_untrusted", "SIGNED by S, nothing trusted, require_signer", envs, A, "SIGNER_ERROR",
        len(ms), require_signer=True)
    add("signer_require_other_trusted", "SIGNED by S, only S2 trusted, require_signer", envs, A, "SIGNER_ERROR",
        len(ms), trusted_signers=[S2.public_key], require_signer=True)
    unsigned = v.seal(ms, [pk("A")], AD, ts_ms=TS)
    add("signer_stripped_resealed_unsigned", "stripped signature: a co-recipient re-seals the message "
        "unsigned; require_signer rejects it", unsigned, A, "SIGNER_ERROR", len(ms), trusted_signers=trusted,
        require_signer=True)
    add("signer_flag_cleared", "SIGNED flag cleared on the wire (header MAC)", _flip(envs, 9, 0x01), A,
        "DECRYPT_FAILED")
    add("signer_swapped_message", "a co-recipient swaps the message under the original signature",
        signed_raw(keys, b"forged", [keys.kid("A")], [pk("A")], sig_m=b"original"), A, "SIGNER_ERROR", 0,
        trusted_signers=trusted)
    fwd = shared["forwarded"]
    add("signer_forwarded_unlisted_trusted", "B forwards M and the trailer (listing only B) to C; S trusted: "
        "the signature verifies, C is not listed", fwd, C, "SIGNER_ERROR", 0, trusted_signers=trusted)
    add("signer_forwarded_unlisted_untrusted_require_signer", "forwarded to C, nothing trusted, "
        "require_signer: SIGNER_ERROR (binding skipped, signer untrusted)", fwd, C, "SIGNER_ERROR", 0,
        require_signer=True)
    rewrapped = v.rewrap(envs, A, [pk("C")])
    add("signer_rewrapped_without_recipient_kid", "SIGNED to A, B, re-wrapped to C; C opens without "
        "recipient_kid", rewrapped, C, "SIGNER_ERROR", len(ms), trusted_signers=trusted)
    add("signer_flag_without_trailer", "SIGNED set, payload authenticates, 10-byte body",
        raw_envelope(msg(10, "nt"), [pk("A")], AD, flags=v.FLAG_SIGNED), A, "SIGNER_ERROR", 0)
    kA, kB = keys.kid("A"), keys.kid("B")
    hi, lo = max(kA, kB), min(kA, kB)
    so = -v.MLDSA87_SIG_LEN
    tweaks = {
        "n0": lambda t: t[: so - 2] + b"\x00\x00" + t[so:],
        "n1025": lambda t: t[: so - 2] + (1025).to_bytes(2, "big") + t[so:],
        "kids_unsorted": lambda t: t[:48] + hi + lo + t[48 + 96:],
        "sig_last_byte": lambda t: t[:-1] + bytes([t[-1] ^ 1]),
        "signer_kid": lambda t: bytes([t[0] ^ 1]) + t[1:],
    }
    for k, tw in tweaks.items():
        add(f"signer_trailer_{k}", f"malformed signer trailer: {k}",
            signed_raw(keys, b"payload", [kA, kB], [pk("A")], tweak=tw), A, "SIGNER_ERROR", 0,
            trusted_signers=trusted, require_signer=True)
    add("signer_trailer_short", "SIGNED, body shorter than the minimal trailer",
        raw_envelope(b"\x01" * 4700, [pk("A")], AD, flags=v.FLAG_SIGNED), A, "SIGNER_ERROR", 0,
        trusted_signers=trusted)
    add("signer_unsigned_require_signer", "unsigned envelope with require_signer", small, A, "SIGNER_ERROR", 1,
        require_signer=True)
    envhb = v.seal(msg(60_000, "hb"), [pk("A")], AD, signer=S, ts_ms=TS)
    add("signer_final_chunk_tamper_holdback", "SIGNED 60 000-byte message, final chunk tag tampered: the "
        "held-back tail (the last 53 829 payload bytes) is never released", _flip(envhb, len(envhb) - 1),
        A, "DECRYPT_FAILED", 60_000 + v.TRAILER_MIN_LEN - v.TRAILER_MAX_LEN, trusted_signers=trusted)

    # --- TSEAL-00103 coverage (internal AI review, deferred section) ------
    gen_open_should_fail_tseal00103(keys, add, bases)

    # --- TSEAL-00108: full-open counterparts of two range.json crafted cases.
    # Self-contained envelopes (no envelope_segments), so --append can add
    # them to a shipped file.
    def add_plain(name, desc, env, kind, released=0):
        recs.append(fail_record(name, desc, env, [A], AD, kind, released))

    body_b = msg(15992, "full crafted b")
    P = bytearray(padded_plaintext(body_b))
    assert len(P) == CHUNK
    P[16100] = 0x80
    add_plain("padding_nonzero_chunk0_final_empty", "PADDED, len(P) = 16 384 (empty final chunk), non-zero padding "
              "byte in chunk 0", raw_envelope(bytes(P), [pk("A")], AD, flags=v.FLAG_PADDED), "DECRYPT_FAILED",
              len(body_b))
    P = bytearray(1024)
    P[:8] = (10).to_bytes(8, "big")
    P[8:18] = bytes(range(8, 18))
    add_plain("padding_not_padme_zero_padding", "PADDED, LEN = 10, zero padding, len(P) = 1 024 != padme(18): the "
              "Padme length rule alone", raw_envelope(bytes(P), [pk("A")], AD, flags=v.FLAG_PADDED),
              "DECRYPT_FAILED", 10)
    return recs


def gen_open_should_fail_tseal00103(keys: Keys, add, bases: dict) -> None:
    """open_should_fail records added by TSEAL-00103 (review record
    docs/reviews/2026-12-05-v2-internal-ai-review.md, deferred section)."""
    A, B = keys.ids["A"], keys.ids["B"]
    H = keys.h
    S = keys.signers["S"]
    pk = keys.pk
    trusted = [S.public_key]
    P2 = v.PROFILE_MLKEM1024_P384

    # Profile 0x02 (gap 1). Every tampered stanza keeps a recomputed tag,
    # so the stanza stays H's candidate and only the KEM step rejects it.
    m = msg(200, "p2 tamper")
    for name, desc, flags, edit in (
        ("p2_invalid_point_tagged", "tagged, P-384 point off the curve (I2)", 0, p384_off_curve),
        ("p2_invalid_point_anonymous", "ANONYMOUS, P-384 point off the curve (I2)", v.FLAG_ANONYMOUS,
         p384_off_curve),
        ("p2_enc_mlkem_half_flip", "tagged, one bit of the ML-KEM-1024 half of HPKE_ENC flipped", 0,
         lambda e: _flip(e, 100)),
        ("p2_enc_p384_half_flip", "tagged, one bit of the P-384 x-coordinate flipped, which moves the "
         "point off the curve (the I2 check; _other_point covers a valid but wrong point)", 0,
         p384_x_flip_off_curve),
        ("p2_enc_p384_half_other_point", "tagged, the P-384 half replaced by another valid point (the "
         "ephemeral of another encapsulation)", 0, p384_other_point(H)),
    ):
        add(name, f"profile 0x02: {desc}, tag recomputed: DECRYPT_FAILED, nothing released",
            raw_envelope(m, [H.public_key], AD, flags=flags, profile=P2, enc_edit={0: edit}), H,
            "DECRYPT_FAILED")
    add("p2_identity_p1_envelope", "profile 0x01 envelope, only the profile 0x02 identity H: BAD_KEY",
        v.seal(b"m", [pk("A")], AD, ts_ms=TS), H, "BAD_KEY")

    # MAC-failure stop (gap 4, SPEC-v2.md 11 step 5): A's stanza carries
    # fk2, B's fk1, and the header MAC and payload are under fk1. A opener
    # with [A, B] opens A's stanza first, the MAC fails, and it MUST NOT go
    # on to B's stanza (which would open).
    mm = msg(100, "mac failure stop")
    for name, flags, desc in (("mac_failure_stop_tagged", 0, "tagged"),
                              ("mac_failure_stop_anonymous", v.FLAG_ANONYMOUS, "ANONYMOUS")):
        e = raw_envelope(mm, [pk("A"), pk("B")], AD, flags=flags, file_keys=[os.urandom(32), os.urandom(32)],
                         mac_index=1)
        if open_ref(e, [B], AD)[:2] != ("OK", mm):
            raise SystemExit(f"generator bug: {name}: B alone must open")
        add(name, f"{desc}, stanzas [A (file key fk2), B (fk1)], header MAC and payload under fk1, identities "
            "[A, B]: A's stanza opens, the MAC fails, B's stanza is not tried (it would open)", e, [A, B],
            "DECRYPT_FAILED")

    # Padme length-prefix overflow (gap 5): PADDED, payload plaintext of 16
    # bytes (LEN || 8 bytes); a LEN that overflows 8 + LEN in 64-bit
    # arithmetic must not pass the framing check.
    for name, LEN in PADME_OVERFLOW_LENS:
        add(f"padding_len_{name}", f"PADDED, 16-byte payload plaintext, LEN = {name.replace('_', ' ')}",
            raw_envelope(LEN.to_bytes(8, "big") + bytes(8), [pk("A")], AD, flags=v.FLAG_PADDED), A,
            "DECRYPT_FAILED", 8)   # len(P) - 8: the body of the authenticated single chunk may be
        # released before the framing check fails (review record, open question for the external review:
        # the check could run before the single final chunk is released, making the bound 0)

    # Signer trailer structure (gap 6, SPEC-v2.md 9.3).
    kA = keys.kid("A")
    so = -v.MLDSA87_SIG_LEN

    def set_n(n):
        return lambda t: t[: so - 2] + n.to_bytes(2, "big") + t[so:]

    add("signer_trailer_kids_duplicate_adjacent", "signed trailer listing kid(A) twice (signature valid over "
        "it): recipient kids not strictly ascending", signed_raw(keys, b"payload", [kA, kA], [pk("A")]), A,
        "SIGNER_ERROR", 0, trusted_signers=trusted, require_signer=True)
    for n, m_, kids in ((1, b"", []), (2, b"", [kA]), (1024, b"payload", [kA, keys.kid("B")])):
        body = len(m_) + 48 + 48 * len(kids) + 2 + v.MLDSA87_SIG_LEN
        assert body < v.TRAILER_FIXED_LEN + 48 * n
        add(f"signer_trailer_n{n}_body_short", f"trailer N = {n} with a {body}-byte body, shorter than "
            f"4 677 + 48 * N", signed_raw(keys, m_, kids, [pk("A")], tweak=set_n(n)), A, "SIGNER_ERROR", 0,
            trusted_signers=trusted)

    # AD edge cases (gap 7).
    env = bases["tamper_baseline"]
    add("ad_expected_longer", "expected AD extends the envelope's AD by one byte", env, A, "DECRYPT_FAILED",
        ad=AD + b"!")
    add("ad_expected_empty_envelope_nonempty", "empty expected AD, the envelope carries a non-empty AD", env, A,
        "DECRYPT_FAILED", ad=b"")
    add("ad_envelope_empty_expected_nonempty", "AD_LEN = 0 envelope, non-empty expected AD",
        v.seal(b"m", [pk("A")], b"", ts_ms=TS), A, "DECRYPT_FAILED")

    # Truncation corners (gap 10). The tamper baseline has three full chunks
    # and a 777-byte final chunk.
    c0 = len(env) - (3 * E + 777 + v.AEAD_TAG_LEN)
    for k in (1, 15):
        add(f"truncate_final_chunk_{k}_byte{'s' if k > 1 else ''}", f"the final chunk cut to {k} byte(s), "
            "shorter than a tag", env[: c0 + 3 * E + k], A, "DECRYPT_FAILED", 3 * CHUNK)
    mx = msg(2 * CHUNK, "exact multiple")
    envx = v.seal(mx, [pk("A")], AD, ts_ms=TS)
    add("truncate_drop_empty_final_chunk", "a 2 x 16 384-byte message: its empty final chunk (16-byte tag) "
        "dropped (both full chunks authenticate as non-final and may be released)", envx[: -v.AEAD_TAG_LEN], A,
        "DECRYPT_FAILED", 2 * CHUNK)


# Hostile Padme length prefixes (TSEAL-00103 gap 5). The review also asked
# for LEN = 2^64 - 8 + 16; that value does not fit the 8-byte prefix, so
# 2^64 - 8 (8 + LEN wraps to 0) and 2^64 - 1 (wraps to 7) stand for it.
PADME_OVERFLOW_LENS = (
    ("2_64_minus_8", (1 << 64) - 8),
    ("2_64_minus_1", (1 << 64) - 1),
    ("2_63", 1 << 63),
    ("2_53_plus_1", (1 << 53) + 1),
)


def p384_x_flip_off_curve(enc: bytes) -> bytes:
    out = _flip(enc, v.MLKEM1024_CT_LEN + 10)
    assert not v._valid_p384_enc(out)
    return out


def p384_other_point(H: v.Identity):
    """An HPKE_ENC edit that swaps in the (valid) P-384 ephemeral of another
    encapsulation to H."""
    other = v._make_stanza(os.urandom(32), H.public_key, bytes(16), False)
    point = other[v.TAG_LEN + v.MLKEM1024_CT_LEN: v.TAG_LEN + v._PROFILES[2].nenc]

    def edit(enc: bytes) -> bytes:
        out = enc[: v.MLKEM1024_CT_LEN] + point
        assert v._valid_p384_enc(out) and out != enc
        return out
    return edit


# ---------------------------------------------------------------------------
# inspect.json
# ---------------------------------------------------------------------------


def inspect_record(name, desc, env, recipients) -> dict:
    i = v.inspect(env, recipients)
    return {"name": name, "op": "v2_inspect", "description": desc, "envelope_hex": env.hex(),
            "recipients": [pkspec(r) for r in recipients],
            "expected": {"ts_ms": i.ts_ms, "profile": i.profile, "flags": i.flags, "signed": i.signed,
                         "anonymous": i.anonymous, "padded": i.padded, "nrecip": i.nrecip,
                         "tags_hex": [t.hex() for t in i.tags], "ad_hex": i.ad.hex(),
                         "header_length": i.header_length, "payload_length": i.payload_length,
                         "matching_stanzas": [list(m) for m in i.matching_stanzas]}}


def gen_inspect(keys: Keys, shared: dict) -> list:
    pk = keys.pk
    recs = []
    small = v.seal(b"m", [pk("A")], b"", ts_ms=TS)
    recs.append(inspect_record("single_match", "one stanza, recipients [A]: stanza 0 matches", small, [pk("A")]))
    recs.append(inspect_record("single_no_match", "one stanza, recipients [B]: none", small, [pk("B")]))
    env3, _ = shared["multi3"]
    recs.append(inspect_record("multi_mixed", "three stanzas; recipients [B, D, H (profile 0x02)]", env3,
                               [pk("B"), pk("D"), keys.h.public_key]))
    enva, _ = shared["anon3"]
    recs.append(inspect_record("anonymous", "ANONYMOUS: zero tags, no matching reported", enva, [pk("A")]))
    envs, _ = shared["signed"]
    recs.append(inspect_record("signed", "SIGNED flag", envs, []))
    envp = v.seal(b"padded", [pk("A")], AD, pad=True, signer=keys.signers["S"], ts_ms=(1 << 48) - 1)
    recs.append(inspect_record("signed_padded_ts_max", "SIGNED | PADDED, TS = 2^48 - 1", envp, [pk("A")]))
    recs.append(inspect_record("profile2", "profile 0x02 envelope; recipients [H, A]", shared["profile2"],
                               [keys.h.public_key, pk("A")]))
    for name, desc, data in (
        ("short_fixed", "10 bytes", small[:10]),
        ("variant_04", "variant byte 0x04 (v1)", _set(small, 6, b"\x04")),
        ("profile_00", "profile 0x00", _set(small, 7, b"\x00")),
        ("reserved_flag", "reserved FLAGS bit 4", _flip(small, 9, 0x10)),
        ("ad_len_65537", "AD_LEN = 65 537", _set(small, 10, (65_537).to_bytes(4, "big"))),
        ("nrecip_0", "NRECIP = 0", _set(small, 14, b"\x00\x00")),
        ("nrecip_1025", "NRECIP = 1 025", _set(small, 14, (1025).to_bytes(2, "big"))),
        ("truncated_stanza", "truncated inside the stanza", small[:200]),
        ("anonymous_nonzero_tag", "ANONYMOUS with a non-zero tag", _flip(enva, 16 + 1620)),
    ):
        try:
            v.inspect(data)
            raise SystemExit(f"generator bug: inspect {name} succeeded")
        except v.InvalidFormat:
            pass
        recs.append({"name": f"fail_{name}", "op": "v2_inspect_should_fail", "description": desc,
                     "envelope_hex": data.hex(), "error_kind": "INVALID_FORMAT"})
    return recs


# ---------------------------------------------------------------------------
# rewrap.json
# ---------------------------------------------------------------------------


def gen_rewrap(keys: Keys, shared: dict) -> list:
    A, B, C, D = (keys.ids[k] for k in "ABCD")
    S = keys.signers["S"]
    pk = keys.pk
    recs = []

    def ok(name, desc, env, opener, new_ids, m, dropped=(), dropped_kind=None, **open_kw):
        new = v.rewrap(env, opener, [i.public_key for i in new_ids])
        ho, hn = v.inspect(env), v.inspect(new)
        assert env[ho.header_length:] == new[hn.header_length:] and env[:14] == new[:14]
        for i in new_ids:
            assert v.open_envelope(new, i, AD, **open_kw)[0] == m
        for i in dropped:
            assert open_ref(new, [i], AD)[0] == dropped_kind
        rec = {"name": name, "op": "v2_rewrap_then_open", "description": desc, "envelope_hex": env.hex(),
               "identities": [ident(opener)], "new_recipients": [ident(i) for i in new_ids],
               "expected_ad_hex": AD.hex()}
        if open_kw.get("trusted_signers"):
            rec["trusted_signers_hex"] = [p.to_bytes().hex() for p in open_kw["trusted_signers"]]
        if open_kw.get("recipient_kid"):
            rec["recipient_kid_hex"] = open_kw["recipient_kid"].hex()
        rec["dropped_identities"] = [ident(i) for i in dropped]
        if dropped:
            rec["dropped_error_kind"] = dropped_kind
        rec["expected"] = {**expected_plaintext(m), "nrecip": len(new_ids)}
        if open_kw.get("trusted_signers"):
            rec["expected"]["signer"] = "verified"
        recs.append(rec)

    m = msg(CHUNK + 99, "rewrap")
    env = v.seal(m, [pk("A"), pk("B")], AD, ts_ms=TS)
    ok("tagged_A_B_to_A_C", "A re-wraps [A, B] to [A, C]; B is dropped", env, A, [A, C], m, [B],
       "NO_MATCHING_RECIPIENT")
    ok("tagged_to_three", "A re-wraps [A, B] to [B, C, D]", env, A, [B, C, D], m, [A], "NO_MATCHING_RECIPIENT")
    enva = v.seal(m, [pk("A"), pk("B")], AD, anonymous=True, ts_ms=TS)
    ok("anonymous_A_B_to_C", "ANONYMOUS kept: B re-wraps [A, B] to [C]", enva, B, [C], m, [A], "DECRYPT_FAILED")
    envp = v.seal(m, [pk("A")], AD, pad=True, ts_ms=TS)
    ok("padded_A_to_D", "PADDED: A re-wraps [A] to [D]", envp, A, [D], m, [A], "NO_MATCHING_RECIPIENT")
    envs, ms = shared["signed"]
    ok("signed_to_C_with_recipient_kid", "SIGNED to A, B; A re-wraps to C; C opens with recipient_kid = kid(A)",
       envs, A, [C], ms, trusted_signers=[S.public_key], recipient_kid=keys.kid("A"))

    def bad(name, desc, env_, opener, new_pks, kind):
        try:
            v.rewrap(env_, opener, new_pks)
            raise SystemExit(f"generator bug: rewrap {name} succeeded")
        except v.SealV2Error as e:
            assert ERROR_KIND[type(e).__name__] == kind, (name, e)
        recs.append({"name": name, "op": "v2_rewrap_should_fail", "description": desc,
                     "envelope_hex": env_.hex(), "identities": [ident(opener)],
                     "new_recipients": [pkspec(p) for p in new_pks], "error_kind": kind})

    hl = v.inspect(env).header_length
    bad("fail_commitment_flipped", "payload commitment flipped: checked before re-wrapping",
        _flip(env, hl + 30), A, [pk("C")], "DECRYPT_FAILED")
    bad("fail_header_mac_flipped", "header MAC flipped", _flip(env, hl - len(AD) - 1), A, [pk("C")],
        "DECRYPT_FAILED")
    bad("fail_wrong_identity", "C holds no stanza", env, C, [pk("D")], "NO_MATCHING_RECIPIENT")
    bad("fail_new_recipient_other_profile", "new recipient of profile 0x02 under a profile 0x01 envelope",
        env, A, [keys.h.public_key], "BAD_KEY")
    bad("fail_duplicate_new_recipient", "the same new recipient twice", env, A, [pk("C"), pk("C")], "BAD_KEY")
    bad("fail_no_new_recipient", "empty new recipient list", env, A, [], "INVALID_FORMAT")
    enve, _ = shared["equivocating"]
    bad("fail_equivocating_sender", "equivocating envelope re-wrapped by B (header MAC)", enve, B, [pk("C")],
        "DECRYPT_FAILED")
    bad("fail_profile2_envelope", "profile 0x02 envelope, profile 0x01 identity", shared["profile2"], A,
        [pk("C")], "BAD_KEY")
    bad("fail_variant", "variant byte flipped", _flip(env, 6), A, [pk("C")], "INVALID_FORMAT")
    return recs


# ---------------------------------------------------------------------------
# seal.json
# ---------------------------------------------------------------------------


def gen_seal(keys: Keys) -> list:
    pk = keys.pk
    S = keys.signers["S"]
    recs = []

    def ok(name, desc, profile, recip_ids, recip_pks, m, ad=AD, ts=TS, pad=False, anonymous=False, signer=None):
        env = v.seal(m, recip_pks, ad, profile, ts_ms=ts, pad=pad, anonymous=anonymous, signer=signer)
        for i in recip_ids:
            pt, r = v.open_envelope(env, i, ad, trusted_signers=[S.public_key] if signer else None)
            assert pt == m
        rec = {"name": name, "op": "v2_seal_open", "description": desc, "profile": profile,
               "recipients": [pkspec(p) for p in recip_pks], "identities": [ident(i) for i in recip_ids],
               "message_hex": m.hex(), "ad_hex": ad.hex(), "ts_ms": ts, "pad": pad, "anonymous": anonymous}
        if signer is not None:
            rec["signer_seed_hex"] = signer.seed().hex()
        rec["expected"] = {"flags": v.inspect(env).flags, "nrecip": len(recip_pks),
                           "signer": "verified" if signer else "unsigned"}
        if not pad and signer is None:
            rec["expected"]["envelope_length"] = v.envelope_size(profile, len(recip_pks), len(ad), len(m))
        recs.append(rec)

    A, B, C = (keys.ids[k] for k in "ABC")
    ok("p1_single", "profile 0x01, one recipient", 1, [A], [pk("A")], msg(100, "s1"))
    ok("p1_empty", "profile 0x01, empty message and AD", 1, [A], [pk("A")], b"", ad=b"", ts=0)
    ok("p1_three", "profile 0x01, three recipients", 1, [A, B, C], [pk("A"), pk("B"), pk("C")],
       msg(CHUNK + 1, "s3"))
    ok("p1_anonymous", "profile 0x01, ANONYMOUS", 1, [A, B], [pk("A"), pk("B")], msg(10, "sa"), anonymous=True)
    ok("p1_padded", "profile 0x01, PADDED", 1, [A], [pk("A")], msg(1000, "sp"), pad=True)
    ok("p1_signed", "profile 0x01, SIGNED by S", 1, [A, B], [pk("A"), pk("B")], msg(500, "ss"), signer=S)
    ok("p1_all_flags", "profile 0x01, SIGNED | ANONYMOUS | PADDED", 1, [B], [pk("A"), pk("B")],
       msg(20_000, "sall"), pad=True, anonymous=True, signer=S)
    ok("p2_seal_only", "profile 0x02 (no identity to open with: structure only)", 2, [],
       [keys.h.public_key], msg(64, "p2"))
    # Profile 0x02 sealed and opened by H (fixed seed, TSEAL-00103); also the
    # profile 0x02 cases of tools/conformance/seal_v2_matrix.py.
    ok("p2_single_open", "profile 0x02, one recipient H, opened by H", 2, [keys.h], [keys.h.public_key],
       msg(CHUNK + 3, "p2 seal open"))
    ok("p2_all_flags", "profile 0x02, SIGNED | ANONYMOUS | PADDED, opened by H", 2, [keys.h], [keys.h.public_key],
       msg(700, "p2 all flags"), pad=True, anonymous=True, signer=S)

    def bad(name, desc, kind, profile=1, recipients=None, ad=AD, ts=TS, signer=None, kids=None, raw=None):
        rec = {"name": name, "op": "v2_seal_should_fail", "description": desc, "profile": profile}
        if raw is not None:
            rec["recipients"] = raw
        else:
            rec["recipients"] = [pkspec(p) for p in recipients]
        if len(ad) > INLINE_PT and not any(ad):
            rec["ad_zero_length"] = len(ad)        # an all-zero AD of this length
        else:
            rec["ad_hex"] = ad.hex()
        rec["ts_ms"] = ts
        if signer is not None:
            rec["signer_seed_hex"] = signer.seed().hex()
        if kids is not None:
            rec["signer_recipient_kids_hex"] = [k.hex() for k in kids]
        rec["error_kind"] = kind
        recs.append(rec)

    bad("unknown_profile_03", "profile 0x03", "INVALID_FORMAT", profile=3, recipients=[pk("A")])
    bad("no_recipients", "empty recipient list", "INVALID_FORMAT", recipients=[])
    bad("ad_65537", "AD of 65 537 bytes", "INVALID_FORMAT", recipients=[pk("A")], ad=bytes(65_537))
    bad("ts_2_48", "TS = 2^48", "INVALID_FORMAT", recipients=[pk("A")], ts=1 << 48)
    bad("duplicate_recipient", "the same recipient twice", "BAD_KEY", recipients=[pk("A"), pk("A")])
    bad("profile2_key_under_profile1", "profile 0x02 key under profile 0x01", "BAD_KEY",
        recipients=[keys.h.public_key])
    bad("profile1_key_under_profile2", "profile 0x01 key under profile 0x02", "BAD_KEY", profile=2,
        recipients=[pk("A")])
    bad("profile1_key_bytes_as_profile2", "1 568-byte key bytes declared as a profile 0x02 key", "BAD_KEY",
        profile=2, raw=[{"profile": 2, "public_key_hex": pk("A").to_bytes().hex()}])
    bad("signer_kids_empty", "signer with an empty recipient-kid list", "INVALID_FORMAT", recipients=[pk("A")],
        signer=S, kids=[])
    bad("signer_kids_without_signer", "recipient kids without a signer", "INVALID_FORMAT",
        recipients=[pk("A")], kids=[keys.kid("A")])
    bad("signer_kids_duplicate", "duplicate recipient kid", "INVALID_FORMAT", recipients=[pk("A")], signer=S,
        kids=[keys.kid("A"), keys.kid("A")])
    bad("signer_kid_wrong_length", "a 47-byte recipient kid", "INVALID_FORMAT", recipients=[pk("A")], signer=S,
        kids=[keys.kid("A")[:47]])
    # Self-check every failure record against the reference.
    for rec in recs:
        if rec["op"] != "v2_seal_should_fail":
            continue
        try:
            rs = [v.RecipientPublicKey.from_bytes(r["profile"], bytes.fromhex(r["public_key_hex"]))
                  for r in rec["recipients"]]
            sg = v.SignerKey.from_seed(bytes.fromhex(rec["signer_seed_hex"])) if "signer_seed_hex" in rec else None
            kids = ([bytes.fromhex(k) for k in rec["signer_recipient_kids_hex"]]
                    if "signer_recipient_kids_hex" in rec else None)
            ad_ = bytes(rec["ad_zero_length"]) if "ad_zero_length" in rec else bytes.fromhex(rec["ad_hex"])
            v.seal(b"m", rs, ad_, rec["profile"], ts_ms=rec["ts_ms"], signer=sg,
                   signer_recipient_kids=kids)
            raise SystemExit(f"generator bug: seal {rec['name']} succeeded")
        except v.SealV2Error as e:
            assert ERROR_KIND[type(e).__name__] == rec["error_kind"], (rec["name"], e)
    return recs


# ---------------------------------------------------------------------------
# keys.json, padme.json, upstream_hpke.json
# ---------------------------------------------------------------------------


def gen_keys(keys: Keys) -> list:
    recs = []
    for k in "AB":
        I = keys.ids[k]
        recs.append({"name": f"identity_from_seed_{k}", "op": "v2_identity_from_seed", "profile": 1,
                     "seed_hex": I.seed().hex(), "expected_public_key_hex": I.public_key.to_bytes().hex()})
    for k in "AB":
        p = keys.pk(k)
        recs.append({"name": f"key_id_profile1_{k}", "op": "v2_key_id", "key_kind": "recipient", "profile": 1,
                     "public_key_hex": p.to_bytes().hex(), "expected_hex": v.key_id(p).hex()})
    hp = keys.h.public_key
    recs.append({"name": "key_id_profile2_H", "op": "v2_key_id", "key_kind": "recipient", "profile": 2,
                 "public_key_hex": hp.to_bytes().hex(), "expected_hex": v.key_id(hp).hex()})
    for k, S in keys.signers.items():
        recs.append({"name": f"signer_from_seed_{k}", "op": "v2_signer_from_seed",
                     "seed_hex": S.seed().hex(), "expected_public_key_hex": S.public_key.to_bytes().hex(),
                     "expected_key_id_hex": v.key_id(S.public_key).hex()})
        recs.append({"name": f"key_id_signer_{k}", "op": "v2_key_id", "key_kind": "signer",
                     "public_key_hex": S.public_key.to_bytes().hex(), "expected_hex": v.key_id(S.public_key).hex()})
    for name, desc, seed in (
        ("identity_expanded_3168", "a 3 168-byte expanded ML-KEM-1024 key is not a seed", bytes(3168)),
        ("identity_seed_63", "63-byte seed", bytes(63)),
        ("identity_seed_65", "65-byte seed", bytes(65)),
    ):
        recs.append({"name": name, "op": "v2_identity_should_fail", "description": desc, "profile": 1,
                     "seed_hex": seed.hex(), "error_kind": "BAD_KEY"})
    pa = keys.pk("A").to_bytes()
    hb = hp.to_bytes()
    for name, desc, prof, data in (
        ("recipient_p1_short", "profile 0x01 key, 1 567 bytes", 1, pa[:-1]),
        ("recipient_p1_long", "profile 0x01 key, 1 569 bytes", 1, pa + b"\x00"),
        ("recipient_p2_short", "profile 0x02 key, 1 664 bytes", 2, hb[:-1]),
        ("recipient_p2_off_curve", "profile 0x02 key, P-384 point off the curve", 2, hb[:-1] + bytes([hb[-1] ^ 1])),
        ("recipient_p2_compressed", "profile 0x02 key, compressed point tag", 2, hb[:1568] + b"\x02" + hb[1569:]),
        ("recipient_p2_identity_point", "profile 0x02 key, P-384 point all zero", 2, hb[:1568] + bytes(97)),
    ):
        try:
            v.RecipientPublicKey.from_bytes(prof, data)
            raise SystemExit(f"generator bug: {name} imported")
        except v.BadKey:
            pass
        recs.append({"name": name, "op": "v2_recipient_key_should_fail", "description": desc, "profile": prof,
                     "public_key_hex": data.hex(), "error_kind": "BAD_KEY"})
    for name, prof in (("recipient_unknown_profile_03", 3),):
        recs.append({"name": name, "op": "v2_recipient_key_should_fail", "description": "profile 0x03",
                     "profile": prof, "public_key_hex": pa.hex(), "error_kind": "INVALID_FORMAT"})
    return recs


def gen_padme() -> list:
    recs = []
    for L in (0, 1, 2, 3, 4, 5, 9, 100, 1000, 1025, CHUNK, 65_537, 1 << 20, (1 << 32) + 1, (1 << 40) + 123,
              (1 << 52) + 7):
        recs.append({"name": f"padme_{L}", "op": "v2_padme", "length": L, "expected": v.padme(L)})
    return recs


def _upstream_rows(fname: str) -> list:
    return [ln.split() for ln in (UPSTREAM / fname).read_text(encoding="ascii").splitlines()
            if ln and not ln.startswith("#")]


def gen_upstream_hpke() -> list:
    recs = []
    src = f"{WYCHEPROOF}:testvectors_v1/hpke_mlkem1024_encap_test.json"
    for tc, result, flags, pkhex, *_ in _upstream_rows("wycheproof-hpke-mlkem1024-encap.txt"):
        data = bytes.fromhex(pkhex) if pkhex != "-" else b""
        base = {"name": f"wycheproof_hpke_encap_tc{tc}", "source": src, "tc_id": int(tc), "flags": flags,
                "profile": 1, "public_key_hex": data.hex()}
        if result == "valid":
            p = v.RecipientPublicKey.from_bytes(1, data)
            recs.append({**base, "op": "v2_recipient_key", "expected_key_id_hex": v.key_id(p).hex()})
        else:
            try:
                v.RecipientPublicKey.from_bytes(1, data)
                raise SystemExit(f"generator bug: invalid Wycheproof key tc{tc} imported")
            except v.BadKey:
                pass
            recs.append({**base, "op": "v2_recipient_key_should_fail", "error_kind": "BAD_KEY"})
    # draft-ietf-hpke-pq-05, KEM 0x0051 MLKEM1024-P384 (TSEAL-00113): the
    # vector's 32-byte seed skRm must import to pkRm, and pkRm must import as
    # a profile 0x02 recipient key. Expected values come from the Python
    # reference and must equal the upstream ones. The encapsulation, combiner
    # and key-schedule fields need fixed randomness or raw HPKE access, which
    # no runner has (TSEAL-00063); the Python, Go and Rust unit tests check
    # them from the same data file.
    key = next(r for r in _upstream_rows("hpke-pq-mlkem1024-p384.txt") if r[0] == "key")
    sk_rm, pk_rm = bytes.fromhex(key[2]), bytes.fromhex(key[3])
    ident = v.Identity.from_seed(v.PROFILE_MLKEM1024_P384, sk_rm)
    if ident.public_key.to_bytes() != pk_rm:
        raise SystemExit("Python reference disagrees with draft-ietf-hpke-pq-05: skRm does not derive pkRm")
    src = f"{HPKE_PQ}:test-vectors.json (mode 0, KEM 0x0051, KDF 0x0002, AEAD 0x0002)"
    recs.append({"name": "hpke_pq_05_mlkem1024_p384_identity_from_seed", "source": src,
                 "op": "v2_identity_from_seed", "profile": 2, "seed_hex": sk_rm.hex(),
                 "expected_public_key_hex": ident.public_key.to_bytes().hex()})
    p = v.RecipientPublicKey.from_bytes(v.PROFILE_MLKEM1024_P384, pk_rm)
    recs.append({"name": "hpke_pq_05_mlkem1024_p384_recipient_key", "source": src,
                 "op": "v2_recipient_key", "profile": 2, "public_key_hex": pk_rm.hex(),
                 "expected_key_id_hex": v.key_id(p).hex()})
    return recs


# ---------------------------------------------------------------------------
# unit/seal_kat.json (private seams; not harness input)
# ---------------------------------------------------------------------------


class _Seams:
    """Swap the module-private randomness of ostrakon_seal_v2 for recorded
    values (generator and unit suite only)."""

    def __init__(self, file_key: bytes, salt: bytes, order, stanzas=None, signature=None) -> None:
        self.file_key, self.salt, self.order = file_key, salt, list(order)
        self.stanzas, self.signature = stanzas, signature
        self.made: list = []
        self.sigs: list = []

    def __enter__(self):
        self.saved = (v._random_file_key, v._random_salt, v._shuffle, v._make_stanza, v.SignerKey._sign)
        v._random_file_key = lambda: self.file_key
        v._random_salt = lambda: self.salt
        order = self.order

        def shuffle(lst):
            lst[:] = [lst[i] for i in order]
        v._shuffle = shuffle
        real_make, real_sign = self.saved[3], self.saved[4]
        if self.stanzas is None:
            def make(fk, r, fixed, anon):
                s = real_make(fk, r, fixed, anon)
                self.made.append(s)
                return s
        else:
            it = iter(self.stanzas)

            def make(fk, r, fixed, anon):
                return next(it)
        v._make_stanza = make
        if self.signature is None:
            def sign(sk, m):
                s = real_sign(sk, m)
                self.sigs.append(s)
                return s
        else:
            def sign(sk, m):
                return self.signature
        v.SignerKey._sign = sign
        return self

    def __exit__(self, *exc):
        v._random_file_key, v._random_salt, v._shuffle, v._make_stanza, v.SignerKey._sign = self.saved


class PatternSource(io.RawIOBase):
    """Deterministic message: byte i is i mod 251. Constant memory."""

    _BLOCK = bytes(i % 251 for i in range(251 * 4096))

    def __init__(self, size: int) -> None:
        self.left, self.pos = size, 0

    def readable(self):
        return True

    def readinto(self, b):
        n = min(len(b), self.left)
        off, done = self.pos % 251, 0
        while done < n:
            k = min(n - done, len(self._BLOCK) - off)
            b[done: done + k] = self._BLOCK[off: off + k]
            done += k
            off = 0
        self.left -= n
        self.pos += n
        return n


class HashSink(io.RawIOBase):
    def __init__(self) -> None:
        self.h, self.n = hashlib.sha512(), 0

    def writable(self):
        return True

    def write(self, b):
        self.h.update(b)
        self.n += len(b)
        return len(b)


def synthetic_round_trip(rec: dict, identity: v.Identity, seams: _Seams):
    """Seal the synthetic message through the seams into a pipe and open it
    on the other end, hashing the envelope and the opened message. Constant
    memory. Returns (envelope sha512, envelope length, message sha512,
    message length)."""
    r_fd, w_fd = os.pipe()
    env_hash = HashSink()
    err: list = []

    class Tee(io.RawIOBase):
        def __init__(self, f):
            self.f = f

        def writable(self):
            return True

        def write(self, b):
            env_hash.write(b)
            self.f.write(b)
            return len(b)

    def writer():
        try:
            with os.fdopen(w_fd, "wb", buffering=1 << 20) as w, seams:
                v.seal_stream(PatternSource(rec["message_length"]), Tee(w),
                              [identity.public_key], bytes.fromhex(rec["ad_hex"]), rec["profile"],
                              length=rec["message_length"], ts_ms=rec["ts_ms"])
        except BaseException as e:  # pragma: no cover - surfaced below
            err.append(e)

    t = threading.Thread(target=writer)
    t.start()
    out = HashSink()
    with os.fdopen(r_fd, "rb", buffering=1 << 20) as r:
        res = v.open_stream(r, out, identity, bytes.fromhex(rec["ad_hex"]))
    t.join()
    if err:
        raise err[0]
    return env_hash.h.hexdigest(), env_hash.n, out.h.hexdigest(), res.message_length


def gen_seal_kat(keys: Keys, slow: bool, old: dict) -> list:
    A, B, C = (keys.ids[k] for k in "ABC")
    S = keys.signers["S"]
    recs = []

    def kat(name, desc, recip, m, ad=AD, ts=TS, pad=False, anonymous=False, signer=None, order=None):
        fk, salt = _seed(f"kat file key {name}", 32), _seed(f"kat salt {name}", 24)
        order = list(range(len(recip))) if order is None else order
        with _Seams(fk, salt, order) as sm:
            env = v.seal(m, [i.public_key for i in recip], ad, ts_ms=ts, pad=pad, anonymous=anonymous,
                         signer=signer)
        for i in recip:
            assert v.open_envelope(env, i, ad)[0] == m
        rec = {"name": name, "op": "v2_seal_kat", "description": desc, "profile": 1, "ts_ms": ts,
               "ad_hex": ad.hex(), "pad": pad, "anonymous": anonymous,
               "recipients": [ident(i) for i in recip], "order": order, "file_key_hex": fk.hex(),
               "salt_hex": salt.hex(), "stanzas_hex": [s.hex() for s in sm.made]}
        if signer is not None:
            rec["signer_seed_hex"] = signer.seed().hex()
            rec["signature_hex"] = sm.sigs[0].hex()
        rec["message_hex"] = m.hex()
        rec["expected_envelope_hex"] = env.hex()
        recs.append(rec)

    kat("single", "one recipient", [A], msg(100, "k1"))
    kat("empty", "empty message, empty AD, TS = 0", [A], b"", ad=b"", ts=0)
    kat("two_recipients_reordered", "recipients [A, B] written as [B, A]", [A, B], msg(CHUNK + 5, "k2"),
        order=[1, 0])
    kat("anonymous", "ANONYMOUS, three recipients", [A, B, C], msg(33, "k3"), anonymous=True)
    kat("padded", "PADDED", [A], msg(1000, "k4"), pad=True)
    kat("signed_padded", "SIGNED by S and PADDED", [A, B], msg(CHUNK + 5, "k5"), pad=True, signer=S)

    name = "synthetic_4gib_plus_17"
    prev = old.get(name)
    if prev is not None and not slow:
        recs.append(prev)         # keep: recomputing its hashes takes minutes
        return recs
    fk, salt = _seed(f"kat file key {name}", 32), _seed(f"kat salt {name}", 24)
    rec = {"name": name, "op": "v2_seal_kat", "description":
           "synthetic stream of 2^32 + 17 bytes (byte i = i mod 251), above the v1 4 GiB cap; the envelope "
           "is pinned by length and SHA-512. Replayed only with OSTRAKON_SEAL_V2_SLOW=1.",
           "profile": 1, "ts_ms": TS, "ad_hex": AD.hex(), "pad": False, "anonymous": False,
           "recipients": [ident(A)], "order": [0], "file_key_hex": fk.hex(), "salt_hex": salt.hex(),
           "message_generator": "i mod 251", "message_length": SYNTH_LEN}
    if slow:
        with _Seams(fk, salt, [0]) as sm:
            v._make_stanza(fk, A.public_key, v._fixed(TS, 1, 0, len(AD), 1), False)
        stanza = sm.made[0]
        seams = _Seams(fk, salt, [0], stanzas=[stanza])
        eh, en, mh, mn = synthetic_round_trip(rec, A, seams)
        assert mn == SYNTH_LEN and en == v.envelope_size(1, 1, len(AD), SYNTH_LEN)
        rec.update({"stanzas_hex": [stanza.hex()], "expected_message_sha512": mh,
                    "expected_envelope_length": en, "expected_envelope_sha512": eh})
        recs.append(rec)
    else:
        print(f"note: {name} needs --slow to (re)compute; not written", file=sys.stderr)
    return recs


# ---------------------------------------------------------------------------
# epoch.json (SPEC-v2.md 13; TSEAL-00078, remediation V2.8)
# ---------------------------------------------------------------------------

EPOCH_NB = TS // 1000                       # NOT_BEFORE of the vector bundles
EPOCH_NOW = EPOCH_NB + 3600                 # a time inside every valid window


class _epoch_clock:
    """Swap the module-private seal-time clock `v._epoch_now_unix` (TSEAL-00102)
    while sealing to the vector bundles, whose windows lie in the past."""

    def __init__(self, now: int) -> None:
        self._now = now

    def __enter__(self):
        self._saved = v._epoch_now_unix
        v._epoch_now_unix = lambda: self._now
        return self

    def __exit__(self, *exc):
        v._epoch_now_unix = self._saved


def gen_epoch(keys: Keys) -> list:
    """Epoch bundles: verification (the sender's gate before sealing), the
    epoch identity (seed bound to its verified bundle, recipient kid derived
    from the bundle), opening and re-wrapping to an archive key. Expired and
    wrong-identity bundles are BAD_KEY. Epoch seeds here are fixed labels
    for reproducible key material; the public issue_epoch_key draws them
    from the OS CSPRNG (issue I1)."""
    I = v.SignerKey.from_seed(_seed("epoch identity I", 32))
    J = v.SignerKey.from_seed(_seed("epoch identity J", 32))
    S = keys.signers["S"]
    A = keys.ids["A"]
    kidI = v.key_id(I.public_key)
    e1 = v.Identity.from_seed(1, _seed("epoch E1", 64))
    e2 = v.Identity.from_seed(1, _seed("epoch E2", 64))
    day = 86_400
    b1 = v._sign_epoch_bundle(I, e1.public_key, EPOCH_NB, EPOCH_NB + 8 * day, 5)
    b2 = v._sign_epoch_bundle(I, keys.h.public_key, EPOCH_NB, EPOCH_NB + 7 * day, 6)   # profile 0x02
    b_long = v._sign_epoch_bundle(I, e1.public_key, EPOCH_NB, EPOCH_NB + 8 * day + 1, 7)
    b_j = v._sign_epoch_bundle(J, e2.public_key, EPOCH_NB, EPOCH_NB + day, 1)
    raw1 = b1.to_bytes()
    pin_i = [I.public_key.to_bytes().hex()]
    recs = []

    def epoch_obj(bundle: bytes, pinned, now=None, **extra) -> dict:
        o = {"bundle_hex": bundle.hex(), "pinned_hex": list(pinned)}
        if now is not None:
            o["now"] = now
        o.update(extra)
        return o

    def pins(hexes):
        return [v.SignerPublicKey.from_bytes(bytes.fromhex(p)) for p in hexes]

    # v2_epoch_recipient: bundles a sender accepts.
    for name, desc, b, prof, now in (
        ("recipient_p1", "profile 0x01 bundle, 8-day lifetime, inside the window", b1, 1, EPOCH_NOW),
        ("recipient_p1_at_not_before", "now = NOT_BEFORE (inclusive)", b1, 1, EPOCH_NB),
        ("recipient_p1_last_second", "now = NOT_AFTER - 1", b1, 1, b1.not_after - 1),
        ("recipient_p2", "profile 0x02 bundle (MLKEM1024-P384 epoch key), 7-day lifetime", b2, 2, EPOCH_NOW),
    ):
        r = v.epoch_recipient(b.to_bytes(), pins(pin_i), prof, now=now)
        recs.append({"name": name, "op": "v2_epoch_recipient", "description": desc, "profile": prof,
                     "epoch": epoch_obj(b.to_bytes(), pin_i, now),
                     "expected": {"identity_kid_hex": kidI.hex(), "not_before": b.not_before,
                                  "not_after": b.not_after, "seq": b.seq,
                                  "epoch_public_key_hex": b.epoch_public_key_bytes.hex(),
                                  "epoch_key_id_hex": v.key_id(r).hex()}})
    recs.append({"name": "recipient_p1_seq_floor_equal", "op": "v2_epoch_recipient",
                 "description": "SEQ equal to the sender's floor is accepted", "profile": 1,
                 "epoch": epoch_obj(raw1, pin_i, EPOCH_NOW, min_seq=5),
                 "expected": {"identity_kid_hex": kidI.hex(), "seq": 5}})

    # Previous bundle (SPEC-v2.md 13 "Rollback (SEQ)", TSEAL-00102): the
    # sender passes the last bundle it accepted for this (identity, profile).
    b_seq4 = v._sign_epoch_bundle(I, e2.public_key, EPOCH_NB - day, EPOCH_NB + 6 * day, 4)
    b_seq5_other = v._sign_epoch_bundle(I, e2.public_key, EPOCH_NB, EPOCH_NB + 7 * day, 5)
    b_seq6 = v._sign_epoch_bundle(I, e2.public_key, EPOCH_NB, EPOCH_NB + 7 * day, 6)
    # The same signed part signed again: ML-DSA-87 signing is hedged, so the
    # BSIG differs (an honest re-signature). The bytes change on every
    # regeneration; --check compares record names and runner outcomes only.
    b1_resigned = v._sign_epoch_bundle(I, e1.public_key, b1.not_before, b1.not_after, b1.seq)
    if b1_resigned.signed_part() != b1.signed_part() or b1_resigned.signature == b1.signature:
        raise SystemExit("generator bug: re-signed bundle must keep the signed part and change BSIG")
    for name, desc, prev in (
        ("recipient_p1_previous_same_bytes", "previous bundle = the same bytes (equal SEQ, identical): accepted",
         raw1),
        ("recipient_p1_previous_same_signed_part_other_bsig", "previous bundle has the same signed part "
         "(equal SEQ) under a different BSIG (hedged re-signature): accepted", b1_resigned.to_bytes()),
        ("recipient_p1_previous_lower_seq", "previous bundle has SEQ 4, the new one SEQ 5: accepted",
         b_seq4.to_bytes()),
    ):
        v.epoch_recipient(raw1, I.public_key, 1, now=EPOCH_NOW, previous=prev)
        recs.append({"name": name, "op": "v2_epoch_recipient", "description": desc, "profile": 1,
                     "epoch": epoch_obj(raw1, pin_i, EPOCH_NOW, previous_bundle_hex=prev.hex()),
                     "expected": {"identity_kid_hex": kidI.hex(), "seq": 5}})
    for name, desc, prev, kind in (
        ("previous_equal_seq_different_bytes", "previous bundle has the same SEQ 5 but a different "
         "signed part (other key and window; equivocation): BAD_KEY", b_seq5_other.to_bytes(), "BAD_KEY"),
        ("previous_higher_seq", "previous bundle has SEQ 6, the new one SEQ 5 (rollback): BAD_KEY",
         b_seq6.to_bytes(), "BAD_KEY"),
        ("previous_other_identity", "previous bundle is J's, the new one I's (caller error): INVALID_FORMAT",
         b_j.to_bytes(), "INVALID_FORMAT"),
        ("previous_unparsable", "previous bundle truncated by one byte: BAD_KEY", raw1[:-1], "BAD_KEY"),
    ):
        try:
            v.epoch_recipient(raw1, I.public_key, 1, now=EPOCH_NOW, previous=prev)
            raise SystemExit(f"generator bug: epoch {name} accepted")
        except v.SealV2Error as e:
            if ERROR_KIND[type(e).__name__] != kind:
                raise SystemExit(f"generator bug: epoch {name}: {type(e).__name__}") from None
        recs.append({"name": name, "op": "v2_epoch_recipient_should_fail", "description": desc, "profile": 1,
                     "epoch": epoch_obj(raw1, pin_i, EPOCH_NOW, previous_bundle_hex=prev.hex()),
                     "error_kind": kind})

    # v2_epoch_recipient_should_fail: every failure is BAD_KEY (section 13).
    claimed = raw1[:2] + v.key_id(J.public_key) + raw1[50:]
    both = pin_i + [J.public_key.to_bytes().hex()]
    for name, desc, bundle, prof, pinned, now, extra in (
        ("expired_at_not_after", "expired: now = NOT_AFTER (exclusive bound)", raw1, 1, pin_i, b1.not_after, {}),
        ("expired_one_year", "expired: now = NOT_AFTER + 365 days", raw1, 1, pin_i,
         b1.not_after + 365 * day, {}),
        ("not_yet_valid", "now = NOT_BEFORE - 1", raw1, 1, pin_i, EPOCH_NB - 1, {}),
        ("wrong_identity_pinned", "wrong identity: bundle by I, only J pinned", raw1, 1,
         [J.public_key.to_bytes().hex()], EPOCH_NOW, {}),
        ("wrong_identity_kid_claimed", "wrong identity: IDENTITY_KID claims J, signature by I, both pinned",
         claimed, 1, both, EPOCH_NOW, {}),
        ("wrong_identity_other_bundle", "wrong identity: a valid bundle of J, only I pinned", b_j.to_bytes(), 1,
         pin_i, EPOCH_NOW, {}),
        ("no_pinned_identity", "no pinned identity key", raw1, 1, [], EPOCH_NOW, {}),
        ("signature_flipped", "last BSIG byte flipped", _flip(raw1, len(raw1) - 1), 1, pin_i, EPOCH_NOW, {}),
        ("not_after_extended", "NOT_AFTER low bit flipped (lifetime extended, signature breaks)",
         _flip(raw1, 2 + 48 + 8 + 7), 1, pin_i, EPOCH_NOW, {}),
        ("epoch_key_swapped", "EPOCH_PK replaced by another valid key, signature kept",
         raw1[:74] + e2.public_key.to_bytes() + raw1[74 + 1568:], 1, pin_i, EPOCH_NOW, {}),
        ("version_02", "BVER = 0x02", b"\x02" + raw1[1:], 1, pin_i, EPOCH_NOW, {}),
        ("profile_mismatch", "profile 0x01 bundle for a profile 0x02 envelope", raw1, 2, pin_i, EPOCH_NOW, {}),
        ("unknown_profile_03", "PROFILE = 0x03 in the bundle", raw1[:1] + b"\x03" + raw1[2:], 1, pin_i,
         EPOCH_NOW, {}),
        ("lifetime_over_default", "NOT_AFTER - NOT_BEFORE = 8 days + 1 s (default maximum 8 days)",
         b_long.to_bytes(), 1, pin_i, EPOCH_NOW, {}),
        ("lifetime_over_policy", "8-day bundle, sender maximum 1 day", raw1, 1, pin_i, EPOCH_NOW,
         {"max_lifetime": day}),
        ("seq_rollback", "SEQ 5 below the sender's floor 6", raw1, 1, pin_i, EPOCH_NOW, {"min_seq": 6}),
        ("truncated", "last byte missing", raw1[:-1], 1, pin_i, EPOCH_NOW, {}),
        ("trailing_byte", "one extra byte", raw1 + b"\x00", 1, pin_i, EPOCH_NOW, {}),
    ):
        try:
            v.epoch_recipient(bundle, pins(pinned), prof, now=now, **extra)
            raise SystemExit(f"generator bug: epoch {name} accepted")
        except v.BadKey:
            pass
        recs.append({"name": name, "op": "v2_epoch_recipient_should_fail", "description": desc, "profile": prof,
                     "epoch": epoch_obj(bundle, pinned, now, **extra), "error_kind": "BAD_KEY"})

    # v2_epoch_identity_should_fail: the seed must derive EPOCH_PK of a bundle
    # that verifies under a pinned key.
    for name, desc, seed, bundle, pinned in (
        ("identity_seed_of_other_epoch", "seed of E2 with E1's bundle", e2.seed(), raw1, pin_i),
        ("identity_wrong_pinned", "E1's bundle with only J pinned", e1.seed(), raw1,
         [J.public_key.to_bytes().hex()]),
        ("identity_bad_signature", "E1's bundle with a flipped signature byte", e1.seed(),
         _flip(raw1, len(raw1) - 5), pin_i),
    ):
        try:
            v.Identity.from_epoch_seed(seed, bundle, pins(pinned))
            raise SystemExit(f"generator bug: {name} imported")
        except v.BadKey:
            pass
        recs.append({"name": name, "op": "v2_epoch_identity_should_fail", "description": desc, "profile": 1,
                     "epoch": epoch_obj(bundle, pinned, seed_hex=seed.hex()), "error_kind": "BAD_KEY"})

    # v2_epoch_open: envelopes sealed to E1 through epoch_recipient; the
    # epoch identity's recipient kid is I's kid, derived from the bundle.
    ep1 = v.epoch_recipient(raw1, I.public_key, 1, now=EPOCH_NOW)
    trusted = [S.public_key.to_bytes().hex()]

    def epoch_open(name, desc, env, op="v2_epoch_open", kind=None, **kw):
        ident_ = v.Identity.from_epoch_seed(e1.seed(), raw1, I.public_key)
        okw = {}
        if kw.get("trusted"):
            okw["trusted_signers"] = [S.public_key]
        if "recipient_kid" in kw:
            okw["recipient_kid"] = kw["recipient_kid"]
        outcome, pt, r = open_ref(env, [ident_], AD, **okw)
        rec = {"name": name, "op": op, "description": desc, "profile": 1, "envelope_hex": env.hex(),
               "epoch": epoch_obj(raw1, pin_i, seed_hex=e1.seed().hex()), "expected_ad_hex": AD.hex()}
        if kw.get("trusted"):
            rec["trusted_signers_hex"] = trusted
        if "recipient_kid" in kw:
            rec["recipient_kid_hex"] = kw["recipient_kid"].hex()
        if kind is None:
            assert outcome == "OK", (name, outcome)
            rec["expected"] = {**expected_plaintext(pt), "recipient_kid_hex": r.recipient_kid.hex(),
                               "signer": r.signer, "message_length": r.message_length}
        else:
            assert outcome == kind, (name, outcome)
            rec["error_kind"] = kind
        recs.append(rec)
        return rec

    m = msg(300, "epoch")
    # The bundle window lies in the past, and sealing re-checks it against
    # the real clock (SPEC-v2.md 10 step 1); the generator alone moves that
    # clock into the window through the module-private seam.
    with _epoch_clock(EPOCH_NOW):
        env_signed = v.seal(m, [ep1], AD, ts_ms=TS, signer=S)
        env_plain = v.seal(m, [ep1, A.public_key], AD, ts_ms=TS)
        env_epoch_kid = v.seal(m, [ep1], AD, ts_ms=TS, signer=S,
                               signer_recipient_kids=[v.key_id(e1.public_key)])
    epoch_open("open_unsigned", "unsigned, epoch key plus a static recipient", env_plain)
    epoch_open("open_signed_lists_identity_kid",
               "signed by S; the trailer lists I's kid (default for an epoch recipient)", env_signed, trusted=True)
    epoch_open("open_signed_lists_epoch_key_kid",
               "signed by S listing only the epoch key's own kid: the epoch path's kid is I's, so SIGNER_ERROR",
               env_epoch_kid, op="v2_epoch_open_should_fail", kind="SIGNER_ERROR", trusted=True)
    epoch_open("open_supplied_kid_refused",
               "a supplied recipient kid is refused on the epoch path (derived, never supplied)", env_signed,
               op="v2_epoch_open_should_fail", kind="INVALID_FORMAT", trusted=True, recipient_kid=kidI)

    # v2_epoch_rewrap_then_open: re-wrap on receipt to the archive key A; the
    # archive copy opens with A and the archived recipient kid (I's).
    e1i = v.Identity.from_epoch_seed(e1.seed(), raw1, I.public_key)
    arch = v.rewrap(env_signed, e1i, [A.public_key])
    pt, r = v.open_envelope(arch, A, AD, trusted_signers=[S.public_key], recipient_kid=e1i.recipient_kid)
    assert pt == m and r.signer == "verified"
    recs.append({"name": "rewrap_to_archive", "op": "v2_epoch_rewrap_then_open",
                 "description": "re-wrap the signed envelope from E1 to archive key A; open with A and the "
                                "archived recipient kid (I's); without it the signed open is SIGNER_ERROR",
                 "profile": 1, "envelope_hex": env_signed.hex(),
                 "epoch": epoch_obj(raw1, pin_i, seed_hex=e1.seed().hex(), archive=ident(A)),
                 "expected_ad_hex": AD.hex(), "trusted_signers_hex": trusted,
                 "expected": {**expected_plaintext(m), "archive_recipient_kid_hex": kidI.hex(),
                              "signer": "verified", "without_record_error_kind": "SIGNER_ERROR"}})
    return recs


# ---------------------------------------------------------------------------
# range.json (random-access opening, SPEC-v2.md 11; TSEAL-00099)
# ---------------------------------------------------------------------------


def _range_reads(m: bytes, spans) -> list:
    """Expected reads of message `m`; a span past the end is clamped."""
    out = []
    for off, ln in spans:
        out.append({"offset": off, "length": ln, **expected_plaintext(m[off: off + ln])})
    return out


def gen_range(keys: Keys) -> list:
    A, B = keys.ids["A"], keys.ids["B"]
    S = keys.signers["S"]
    pk, kid = keys.pk, keys.kid
    recs = []

    def ok(name, desc, env, m, opener, spans):
        r = v.open_random_access(env, [opener], AD)
        reads = _range_reads(m, spans)
        for rd in reads:
            got = r.read_at(rd["offset"], rd["length"])
            assert got == m[rd["offset"]: rd["offset"] + rd["length"]], (name, rd["offset"])
        recs.append({"name": name, "op": "v2_open_range", "description": desc, "envelope_hex": env.hex(),
                     "identities": [ident(opener)], "expected_ad_hex": AD.hex(), "range": {"reads": reads},
                     "expected": {"message_length": r.message_length, "signed": r.signed, "profile": r.profile,
                                  "flags": r.flags, "nrecip": r.nrecip,
                                  "recipient_kid_hex": r.recipient_kid.hex()}})

    def bad(name, desc, env, kind, opener=A, ad=AD, m=None, spans=(), fail_read=None, use_segments=True):
        openers = opener if isinstance(opener, list) else [opener]
        rec = {"name": name, "op": "v2_open_range_should_fail", "description": desc, "envelope_hex": env.hex(),
               "identities": [ident(o) for o in openers], "expected_ad_hex": ad.hex(), "error_kind": kind}
        if fail_read is None:
            try:
                v.open_random_access(env, openers, ad)
                raise SystemExit(f"generator bug: {name} opens")
            except v.SealV2Error as e:
                assert ERROR_KIND[type(e).__name__] == kind, (name, type(e).__name__)
        else:
            r = v.open_random_access(env, openers, ad)
            reads = _range_reads(m, spans)
            for rd in reads:
                assert r.read_at(rd["offset"], rd["length"]) == m[rd["offset"]: rd["offset"] + rd["length"]]
            try:
                r.read_at(*fail_read)
                raise SystemExit(f"generator bug: {name} read succeeds")
            except v.SealV2Error as e:
                assert ERROR_KIND[type(e).__name__] == kind, (name, type(e).__name__)
            rec["range"] = {"reads": reads, "fail_read": {"offset": fail_read[0], "length": fail_read[1]}}
        segs = segments(env, {"unsigned_4_chunks": env_big}) if use_segments and len(env) > 2 * E else None
        if segs is not None:
            del rec["envelope_hex"]
            rec = {k: rec[k] for k in ("name", "op", "description")} | {"envelope_segments": segs} | rec
        recs.append(rec)

    big = msg(3 * CHUNK + 100, "range big")
    env_big = v.seal(big, [pk("A")], AD, ts_ms=TS)
    spans_big = [(0, 0), (0, 7), (CHUNK - 3, 6), (2 * CHUNK + 50, 100), (len(big) - 10, 50), (len(big) + 1, 5),
                 (CHUNK, CHUNK)]
    ok("unsigned_4_chunks", "3 x 16 KiB + 100-byte message: reads inside, across and past chunk boundaries",
       env_big, big, A, spans_big)
    ok("empty_message", "empty message: length 0, every read empty",
       v.seal(b"", [pk("A")], AD, ts_ms=TS), b"", A, [(0, 0), (0, 10), (5, 1)])
    m = msg(CHUNK + 50, "range padded")
    ok("padded", "FLAGS.PADDED: message located after the 8-byte prefix, padding excluded",
       v.seal(m, [pk("A")], AD, ts_ms=TS, pad=True), m, A, [(0, 9), (CHUNK - 8, 16), (len(m) - 4, 10)])
    m = msg(CHUNK + 77, "range signed")
    env_signed = v.seal(m, [pk("A")], AD, ts_ms=TS, signer=S)
    ok("signed", "FLAGS.SIGNED: trailer excluded from the message, signed = true, no signer reported",
       env_signed, m, A, [(0, 5), (len(m) - 3, 100)])
    ok("signed_padded", "SIGNED and PADDED: trailer found through the length prefix",
       v.seal(m, [pk("A")], AD, ts_ms=TS, signer=S, pad=True), m, A, [(0, 5), (len(m) - 3, 100)])
    ok("signed_not_listed", "signed for B only, opened by A: random access cannot detect forwarding "
       "(SPEC-v2.md 11) and still reads; a full open is SIGNER_ERROR",
       signed_raw(keys, m, [kid("B")], [pk("A")]), m, A, [(0, 5)])
    m = msg(500, "range anon")
    ok("anonymous_second_recipient", "ANONYMOUS, two recipients, opened by B",
       v.seal(m, [pk("A"), pk("B")], AD, ts_ms=TS, anonymous=True), m, B, [(10, 20)])

    hl = v.inspect(env_big).header_length
    pay = hl + v.SALT_LEN + v.COMMITMENT_LEN
    bad("truncated_one_byte", "final chunk one byte short", env_big[:-1], "DECRYPT_FAILED")
    bad("cut_at_chunk_boundary", "payload cut after chunk 2: a full chunk cannot be the final one",
        env_big[:pay + 3 * E], "DECRYPT_FAILED")
    bad("cut_inside_final_tag", "15 bytes after the last full chunk", env_big[:pay + 3 * E + 15], "DECRYPT_FAILED")
    bad("no_chunks", "header, salt and commitment only", env_big[:pay], "DECRYPT_FAILED")
    bad("extended_one_byte", "one byte appended", env_big + b"\x00", "DECRYPT_FAILED")
    bad("extended_one_chunk", "16 400 zero bytes appended", env_big + bytes(E), "DECRYPT_FAILED")
    bad("header_mac_flip", "header MAC bit flipped", _flip(env_big, hl - len(AD) - 1), "DECRYPT_FAILED")
    bad("ad_mismatch", "expected AD differs", env_big, "DECRYPT_FAILED", ad=AD + b"!")
    bad("commitment_flip", "payload commitment bit flipped", _flip(env_big, hl + v.SALT_LEN), "DECRYPT_FAILED")
    bad("final_chunk_flip", "final chunk bit flipped (checked at open)", _flip(env_big, len(env_big) - 1),
        "DECRYPT_FAILED")
    bad("no_matching_recipient", "tagged envelope for A opened by B", env_big, "NO_MATCHING_RECIPIENT", opener=B)
    bad("middle_chunk_flip", "chunk 1 bit flipped: open and chunk-0 reads succeed, a read touching chunk 1 "
        "fails, and the reader is spent", _flip(env_big, pay + E + 5), "DECRYPT_FAILED",
        m=big, spans=[(0, 100)], fail_read=(CHUNK + 1, 10))
    body = msg(CHUNK + 500, "range pad body")
    bad("padded_nonzero_final_padding", "non-zero padding byte in the final chunk (checked at open)",
        raw_envelope(padded_plaintext(body, pad_byte=1), [pk("A")], AD, flags=v.FLAG_PADDED, ts=TS),
        "DECRYPT_FAILED")
    bad("padded_length_too_big", "length prefix larger than the payload",
        raw_envelope((len(body) + 1_000_000).to_bytes(8, "big") + padded_plaintext(body)[8:], [pk("A")], AD,
                     flags=v.FLAG_PADDED, ts=TS), "DECRYPT_FAILED")
    bad("padded_not_padme", "length prefix 0: the payload is not padme(8 + LEN) long",
        raw_envelope(bytes(8) + padded_plaintext(body)[8:], [pk("A")], AD, flags=v.FLAG_PADDED, ts=TS),
        "DECRYPT_FAILED")
    bad("signed_count_zero", "trailer N = 0", signed_raw(keys, m, [kid("A")], [pk("A")],
                                                       tweak=lambda t: t[:-v.MLDSA87_SIG_LEN - 2] + b"\x00\x00"
                                                       + t[-v.MLDSA87_SIG_LEN:]), "SIGNER_ERROR")
    bad("signed_body_too_short", "SIGNED with a body shorter than the minimum trailer",
        raw_envelope(bytes(v.TRAILER_MIN_LEN - 1), [pk("A")], AD, flags=v.FLAG_SIGNED, ts=TS), "SIGNER_ERROR")

    # --- TSEAL-00103 (review record, deferred section, gaps 5 and 9) -------
    for name, LEN in PADME_OVERFLOW_LENS:
        bad(f"padded_len_{name}", f"PADDED, 16-byte payload plaintext, LEN = {name.replace('_', ' ')} "
            "(checked at open)", raw_envelope(LEN.to_bytes(8, "big") + bytes(8), [pk("A")], AD,
                                              flags=v.FLAG_PADDED, ts=TS), "DECRYPT_FAILED")
    c0 = pay
    reordered = env_big[:c0] + env_big[c0 + E: c0 + 2 * E] + env_big[c0: c0 + E] + env_big[c0 + 2 * E:]
    bad("reorder_chunks_0_1", "chunks 0 and 1 swapped: the open and a chunk-2 read succeed (the final chunk "
        "is intact), a read touching chunk 0 fails and spends the reader", reordered, "DECRYPT_FAILED",
        m=big, spans=[(2 * CHUNK + 1, 10)], fail_read=(0, 10))
    bad("structure_variant_04", "variant byte 0x04 (v1) through the range API", _set(env_big, 6, b"\x04"),
        "INVALID_FORMAT")
    bad("structure_nrecip_0", "NRECIP = 0 through the range API", _set(env_big, 14, b"\x00\x00"),
        "INVALID_FORMAT")
    bad("structure_truncated_stanza", "truncated inside the stanza", env_big[:200], "INVALID_FORMAT")
    bad("structure_no_identity", "no identity at all", env_big, "BAD_KEY", opener=[])
    ok("read_offset_int64_max", "a read at offset 2^63 - 1 (offset + length overflows a signed 64-bit sum): "
       "clamped, empty", env_big, big, A, [(0, 3), ((1 << 63) - 1, 16)])

    # --- TSEAL-00108: crafted payloads from the C port's mutation testing --
    # (test_random_access_crafted in ostrakon-seal/c/test_ostrakon_seal_v2.c).
    # Every envelope is self-contained (no envelope_segments), so these
    # records can be appended to a shipped range.json with --append.
    def crafted(P, flags):
        return raw_envelope(P, [pk("A")], AD, flags=flags, ts=TS)

    # (a) Padding over more than one chunk. LEN = 2^20 - 7, so 8 + LEN =
    # 2^20 + 1 and len(P) = padme(2^20 + 1) = 66 x 16 384: chunk 66 (final)
    # is empty, padding fills chunk 64 from offset 1 and all of chunk 65. Open
    # reads only chunks 0 and 66, so non-zero padding in chunk 64 or 65 is not
    # seen there; a read touching chunk 64 must check it.
    len_a = (1 << 20) - 7
    assert v.padme(8 + len_a) == 66 * CHUNK
    body_a = msg(len_a, "range crafted a")
    P = bytearray(padded_plaintext(body_a))
    P[64 * CHUNK + 100] = 0x01
    bad("crafted_padding_nonzero_middle_chunk", "PADDED, LEN = 2^20 - 7 (padding spans chunks 64-65, the final "
        "chunk 66 is empty), non-zero padding byte in chunk 64: the open and reads not touching chunk 64 succeed, "
        "the read of the last message byte fails and spends the reader", crafted(bytes(P), v.FLAG_PADDED),
        "DECRYPT_FAILED", m=body_a, spans=[(0, 10), (10 * CHUNK, 50), (64 * CHUNK - 8 - 10, 10)],
        fail_read=(len_a - 1, 1), use_segments=False)
    # The companion case (non-zero padding only in chunk 65, never read, never
    # checked) stays a C unit test: a second 1 MiB envelope would double the
    # file for a no-over-rejection check.

    # (b) len(P) = 16 384: the final chunk (index 1) is empty and the padding
    # sits in chunk 0, which open reads separately. LEN = 15 992.
    len_b = 15992
    assert v.padme(8 + len_b) == CHUNK
    body_b = msg(len_b, "range crafted b")
    P = bytearray(padded_plaintext(body_b))
    P[16100] = 0x80
    bad("crafted_padding_nonzero_chunk0_final_empty", "PADDED, len(P) = 16 384 (empty final chunk), non-zero "
        "padding byte in chunk 0: checked at open", crafted(bytes(P), v.FLAG_PADDED), "DECRYPT_FAILED",
        use_segments=False)
    P[16100] = 0
    ok("crafted_padding_chunk0_final_empty", "PADDED, len(P) = 16 384 (empty final chunk), zero padding: opens",
       crafted(bytes(P), v.FLAG_PADDED), body_b, A, [(0, 10), (len_b - 5, 10)])

    # (c) Signer-trailer structure, BODY = M || SIGNER_KID || KIDS (48 N) ||
    # N (2) || SIG (4 627), with a patterned body: each case breaks one rule.
    def trailer_body(bl, n):
        b = bytearray((i * 7 + 3) & 0xFF for i in range(bl))
        if bl >= v.MLDSA87_SIG_LEN + 2:
            b[bl - v.MLDSA87_SIG_LEN - 2: bl - v.MLDSA87_SIG_LEN] = n.to_bytes(2, "big")
        return bytes(b)

    fixed_t = v.TRAILER_FIXED_LEN
    assert v.TRAILER_MIN_LEN == fixed_t + v.KEY_ID_LEN == 4725
    for name, bl, n, desc in [
        ("crafted_signed_n1025", 100 + fixed_t + 48 * 1025, 1025, "trailer N = 1 025, body long enough for it"),
        ("crafted_signed_n2_body_4725", 4725, 2, "trailer N = 2, 4 725 <= body < 4 677 + 48 N"),
        ("crafted_signed_n1_body_4724", 4724, 1, "trailer N = 1, body 4 724 (< the 4 725-byte minimum)"),
        ("crafted_signed_body_100", 100, 1, "body 100 bytes (< the minimum, N unreadable)"),
    ]:
        bad(name, f"SIGNED, crafted body: {desc}", crafted(trailer_body(bl, n), v.FLAG_SIGNED), "SIGNER_ERROR",
            use_segments=False)
    b = trailer_body(4735, 1)
    ok("crafted_signed_n1_body_4735", "SIGNED, crafted body of 4 735 bytes with N = 1: the message is the first "
       "10 bytes (the signature is not verified by random access)", crafted(b, v.FLAG_SIGNED), b[:10], A,
       [(0, 10), (5, 100)])
    b = trailer_body(fixed_t + 48 * 1024, 1024)
    ok("crafted_signed_n1024_exact", "SIGNED, crafted body of exactly 4 677 + 48 x 1 024 bytes with N = 1 024: "
       "empty message", crafted(b, v.FLAG_SIGNED), b"", A, [(0, 10)])

    # (d) The Padme rule alone: LEN = 10, every later byte zero (the padding
    # check passes) but len(P) = 1 024 != padme(18) = 18. Then PADDED payloads
    # shorter than the 8-byte prefix.
    P = bytearray(1024)
    P[:8] = (10).to_bytes(8, "big")
    P[8:18] = bytes(range(8, 18))
    bad("crafted_padded_not_padme_zero_padding", "PADDED, LEN = 10, zero padding, len(P) = 1 024 != padme(18): "
        "the Padme length rule alone", crafted(bytes(P), v.FLAG_PADDED), "DECRYPT_FAILED", use_segments=False)
    for n in range(8):
        bad(f"crafted_padded_short_{n}", f"PADDED, payload plaintext of {n} bytes (0xFF): shorter than the 8-byte "
            "length prefix", crafted(b"\xff" * n, v.FLAG_PADDED), "DECRYPT_FAILED", use_segments=False)
    return recs


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

FILES = ["open.json", "open_should_fail.json", "inspect.json", "rewrap.json", "seal.json", "keys.json",
         "padme.json", "upstream_hpke.json", "epoch.json", "range.json", "unit/seal_kat.json"]
# Written elsewhere (see the module docstring); --check runs the Python runner
# over them, --write leaves them alone.
EXTERNAL = ["signed_kat.json"]


def _doc(fname: str) -> dict:
    return {"name": "doc", "doc": (
        f"OstrakonSeal v2 DRAFT vectors ({fname}), generated by "
        "ostrakon-seal/conformance/scripts/generate_v2_draft.py from python/ostrakon_seal_v2.py "
        "(SPEC-v2.md draft-00). NOT FROZEN: outside conformance/vectors/, rewritten freely until "
        "remediation task V2.12. Envelopes carry fresh HPKE randomness; regeneration changes their bytes.")}


def generate(slow: bool) -> dict:
    old = {}
    p = OUT / "unit" / "seal_kat.json"
    if p.exists():
        old = {r["name"]: r for r in json.loads(p.read_text())}
    keys = Keys()
    shared: dict = {}
    out = {
        "open.json": gen_open(keys, shared),
        "open_should_fail.json": gen_open_should_fail(keys, shared),
        "inspect.json": gen_inspect(keys, shared),
        "rewrap.json": gen_rewrap(keys, shared),
        "seal.json": gen_seal(keys),
        "keys.json": gen_keys(keys),
        "padme.json": gen_padme(),
        "upstream_hpke.json": gen_upstream_hpke(),
        "epoch.json": gen_epoch(keys),
        "range.json": gen_range(keys),
        "unit/seal_kat.json": gen_seal_kat(keys, slow, old),
    }
    for f, recs in out.items():
        names = [r["name"] for r in recs]
        if len(names) != len(set(names)):
            raise SystemExit(f"generator bug: duplicate record names in {f}")
    return {f: [_doc(f)] + recs for f, recs in out.items()}


def dump(recs: list) -> str:
    return json.dumps(recs, indent=1) + "\n"


def check(slow: bool) -> int:
    bad = 0
    want = generate(slow=False)
    present = sorted(str(p.relative_to(OUT)) for p in OUT.rglob("*.json"))
    if present != sorted(FILES + EXTERNAL):
        print(f"FAIL file set: {present} != {sorted(FILES + EXTERNAL)}")
        bad += 1
    for f in FILES + EXTERNAL:
        p = OUT / f
        if not p.exists():
            continue
        shipped = json.loads(p.read_text())
        sn = [r["name"] for r in shipped]
        wn = sn if f in EXTERNAL else [r["name"] for r in want[f]]
        if f == "unit/seal_kat.json":
            wn = wn + [n for n in sn if n not in wn and n.startswith("synthetic")]
        if sn != wn:
            print(f"FAIL {f}: record names differ from the generator's "
                  f"(missing {sorted(set(wn) - set(sn))}, extra {sorted(set(sn) - set(wn))})")
            bad += 1
            continue
        if f.startswith("unit/"):
            print(f"ok   {f}: {len(sn)} records (replayed by python/test_ostrakon_seal_v2.py)")
            continue
        r = subprocess.run([sys.executable, "-B", str(RUNNER), str(p)], capture_output=True, text=True)
        lines = r.stdout.splitlines()
        fails = [ln for ln in lines if not (ln.startswith("PASS ") or ln == "SKIP doc (doc pseudo-record)")]
        if r.returncode or fails or len(lines) != len(shipped):
            print(f"FAIL {f}: Python runner rc={r.returncode}; {fails[:5]} {r.stderr[-500:]}")
            bad += 1
        else:
            print(f"ok   {f}: {len(sn)} records, Python runner all PASS")
    if slow:
        print("note: --slow regenerates nothing in --check; run the unit suite with OSTRAKON_SEAL_V2_SLOW=1")
    return 1 if bad else 0


# --append compares each kept record with TWO independent generations (gen1,
# gen2). A value equal in both is deterministic and must equal the shipped
# value exactly: key material, descriptions, expected outcomes, fixed
# envelopes (structural_short_fixed_*), and every envelope_segments
# from/start/end cut point. A value that differs between the two comes from
# fresh randomness (HPKE encapsulation, file key, payload salt, hedged
# ML-DSA-87): the shipped value must have the same JSON type and, for a
# string, the same length, and the Python runner checks what it means.
# Values with a small random domain can agree in both generations by chance,
# so "equal in both" is not taken as deterministic for them:
#   - envelope_segments hex literals: a one-byte flip of a random envelope
#     byte agrees with probability 1/256. Their bytes are compared by length
#     only; a literal aligned with a base must keep the delta (XOR) against
#     the base bytes it replaces whenever that delta is the same in both
#     generations (a flip), and a literal with no base (an extension, a fixed
#     byte string) must match exactly when it is the same in both
#     (_record_drift). Every aligned literal of today's generator whose delta
#     is random is 20 bytes long, so a chance agreement of deltas is
#     negligible.
#   - ALWAYS_RANDOM (the stanza shuffle in expected.matching_stanzas): shape
#     only.
# The remaining random fields are at least 4 bytes (inspect stanza tags; a
# chance agreement has probability 2^-32 per tag) or whole envelopes, bundles,
# stanzas and signatures. A path names dict keys from the record's top level;
# list elements share their list's path.
ALWAYS_RANDOM = frozenset({("expected", "matching_stanzas")})


def _shape(s, w, path: tuple) -> list:
    """Same JSON type, dict keys, list lengths and string lengths."""
    if type(s) is not type(w):
        return [path + ("<type>",)]
    if isinstance(w, dict):
        if set(s) != set(w):
            return [path + (f"<keys {sorted(set(s) ^ set(w))}>",)]
        return [p for k in w for p in _shape(s[k], w[k], path + (k,))]
    if isinstance(w, list):
        if len(s) != len(w):
            return [path + ("<length>",)]
        return [p for a, b in zip(s, w) for p in _shape(a, b, path)]
    if isinstance(w, str) and len(s) != len(w):
        return [path + ("<string length>",)]
    return []


def _drift(s, w, w2, path: tuple = ()) -> list:
    """Paths at which a shipped value `s` disagrees with the generator: `w`
    and `w2` are the same value from two independent generations."""
    if path in ALWAYS_RANDOM or path == ("envelope_segments", "hex") or type(w) is not type(w2):
        return _shape(s, w, path)
    if type(s) is not type(w):
        return [path + ("<type>",)]
    if isinstance(w, dict):
        if set(s) != set(w):
            return [path + (f"<keys {sorted(set(s) ^ set(w))}>",)]
        if set(w2) != set(w):
            return _shape(s, w, path)
        return [p for k in w for p in _drift(s[k], w[k], w2[k], path + (k,))]
    if isinstance(w, list):
        if len(s) != len(w):
            return [path + ("<length>",)]
        if len(w2) != len(w):
            return _shape(s, w, path)
        return [p for a, b, c in zip(s, w, w2) for p in _drift(a, b, c, path)]
    if w == w2:
        return [] if s == w else [path]
    return _shape(s, w, path)


def _envelopes(recs: list) -> dict:
    return {r["name"]: bytes.fromhex(r["envelope_hex"]) for r in recs
            if isinstance(r, dict) and "envelope_hex" in r}


def _literal_deltas(segs: list, bases: dict) -> list:
    """For each hex literal of an envelope_segments list: its XOR against the
    base bytes it stands in for (the bytes that would continue the preceding
    slice, or else precede the following slice), or None when it is not
    aligned with a base (a splice, an extension, or a missing base)."""
    out = []
    for i, x in enumerate(segs):
        if "hex" not in x:
            continue
        lit = bytes.fromhex(x["hex"])
        base = None
        prev = segs[i - 1] if i else None
        nxt = segs[i + 1] if i + 1 < len(segs) else None
        if prev and "from" in prev and prev["from"] in bases:
            b = bases[prev["from"]]
            if prev["end"] + len(lit) <= len(b):
                base = b[prev["end"]: prev["end"] + len(lit)]
        elif nxt and "from" in nxt and nxt["from"] in bases and nxt["start"] >= len(lit):
            b = bases[nxt["from"]]
            base = b[nxt["start"] - len(lit): nxt["start"]]
        out.append(None if base is None else bytes(p ^ q for p, q in zip(lit, base)))
    return out


def _record_drift(s: dict, w: dict, w2: dict, bases: tuple) -> list:
    """_drift plus the literal rules for envelope_segments. _drift compares a
    hex literal by length only: a one-byte flip of a random envelope byte is
    itself random but equal in two generations with probability 1/256, so its
    bytes say nothing. Instead, a literal aligned with a base is compared
    through its delta (XOR) against that base when the delta is the same in
    both generations (a flip: deterministic), and a literal with no base (an
    extension, a fixed byte string) exactly when it is the same in both."""
    drift = _drift(s, w, w2)
    if drift or "envelope_segments" not in w:
        return drift
    segs = [r["envelope_segments"] for r in (s, w, w2)]
    ds, d1, d2 = (_literal_deltas(sg, b) for sg, b in zip(segs, bases))
    ls, l1, l2 = ([x["hex"] for x in sg if "hex" in x] for sg in segs)
    if not (len(ds) == len(d1) == len(d2)):
        return [("envelope_segments", "<literal count>")]
    out = []
    for k in range(len(d1)):
        if d1[k] is not None and d1[k] == d2[k] and ds[k] != d1[k]:
            out.append(("envelope_segments", "hex", f"<literal {k} delta>"))
        elif d1[k] is None and l1[k] == l2[k] and ls[k] != l1[k]:
            out.append(("envelope_segments", "hex", f"<literal {k}>"))
    return out


def _runner_failures(fname: str, text: str) -> list:
    """Run the Python runner over `text` as draft file `fname` (in a private
    temporary directory) and return its non-PASS lines; [] means all PASS."""
    import tempfile
    n = len(json.loads(text))
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / Path(fname).name
        p.write_text(text)
        r = subprocess.run([sys.executable, "-B", str(RUNNER), str(p)], capture_output=True, text=True)
    lines = r.stdout.splitlines()
    fails = [ln for ln in lines if not (ln.startswith("PASS ") or ln == "SKIP doc (doc pseudo-record)")]
    if r.returncode or fails or len(lines) != n:
        return fails[:5] or [f"runner rc={r.returncode}, {len(lines)} lines for {n} records: {r.stderr[-300:]}"]
    return []


def _seal_kat_failures(recs: list) -> list:
    """Replay the byte-exact sealing KATs through the private seams (as
    python/test_ostrakon_seal_v2.py TestSealKAT does); the synthetic stream is
    replayed only by the unit suite with OSTRAKON_SEAL_V2_SLOW=1."""
    bad = []
    for rec in recs:
        if rec.get("op") != "v2_seal_kat" or "message_hex" not in rec:
            continue
        try:
            ids_ = [v.Identity.from_seed(i["profile"], bytes.fromhex(i["seed_hex"])) for i in rec["recipients"]]
            signer = v.SignerKey.from_seed(bytes.fromhex(rec["signer_seed_hex"])) \
                if "signer_seed_hex" in rec else None
            sig = bytes.fromhex(rec["signature_hex"]) if "signature_hex" in rec else None
            m, ad = bytes.fromhex(rec["message_hex"]), bytes.fromhex(rec["ad_hex"])
            with _Seams(bytes.fromhex(rec["file_key_hex"]), bytes.fromhex(rec["salt_hex"]), rec["order"],
                        stanzas=[bytes.fromhex(s) for s in rec["stanzas_hex"]], signature=sig):
                env = v.seal(m, [i.public_key for i in ids_], ad, rec["profile"], ts_ms=rec["ts_ms"],
                             pad=rec["pad"], anonymous=rec["anonymous"], signer=signer)
            ok = env.hex() == rec["expected_envelope_hex"]
            for i in ids_:
                pt, r = v.open_envelope(env, i, ad, trusted_signers=[signer.public_key] if signer else None)
                ok = ok and pt == m and r.signer == ("verified" if signer else "unsigned")
        except Exception as e:  # noqa: BLE001 - any failure is a failed replay
            ok = False
            rec = {**rec, "name": f"{rec.get('name')} ({type(e).__name__})"}
        if not ok:
            bad.append(f"FAIL {rec['name']} (seam replay)")
    return bad


def append_texts(files: dict, files2: dict, only=None, runner: bool = True) -> dict:
    """--append: return {file: (text, records)} keeping every shipped record
    byte for byte and appending the generator's records the shipped file
    lacks. `files` and `files2` are two independent generations. Fails
    closed (SystemExit, nothing written) unless, for every selected file: its
    shipped record names are unique and a prefix of the generator's (so the
    appended records come last in generator order); each kept record agrees
    with the generator under _record_drift (deterministic values exactly,
    random ones by type and length, literal deltas where deterministic); the
    new records carry no envelope_segments; and the whole resulting file,
    shipped or not, passes the Python runner (unit/seal_kat.json: the seam
    replay). `runner=False` skips that last step (self-test only).
    TSEAL-00111."""
    out, errors = {}, []
    for f, recs in files.items():
        if only and f not in only:
            continue
        p = OUT / f
        if p.exists():
            shipped = json.loads(p.read_text())
            sn = [r.get("name") for r in shipped]
            dup = sorted({n for n in sn if sn.count(n) > 1})
            if dup:
                errors.append(f"{f}: duplicate shipped record names {dup}")
                continue
            if [r["name"] for r in recs[:len(sn)]] != sn or [r["name"] for r in files2[f]] != \
                    [r["name"] for r in recs]:
                errors.append(f"{f}: shipped records are not a prefix of the generator's")
                continue
            bases = (_envelopes(shipped), _envelopes(recs), _envelopes(files2[f]))
            for s, w, w2 in zip(shipped, recs, files2[f]):
                drift = _record_drift(s, w, w2, bases)
                if drift:
                    errors.append(f"{f}: shipped record {s['name']!r} no longer matches the generator at "
                                  + ", ".join(".".join(map(str, d)) or "<record>" for d in drift[:5]))
            new = recs[len(sn):]
            if any("envelope_segments" in r for r in new):
                errors.append(f"{f}: a new record uses envelope_segments")
            combined = shipped + new
            text = p.read_text().rstrip("\n")
            assert text.endswith("]")
            if new:
                text = text[:-1].rstrip("\n") + ",\n" + dump(new)[2:]
            else:
                text += "\n"
            assert json.loads(text) == combined
        else:
            combined, text = recs, dump(recs)
        if runner:
            fails = _seal_kat_failures(combined) if f.startswith("unit/") else _runner_failures(f, text)
            if fails:
                errors.append(f"{f}: the resulting file does not pass: {fails}")
        out[f] = (text, combined)
    if errors:
        raise SystemExit("--append refused, nothing written:\n  " + "\n  ".join(errors))
    return out


def write_atomically(texts: dict) -> None:
    """Write every file to a temporary sibling first, then rename them all,
    so a failure while writing leaves no half-written vector file."""
    tmps = []
    try:
        for f, (text, _) in texts.items():
            p = OUT / f
            p.parent.mkdir(parents=True, exist_ok=True)
            t = p.with_name(f".{p.name}.tmp")
            t.write_text(text)
            tmps.append((t, p))
        for t, p in tmps:
            os.replace(t, p)
    finally:
        for t, _ in tmps:
            t.unlink(missing_ok=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="rewrite the draft vector files")
    mode.add_argument("--check", action="store_true", help="verify the shipped draft vector files")
    ap.add_argument("--only", action="append", choices=FILES, metavar="FILE",
                    help="with --write: rewrite only this file (repeatable)")
    ap.add_argument("--slow", action="store_true",
                    help="with --write: (re)compute the 2^32 + 17-byte synthetic KAT (minutes)")
    ap.add_argument("--append", action="store_true",
                    help="with --write: keep every shipped record byte for byte and append only the "
                         "generator's records whose names the shipped file lacks (they must come last in "
                         "the generator's order and be self-contained: no envelope_segments); refuses, "
                         "writing nothing, when a kept record no longer matches the generator or the "
                         "result fails the Python runner")
    args = ap.parse_args(argv)
    if args.check:
        return check(args.slow)
    files = generate(args.slow)
    if args.append:
        texts = append_texts(files, generate(slow=False), args.only)   # second, independent generation
    else:
        texts = {f: (dump(recs), recs) for f, recs in files.items() if not args.only or f in args.only}
    if args.write:
        write_atomically(texts)
    for f, (text, recs) in texts.items():
        p = OUT / f
        if args.write:
            print(f"wrote {f} ({len(recs) - 1} records, {len(text)} bytes)")
        else:
            state = "new" if not p.exists() else ("unchanged names" if [r["name"] for r in json.loads(
                p.read_text())] == [r["name"] for r in recs] else "names differ")
            print(f"dry run: {f} ({len(recs) - 1} records, {state})")
    if not args.write:
        print("dry run only; pass --write to rewrite (draft vectors: every envelope is re-sealed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
