# SPDX-License-Identifier: Apache-2.0

"""Python side of the OstrakonSeal v2 Go <-> Python interop test (TSEAL-00068).

Driven by ../interop_test.go over stdin/stdout, one JSON object per line in
each direction. It imports the merged Python reference
(ostrakon-seal/python/ostrakon_seal_v2.py) and keeps Python identities in
memory by handle. Seeds of both profiles are returned and imported (profile
0x02 since TSEAL-00098). Byte strings travel as hex.

Requests (field "op"):
  gen      {profile}                          -> {handle, pk, seed}
  import   {profile, seed}                    -> {handle, pk}
  kid      {profile, pk} | {signer_pk}        -> {kid}
  signer   {seed}                             -> {pk, kid}
  seal     {profile, recipients[], ad, msg, pad, anonymous, signer_seed|null}
                                              -> {env}
  open     {env, handles[], ad, trusted[]}    -> {ok, msg, signer, signer_kid, recipient_kid}
                                                 | {ok: false, error}
  rewrap   {env, handles[], recipients[]}     -> {env} | {error}
  inspect  {env}                              -> {header_length, nrecip, flags}
  range    {env, handles[], ad, reads[[offset, length], ...]}
                                              -> {message_length, signed, reads[hex, ...]}
                                                 (random access, TSEAL-00099)
Any exception is reported as {error: <class name>, detail}.

Run only by the Go test and by the TypeScript v2 interop test
(../../../typescript/test_ostrakon_seal_v2.ts, TSEAL-00095, profile 0x01
only); keep the protocol above stable for both. Not a CLI and not shipped.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "python"))

import ostrakon_seal_v2 as v  # noqa: E402

_ids: dict = {}


def _h(s):
    return bytes.fromhex(s) if s else b""


def _x(b):
    return None if b is None else bytes(b).hex()


def _handle(ident):
    h = f"py{len(_ids)}"
    _ids[h] = ident
    return h


def _op(req):
    op = req["op"]
    if op == "gen":
        ident = v.Identity.generate(req["profile"])
        return {"handle": _handle(ident), "pk": _x(ident.public_key.to_bytes()), "seed": _x(ident.seed())}
    if op == "import":
        ident = v.Identity.from_seed(req["profile"], _h(req["seed"]))
        return {"handle": _handle(ident), "pk": _x(ident.public_key.to_bytes())}
    if op == "kid":
        if "signer_pk" in req:
            return {"kid": _x(v.key_id(v.SignerPublicKey(_h(req["signer_pk"]))))}
        return {"kid": _x(v.key_id(v.RecipientPublicKey(req["profile"], _h(req["pk"]))))}
    if op == "signer":
        s = v.SignerKey.from_seed(_h(req["seed"]))
        return {"pk": _x(s.public_key.to_bytes()), "kid": _x(v.key_id(s.public_key))}
    if op == "seal":
        recips = [v.RecipientPublicKey(req["profile"], _h(p)) for p in req["recipients"]]
        signer = v.SignerKey.from_seed(_h(req["signer_seed"])) if req.get("signer_seed") else None
        env = v.seal(_h(req["msg"]), recips, _h(req["ad"]), req["profile"], signer=signer,
                     pad=req.get("pad", False), anonymous=req.get("anonymous", False))
        return {"env": _x(env)}
    if op == "open":
        trusted = [v.SignerPublicKey(_h(p)) for p in req.get("trusted", [])]
        msg, r = v.open_envelope(_h(req["env"]), [_ids[h] for h in req["handles"]], _h(req["ad"]),
                                 trusted_signers=trusted)
        return {"ok": True, "msg": _x(msg), "signer": r.signer, "signer_kid": _x(r.signer_kid),
                "recipient_kid": _x(r.recipient_kid), "flags": r.flags}
    if op == "rewrap":
        ident = [_ids[h] for h in req["handles"]]
        profile = ident[0].profile
        recips = [v.RecipientPublicKey(profile, _h(p)) for p in req["recipients"]]
        return {"env": _x(v.rewrap(_h(req["env"]), ident, recips))}
    if op == "inspect":
        ins = v.inspect(_h(req["env"]))
        return {"header_length": ins.header_length, "nrecip": ins.nrecip, "flags": ins.flags}
    if op == "range":
        r = v.open_random_access(_h(req["env"]), [_ids[h] for h in req["handles"]], _h(req["ad"]))
        return {"message_length": r.message_length, "signed": r.signed,
                "reads": [_x(r.read_at(off, ln)) for off, ln in req["reads"]]}
    raise ValueError(f"unknown op {op!r}")


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            resp = _op(json.loads(line))
        except v.SealV2Error as e:
            resp = {"ok": False, "error": type(e).__name__, "detail": str(e)}
        except Exception as e:  # noqa: BLE001 - reported to the Go side
            resp = {"ok": False, "error": "internal:" + type(e).__name__, "detail": str(e)}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
