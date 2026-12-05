# SPDX-License-Identifier: Apache-2.0

"""
ostrakon_seal_migrate.py — re-seal OstrakonSeal v1 envelopes as v2 (TSEAL-00074, remediation V2.10).

**v2 is a DRAFT.** The output of this module is an OstrakonSeal v2 envelope as
specified by ../SPEC-v2.md (draft-00). Until the V2.12 freeze gates are met the
v2 wire format may still change, and a draft envelope written today may not
open with a frozen v2 decoder. Keep every v1 original until v2 is frozen; see
../docs/migration-v1-to-v2.md for what is safe to do today.

What a re-seal does: authenticate and decrypt the v1 envelope (variant 0x04)
with the v1 reference (`ostrakon_seal.decrypt`, or
`ostrakon_seal.decrypt_with_decapsulator` when the v1 key sits behind a
custodian), then seal the plaintext with the v2 draft reference
(`ostrakon_seal_v2.seal_stream`) to one or more v2 recipients. Nothing is
written to the destination until the v1 envelope has authenticated, so a
forged or corrupted v1 envelope never produces a v2 envelope.

Profile mapping (SPEC-v2.md section 21): v1 suites 0x01 and 0x02 (pure
ML-KEM-1024) map to v2 profile 0x01; v1 hybrid suite 0x06 maps to v2 profile
0x02 (the standard hybrid KEM 0x0051). The caller may choose another profile;
the recipients' keys must then be of that profile.

What a re-seal does NOT do:

* it does not stream the v1 side: v1 is a one-shot format (4 GiB cap), so the
  plaintext is held in memory once. The v2 side is written to `dst` in 64 KiB
  blocks by `reseal_v1_to_v2_stream`.
* it does not carry any sender authentication over: v1 has none. A v2 signer
  trailer added here (`signer=`) attests the migrating party, not the author
  of the v1 envelope.
* it does not erase the plaintext: Python cannot wipe immutable bytes.
* it does not delete or modify the v1 envelope.

Python only. Go and Rust re-seal helpers are follow-up work (the V2.10 plan
names all Tier 1 ports). Errors are the v1 module's (`ostrakon_seal.*Error`)
for the v1 side, the v2 module's (`ostrakon_seal_v2.SealV2Error` subclasses)
for the v2 side, and `ResealVerificationError` when `verify_with` is given and
the new envelope does not open to the same plaintext.
"""
from __future__ import annotations

import hashlib
import hmac
import io
from typing import BinaryIO, Iterable, Optional, Sequence

import ostrakon_seal as v1
import ostrakon_seal_v2 as v2

__all__ = [
    "V1_SUITE_TO_V2_PROFILE",
    "v2_profile_for_v1_suite",
    "ResealVerificationError",
    "reseal_v1_to_v2",
    "reseal_v1_to_v2_stream",
]

# SPEC-v2.md section 21: v1 suite -> v2 profile.
V1_SUITE_TO_V2_PROFILE = {
    v1.SUITE_MLKEM1024_AESGCM: v2.PROFILE_MLKEM1024,   # 0x01 -> 0x01
    v1.SUITE_MLKEM1024_CHACHA: v2.PROFILE_MLKEM1024,   # 0x02 -> 0x01 (v2 has one AEAD)
    0x06: 0x02,                                         # v1 hybrid suite -> v2 hybrid profile
}


class ResealVerificationError(v2.SealV2Error):
    """`verify_with` was given and the new v2 envelope did not open to the
    plaintext of the v1 envelope. Never expected; delete nothing."""


def v2_profile_for_v1_suite(suite: int) -> int:
    """The v2 profile a v1 suite migrates to (SPEC-v2.md section 21)."""
    try:
        return V1_SUITE_TO_V2_PROFILE[suite]
    except KeyError:
        raise v1.UnknownSuite(f"suite 0x{suite:02x} is not a v1 suite") from None


def _open_v1(env_v1: bytes, priv_v1, expected_ad: bytes, v1_suite: Optional[int]) -> bytes:
    if isinstance(priv_v1, v1.PrivateKey):
        if v1_suite is not None:
            raise TypeError("v1_suite is only for a decapsulator; a PrivateKey carries its suite")
        return v1.decrypt(env_v1, priv_v1, expected_ad=expected_ad)
    if callable(priv_v1):
        if v1_suite is None:
            raise TypeError("a v1 decapsulator needs v1_suite (0x01 or 0x02)")
        return v1.decrypt_with_decapsulator(env_v1, priv_v1, v1_suite, expected_ad=expected_ad)
    raise TypeError("priv_v1 must be an ostrakon_seal.PrivateKey or a decapsulator callable")


def _resolve(env_v1: bytes, priv_v1, recipients_v2, expected_ad: bytes,
             ad: Optional[bytes], profile: Optional[int], v1_suite: Optional[int]):
    if not isinstance(env_v1, (bytes, bytearray, memoryview)):
        raise v1.InvalidLength("v1 envelope must be bytes-like")
    env_v1 = bytes(env_v1)
    recipients_v2 = list(recipients_v2)
    # Structural parse first (variant 0x04, allocated suite, lengths); the
    # header is authenticated by the decrypt below before anything is sealed.
    h = v1.peek_header(env_v1)
    if profile is None:
        profile = v2_profile_for_v1_suite(h.suite)
    plaintext = _open_v1(env_v1, priv_v1, bytes(expected_ad), v1_suite)
    return plaintext, recipients_v2, (bytes(expected_ad) if ad is None else bytes(ad)), profile


def _reseal(env_v1, dst, priv_v1, recipients_v2, expected_ad, ad, profile, v1_suite,
            signer, signer_recipient_kids, pad, anonymous, ts_ms) -> bytes:
    """Shared body; returns SHA-512 of the plaintext (for verify_with)."""
    plaintext, recipients_v2, ad, profile = _resolve(
        env_v1, priv_v1, recipients_v2, expected_ad, ad, profile, v1_suite)
    v2.seal_stream(io.BytesIO(plaintext), dst, recipients_v2, ad, profile, signer=signer,
                   signer_recipient_kids=signer_recipient_kids, pad=pad, anonymous=anonymous,
                   length=len(plaintext), ts_ms=ts_ms)
    return hashlib.sha512(plaintext).digest()


def reseal_v1_to_v2_stream(env_v1: bytes, dst: BinaryIO, priv_v1,
                           recipients_v2: Iterable[v2.RecipientPublicKey], *,
                           expected_ad: bytes, ad: Optional[bytes] = None,
                           profile: Optional[int] = None, v1_suite: Optional[int] = None,
                           signer: Optional[v2.SignerKey] = None,
                           signer_recipient_kids: Optional[Iterable[bytes]] = None,
                           pad: bool = False, anonymous: bool = False,
                           ts_ms: Optional[int] = None) -> None:
    """Decrypt the v1 envelope `env_v1` and write a v2 draft envelope to `dst`.

    `priv_v1` is the v1 `ostrakon_seal.PrivateKey`, or a v1 decapsulator
    callable `kem_ct -> 32-byte shared secret` together with `v1_suite`
    (0x01 or 0x02; v1 custodians do not serve suite 0x06). `expected_ad` is
    the AD the v1 envelope was sealed with. `ad` is the v2 AD, by default the
    same bytes (both formats cap AD at 65 536 bytes). `profile` defaults to
    `v2_profile_for_v1_suite(header suite)`. `ts_ms` defaults to now; pass
    `ostrakon_seal.peek_header(env_v1).timestamp_ms` to keep the original
    sealing time, or 0 to hide it. `signer`, `signer_recipient_kids`, `pad`
    and `anonymous` are passed to `ostrakon_seal_v2.seal_stream`.

    Nothing is written to `dst` unless the v1 envelope authenticates. If the
    v2 side fails part-way (InvalidFormat, BadKey), `dst` may hold a partial,
    unopenable envelope; discard it.
    """
    _reseal(env_v1, dst, priv_v1, recipients_v2, expected_ad, ad, profile, v1_suite,
            signer, signer_recipient_kids, pad, anonymous, ts_ms)


def reseal_v1_to_v2(env_v1: bytes, priv_v1, recipients_v2: Iterable[v2.RecipientPublicKey], *,
                    expected_ad: bytes, ad: Optional[bytes] = None,
                    profile: Optional[int] = None, v1_suite: Optional[int] = None,
                    signer: Optional[v2.SignerKey] = None,
                    signer_recipient_kids: Optional[Iterable[bytes]] = None,
                    pad: bool = False, anonymous: bool = False, ts_ms: Optional[int] = None,
                    verify_with: Optional[Sequence[v2.Identity]] = None) -> bytes:
    """One-shot `reseal_v1_to_v2_stream`; returns the v2 draft envelope.

    `verify_with`: v2 identities (at least one of the new recipients). When
    given, the new envelope is opened with them before it is returned and its
    plaintext compared with the v1 plaintext; any failure raises (the v2
    error, or `ResealVerificationError`). Use it in batch migrations so that a
    v1 original is never retired on the strength of an envelope nobody opened.
    With `signer`, the check also requires the new signature to verify
    under the signer's public key.
    """
    out = io.BytesIO()
    want = _reseal(env_v1, out, priv_v1, recipients_v2, expected_ad, ad, profile, v1_suite,
                   signer, signer_recipient_kids, pad, anonymous, ts_ms)
    env_v2 = out.getvalue()
    if verify_with is not None:
        v2_ad = bytes(expected_ad) if ad is None else bytes(ad)
        trusted = None if signer is None else [signer.public_key]
        got, _ = v2.open_envelope(env_v2, list(verify_with), v2_ad,
                                  trusted_signers=trusted, require_signer=signer is not None)
        if not hmac.compare_digest(hashlib.sha512(got).digest(), want):
            raise ResealVerificationError("re-sealed envelope does not open to the v1 plaintext")
    return env_v2
