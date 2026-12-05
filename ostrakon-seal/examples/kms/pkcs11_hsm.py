# SPDX-License-Identifier: Apache-2.0

"""A PKCS#11 HSM as an ML-KEM-1024 custodian (TSEAL-00081). EXAMPLE CODE.

PKCS#11 3.2 adds ML-KEM (`CKM_ML_KEM`) and `C_DecapsulateKey`, which turns a
ciphertext into a new secret-key object. The OstrakonSeal contract needs the
32 shared-secret bytes, so the template for that object must allow reading
its `CKA_VALUE` (`CKA_SENSITIVE = false`, `CKA_EXTRACTABLE = true`, session
object); the seed itself never leaves the HSM. Python PKCS#11 bindings differ
and few expose 3.2 yet, so this example takes your binding's call as
`decapsulate_key(kem_ct) -> bytes` and adds the channel rule around it.

The channel rule: a network HSM's client talks to the appliance over its own
protocol, and the shared secret crosses it. Pass `channel_group`, a callable
that reports the key exchange the vendor client negotiated (from its API or
configuration), and the call fails closed with CustodyError unless it is a
post-quantum group. For a module attached to this host (PCIe, USB) with no
network hop, pass `channel_group=LOCAL`.

    dec = PKCS11Decapsulator(my_binding_decapsulate, channel_group=LOCAL)
    ident = ostrakon_seal_v2.Identity.from_decapsulator(public_key, dec)
"""
from __future__ import annotations

from typing import Callable

import pq_channel
from ostrakon_seal_v2 import CustodyError

LOCAL = "local"   # an HSM attached to this host: no network channel to check


class PKCS11Decapsulator:
    """Callable `kem_ct -> shared_secret` over a PKCS#11 3.2 ML-KEM-1024 key."""

    def __init__(self, decapsulate_key: Callable[[bytes], bytes], *,
                 channel_group: "Callable[[], str] | str") -> None:
        self.decapsulate_key = decapsulate_key
        self.channel_group = channel_group

    def __call__(self, kem_ct: bytes) -> bytes:
        group = self.channel_group() if callable(self.channel_group) else self.channel_group
        if group != LOCAL and group not in pq_channel.PQ_GROUPS:
            raise CustodyError(f"HSM channel key exchange {group!r} is not post-quantum; refusing")
        return self.decapsulate_key(kem_ct)
