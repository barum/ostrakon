# SPDX-License-Identifier: Apache-2.0

"""Google Cloud KMS as an ML-KEM-1024 custodian (TSEAL-00081). EXAMPLE CODE.

Uses the Cloud KMS REST method `cryptoKeyVersions.decapsulate` on an
ML-KEM-1024 key version: request `{"ciphertext": base64}`, reply
`{"sharedSecret": base64, ...}`. Check the method and field names against the
current Cloud KMS API reference before use; this example is tested only
against a local fake. The access token comes from your own credentials code
(for example `google.auth`), passed in as a callable.

The request goes over `pq_channel.post`, which refuses (CustodyError) unless
the TLS session negotiated an ML-KEM group.

    dec = GoogleCloudKMSDecapsulator(
        "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", token)
    ident = ostrakon_seal_v2.Identity.from_decapsulator(public_key, dec)        # v2 profile 0x01
    ostrakon_seal.decrypt_with_decapsulator(env, dec, 0x01, expected_ad=ad)   # v1 suite 0x01/0x02
"""
from __future__ import annotations

import base64
import json
import ssl
from typing import Callable, Optional

import pq_channel
from ostrakon_seal_v2 import CustodyError


class GoogleCloudKMSDecapsulator:
    """Callable `kem_ct -> shared_secret` for an ML-KEM-1024 key version."""

    def __init__(self, key_version: str, access_token: Callable[[], str], *,
                 endpoint: str = "https://cloudkms.googleapis.com",
                 context: Optional[ssl.SSLContext] = None, timeout: float = 10.0) -> None:
        self.url = f"{endpoint}/v1/{key_version}:decapsulate"
        self.access_token = access_token
        self.context = context or pq_channel.pq_client_context()
        self.timeout = timeout

    def __call__(self, kem_ct: bytes) -> bytes:
        body = json.dumps({"ciphertext": base64.b64encode(kem_ct).decode()}).encode()
        headers = {"Authorization": f"Bearer {self.access_token()}",
                   "Content-Type": "application/json"}
        reply = pq_channel.post(self.url, body, headers, self.context, self.timeout)
        # The library checks the length (32 bytes) and maps anything else to
        # CustodyError.
        try:
            return base64.b64decode(json.loads(reply)["sharedSecret"], validate=True)
        except (ValueError, KeyError, TypeError) as e:
            raise CustodyError(f"malformed Cloud KMS reply: {e}") from e
