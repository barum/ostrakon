# SPDX-License-Identifier: Apache-2.0

"""AWS KMS as the P-384 custodian of a v2 profile 0x02 identity (TSEAL-00081).
EXAMPLE CODE.

Profile 0x02 (MLKEM1024-P384) splits custody in two (SPEC-v2.md 14): an
ML-KEM-1024 decapsulator and a P-384 key exchange. This example serves the
P-384 half with the AWS KMS `DeriveSharedSecret` action on an
`ECC_NIST_P384` key agreement key (`KeyAgreementAlgorithm = "ECDH"`, the peer
key as DER SubjectPublicKeyInfo, reply `SharedSecret` = the 48-byte
x-coordinate). The ML-KEM-1024 half comes from a custodian that offers ML-KEM
decapsulation (gcp_kms.py, pkcs11_hsm.py); if AWS KMS offers it for your key,
wire it the same way. Check the action and field names against the current
AWS KMS API reference before use; this example is tested only against a local
fake.

Requests must be SigV4-signed: pass `sign(url, headers, body) -> headers`,
for example built on botocore's `SigV4Auth`. The request goes over
`pq_channel.post`, which refuses (CustodyError) unless the TLS session
negotiated an ML-KEM group.

    exchange = AWSKMSKeyAgreement("arn:aws:kms:...:key/...", "eu-west-1", sign)
    ident = ostrakon_seal_v2.Identity.from_decapsulator(public_key, mlkem_decapsulator, exchange)
"""
from __future__ import annotations

import base64
import json
import ssl
from typing import Callable, Mapping, Optional

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import pq_channel
from ostrakon_seal_v2 import CustodyError

Signer = Callable[[str, Mapping[str, str], bytes], Mapping[str, str]]


class AWSKMSKeyAgreement:
    """Callable `peer_point -> 48-byte P-384 shared secret`."""

    def __init__(self, key_id: str, region: str, sign: Signer, *,
                 endpoint: Optional[str] = None, context: Optional[ssl.SSLContext] = None,
                 timeout: float = 10.0) -> None:
        self.key_id = key_id
        self.url = endpoint or f"https://kms.{region}.amazonaws.com/"
        self.sign = sign
        self.context = context or pq_channel.pq_client_context()
        self.timeout = timeout

    def __call__(self, peer_point: bytes) -> bytes:
        # The library validated the point before calling (issue I2); the
        # conversion to SubjectPublicKeyInfo cannot fail for it.
        spki = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), peer_point).public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        body = json.dumps({"KeyId": self.key_id, "KeyAgreementAlgorithm": "ECDH",
                           "PublicKey": base64.b64encode(spki).decode()}).encode()
        headers = {"Content-Type": "application/x-amz-json-1.1",
                   "X-Amz-Target": "TrentService.DeriveSharedSecret"}
        reply = pq_channel.post(self.url, body, self.sign(self.url, headers, body),
                                self.context, self.timeout)
        try:
            return base64.b64decode(json.loads(reply)["SharedSecret"], validate=True)
        except (ValueError, KeyError, TypeError) as e:
            raise CustodyError(f"malformed AWS KMS reply: {e}") from e
