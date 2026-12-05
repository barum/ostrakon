# SPDX-License-Identifier: Apache-2.0

"""Post-quantum channel check for remote custodians (TSEAL-00081, TPQ.3).

EXAMPLE CODE, not part of the OstrakonSeal library. A remote decapsulator
receives the KEM ciphertext and returns the shared secret over the network;
whoever records that session and later breaks its key exchange can open every
envelope opened over it. So a back end refuses to send a request unless the
TLS 1.3 handshake actually negotiated a post-quantum key exchange, and reports
the refusal as `CustodyError` (retryable, never `DecryptionError`).

Needs Python >= 3.15 (`SSLSocket.group()`, `SSLContext.set_groups()`) linked
against OpenSSL >= 3.5 (ML-KEM TLS groups). On an older stack `group()` is
missing and every request fails closed.
"""
from __future__ import annotations

import http.client
import ssl
import urllib.parse
from typing import Mapping, Optional

from ostrakon_seal_v2 import CustodyError

# TLS 1.3 groups that carry ML-KEM (hybrid first, then pure). MLKEM512 is
# below the category this format targets and is not accepted.
PQ_GROUPS = frozenset({
    "SecP384r1MLKEM1024", "X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM1024", "MLKEM768",
})
# What the client offers, most preferred first. Offering only post-quantum
# groups is the first line; the post-handshake check below is the one that
# counts, because a proxy or another stack can still end up classical.
OFFERED_GROUPS = "SecP384r1MLKEM1024:X25519MLKEM768"

MAX_REPLY = 64 * 1024


def pq_client_context(cafile: Optional[str] = None, cadata: Optional[str] = None) -> ssl.SSLContext:
    """A verifying TLS 1.3 client context that offers only ML-KEM groups."""
    ctx = ssl.create_default_context(cafile=cafile, cadata=cadata)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if not hasattr(ctx, "set_groups"):
        raise CustodyError("this Python cannot select TLS groups (needs 3.15+); refusing")
    ctx.set_groups(OFFERED_GROUPS)
    return ctx


def negotiated_group(sock) -> Optional[str]:
    group = getattr(sock, "group", None)
    return group() if callable(group) else None


class PQHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that closes and raises CustodyError right after the
    handshake, before any request byte is sent, unless the negotiated group
    is in PQ_GROUPS."""

    def connect(self) -> None:
        super().connect()
        group = negotiated_group(self.sock)
        if group not in PQ_GROUPS:
            self.close()
            raise CustodyError(f"custodian channel negotiated non-post-quantum TLS group {group!r}; refusing")


def post(url: str, body: bytes, headers: Mapping[str, str], context: ssl.SSLContext,
         timeout: float = 10.0) -> bytes:
    """POST `body` to an https URL over a verified post-quantum channel and
    return the 200 reply body. Every failure is CustodyError."""
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        raise CustodyError("custodian URL must be https")
    conn = PQHTTPSConnection(u.hostname, u.port or 443, context=context, timeout=timeout)
    try:
        conn.request("POST", u.path + (f"?{u.query}" if u.query else ""), body=body, headers=dict(headers))
        resp = conn.getresponse()
        data = resp.read(MAX_REPLY + 1)
        if resp.status != 200:
            raise CustodyError(f"custodian answered HTTP {resp.status}")
        if len(data) > MAX_REPLY:
            raise CustodyError("custodian reply too large")
        return data
    except CustodyError:
        raise
    except (OSError, http.client.HTTPException) as e:   # ssl.SSLError is an OSError
        raise CustodyError(f"custodian transport failed: {type(e).__name__}: {e}") from e
    finally:
        conn.close()
