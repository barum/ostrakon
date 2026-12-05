# SPDX-License-Identifier: Apache-2.0

"""Report which TLS group a custodian endpoint negotiates (TSEAL-00081, TPQ.3).

EXAMPLE / OPT-IN CHECK. No required CI check runs it: it opens a TLS handshake
to the hosts you name and sends nothing else (no request, no credentials, no
ciphertext). The dispatch-only `kms-endpoint-probe` job of ostrakon-seal.yml
runs it against endpoints.txt (TSEAL-00090).

Use it before deploying a back end, and again after any client or proxy
change, to see whether the post-quantum check in pq_channel.py will pass.

    python3 probe_endpoint.py cloudkms.googleapis.com kms.eu-west-1.amazonaws.com

Exit status 0 only if every host negotiated a group in pq_channel.PQ_GROUPS.
"""
from __future__ import annotations

import argparse
import socket
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent),
                str(Path(__file__).resolve().parents[2] / "python")]

import pq_channel  # noqa: E402


def probe(host: str, port: int, timeout: float) -> str:
    ctx = pq_channel.pq_client_context()
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            return pq_channel.negotiated_group(tls) or "unknown"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("hosts", nargs="+", help="host or host:port")
    ap.add_argument("--timeout", type=float, default=10.0)
    args = ap.parse_args()
    ok = True
    for spec in args.hosts:
        host, _, port = spec.partition(":")
        try:
            group = probe(host, int(port or 443), args.timeout)
        except Exception as e:  # noqa: BLE001 - report and continue
            print(f"{spec}: FAIL ({type(e).__name__}: {e})")
            ok = False
            continue
        good = group in pq_channel.PQ_GROUPS
        ok &= good
        print(f"{spec}: {group} {'post-quantum' if good else 'NOT post-quantum: back ends would refuse'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
