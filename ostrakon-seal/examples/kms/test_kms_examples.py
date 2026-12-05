# SPDX-License-Identifier: Apache-2.0

"""Tests for the KMS/HSM decapsulator examples (TSEAL-00081, TPQ.3).

Every test runs against a local fake custodian on 127.0.0.1 with a throwaway
ML-DSA-65 certificate; nothing here talks to a real cloud service. The fake
answers the Cloud KMS `decapsulate` and the AWS KMS `DeriveSharedSecret`
request shapes the examples send.

What is checked: a server that negotiates only a classical TLS group is
refused before any request byte is sent (its handler never runs), also when
the client itself offers a classical group; a post-quantum session round-trips
v1 and v2 envelopes; custodian failures surface as the custody class.
"""
from __future__ import annotations

import base64
import datetime
import json
import os
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent.parent / "python")]

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem  # noqa: E402
from cryptography.hazmat.primitives.serialization import (  # noqa: E402
    Encoding, NoEncryption, PrivateFormat, PublicFormat, load_der_public_key)
from cryptography.x509.oid import NameOID  # noqa: E402

import aws_kms  # noqa: E402
import gcp_kms  # noqa: E402
import ostrakon_seal as v1  # noqa: E402
import ostrakon_seal_v2 as v2  # noqa: E402
import pkcs11_hsm  # noqa: E402
import pq_channel  # noqa: E402

AD = b"kms example ad"
KEY_VERSION = "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"

def _has_pq_tls_group() -> bool:
    # get_groups() exists from Python 3.15 but raises NotImplementedError when
    # the interpreter is linked against OpenSSL < 3.5 (e.g. some Linux arm64
    # builds, TESS-00078): that is "no ML-KEM group", not a test error.
    try:
        return "SecP384r1MLKEM1024" in ssl.create_default_context().get_groups()
    except (AttributeError, NotImplementedError):
        return False


pytestmark = pytest.mark.skipif(
    not _has_pq_tls_group(),
    reason="needs Python >= 3.15 on OpenSSL >= 3.5 (ML-KEM TLS groups)")


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    key = mldsa.MLDSA65PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(minutes=1))
         .not_valid_after(now + datetime.timedelta(hours=1))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
         .sign(key, None))
    d = tmp_path_factory.mktemp("cert")
    (d / "cert.pem").write_bytes(c.public_bytes(Encoding.PEM))
    (d / "key.pem").write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    return d / "cert.pem", d / "key.pem", c.public_bytes(Encoding.PEM).decode()


class FakeKMS:
    """One ML-KEM-1024 key (Cloud KMS shape) and one P-384 key (AWS shape)."""

    def __init__(self, cert, groups: str) -> None:
        self.seed = os.urandom(64)
        self.mk = mlkem.MLKEM1024PrivateKey.from_seed_bytes(self.seed)
        self.ek = ec.generate_private_key(ec.SECP384R1())
        self.calls = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.calls.append(self.path)
                if self.path == f"/v1/{KEY_VERSION}:decapsulate":
                    if self.headers.get("Authorization") != "Bearer test-token":
                        return self._reply(403, {})
                    ss = fake.mk.decapsulate(base64.b64decode(body["ciphertext"]))
                    return self._reply(200, {"sharedSecret": base64.b64encode(ss).decode()})
                if self.headers.get("X-Amz-Target") == "TrentService.DeriveSharedSecret":
                    if self.headers.get("X-Test-Signed") != "yes" or body["KeyAgreementAlgorithm"] != "ECDH":
                        return self._reply(400, {})
                    peer = load_der_public_key(base64.b64decode(body["PublicKey"]))
                    ss = fake.ek.exchange(ec.ECDH(), peer)
                    return self._reply(200, {"SharedSecret": base64.b64encode(ss).decode()})
                return self._reply(404, {})

            def _reply(self, status, obj):
                data = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(cert[0], cert[1])
        ctx.set_groups(groups)
        class Server(ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass   # refused handshakes are the point of several tests

        self.server = Server(("127.0.0.1", 0), Handler)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://localhost:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def p02_public(self) -> v2.RecipientPublicKey:
        return v2.RecipientPublicKey.from_bytes(
            v2.PROFILE_MLKEM1024_P384,
            self.mk.public_key().public_bytes_raw()
            + self.ek.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))


@pytest.fixture
def kms_factory(cert):
    servers = []

    def make(groups):
        s = FakeKMS(cert, groups)
        servers.append(s)
        return s

    yield make
    for s in servers:
        s.close()


def _gcp(kms, cadata, context=None):
    return gcp_kms.GoogleCloudKMSDecapsulator(
        KEY_VERSION, lambda: "test-token", endpoint=kms.url,
        context=context or pq_channel.pq_client_context(cadata=cadata))


def _aws(kms, cadata):
    def sign(url, headers, body):
        return {**headers, "X-Test-Signed": "yes"}
    return aws_kms.AWSKMSKeyAgreement("key-1", "local", sign, endpoint=kms.url + "/",
                                      context=pq_channel.pq_client_context(cadata=cadata))


@pytest.mark.parametrize("groups", ["SecP384r1MLKEM1024", "X25519MLKEM768", "SecP384r1MLKEM1024:x25519"])
def test_v2_profile_01_over_pq_tls(kms_factory, cert, groups):
    kms = kms_factory(groups)
    local = v2.Identity.from_seed(v2.PROFILE_MLKEM1024, kms.seed)
    env = v2.seal(b"secret", [local.public_key], AD)
    ident = v2.Identity.from_decapsulator(local.public_key, _gcp(kms, cert[2]))
    assert v2.open_envelope(env, [ident], AD)[0] == b"secret"
    assert len(kms.calls) == 1


def test_v1_over_pq_tls(kms_factory, cert):
    kms = kms_factory("SecP384r1MLKEM1024")
    _, pub = v1.generate_keypair_from_seed(kms.seed)
    env = v1.encrypt(b"v1 secret", pub, associated_data=AD)
    assert v1.decrypt_with_decapsulator(env, _gcp(kms, cert[2]), 0x01, expected_ad=AD) == b"v1 secret"


def test_v2_profile_02_split_custody(kms_factory, cert):
    kms = kms_factory("X25519MLKEM768")
    pk = kms.p02_public()
    env = v2.seal(b"hybrid", [pk], AD, v2.PROFILE_MLKEM1024_P384)
    ident = v2.Identity.from_decapsulator(pk, _gcp(kms, cert[2]), _aws(kms, cert[2]))
    assert v2.open_envelope(env, [ident], AD)[0] == b"hybrid"
    assert len(kms.calls) == 2


def test_classical_server_is_refused(kms_factory, cert):
    kms = kms_factory("x25519:secp384r1")
    local = v2.Identity.from_seed(v2.PROFILE_MLKEM1024, kms.seed)
    env = v2.seal(b"m", [local.public_key], AD)
    ident = v2.Identity.from_decapsulator(local.public_key, _gcp(kms, cert[2]))
    with pytest.raises(v2.CustodyError):
        v2.open_envelope(env, [ident], AD)
    _, pub = v1.generate_keypair_from_seed(kms.seed)
    with pytest.raises(v1.CustodyError):
        v1.decrypt_with_decapsulator(v1.encrypt(b"m", pub, associated_data=AD),
                                     _gcp(kms, cert[2]), 0x01, expected_ad=AD)
    assert kms.calls == []


def test_post_handshake_check_catches_a_classical_fallback(kms_factory, cert):
    # Pinning the offered groups is not enough on its own: a client that also
    # offers a classical group (a library default, a proxy) can end up on it.
    # The check after the handshake refuses before the request is sent.
    kms = kms_factory("x25519")
    ctx = pq_channel.pq_client_context(cadata=cert[2])
    ctx.set_groups("X25519MLKEM768:x25519")
    with pytest.raises(v2.CustodyError, match="non-post-quantum TLS group 'x25519'"):
        _gcp(kms, cert[2], ctx)(bytes(1568))
    assert kms.calls == []


def test_custodian_errors_are_custody_class(kms_factory, cert):
    kms = kms_factory("SecP384r1MLKEM1024")
    local = v2.Identity.from_seed(v2.PROFILE_MLKEM1024, kms.seed)
    env = v2.seal(b"m", [local.public_key], AD)
    bad_token = gcp_kms.GoogleCloudKMSDecapsulator(
        KEY_VERSION, lambda: "wrong", endpoint=kms.url,
        context=pq_channel.pq_client_context(cadata=cert[2]))
    with pytest.raises(v2.CustodyError, match="HTTP 403"):
        v2.open_envelope(env, [v2.Identity.from_decapsulator(local.public_key, bad_token)], AD)
    # Untrusted certificate: the handshake fails, which is also custody.
    with pytest.raises(v2.CustodyError):
        v2.open_envelope(env, [v2.Identity.from_decapsulator(
            local.public_key, _gcp(kms, None, pq_channel.pq_client_context()))], AD)
    with pytest.raises(v2.CustodyError):
        pq_channel.post("http://localhost/", b"", {}, pq_channel.pq_client_context())


@pytest.mark.parametrize("group,ok", [(pkcs11_hsm.LOCAL, True), ("X25519MLKEM768", True),
                                      ("x25519", False), ("MLKEM512", False), (None, False)])
def test_pkcs11_channel_rule(group, ok):
    seed = os.urandom(64)
    sk = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed)
    local = v2.Identity.from_seed(v2.PROFILE_MLKEM1024, seed)
    dec = pkcs11_hsm.PKCS11Decapsulator(sk.decapsulate, channel_group=lambda: group)
    env = v2.seal(b"m", [local.public_key], AD)
    ident = v2.Identity.from_decapsulator(local.public_key, dec)
    if ok:
        assert v2.open_envelope(env, [ident], AD)[0] == b"m"
    else:
        with pytest.raises(v2.CustodyError):
            v2.open_envelope(env, [ident], AD)
