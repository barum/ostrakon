#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""OstrakonSeal basics: keygen, encrypt, decrypt with OstrakonID-as-AD.

Run from the repo root:
    PYTHONPATH=ostrakon-id/python:ostrakon-seal/python \
        python3 ostrakon-seal/examples/python/example.py
"""
import ostrakon_id
import ostrakon_seal

priv, pub = ostrakon_seal.generate_keypair()          # suite 0x01 (ML-KEM-1024 + AES-256-GCM)
record_id = ostrakon_id.new_hlc()                     # 41-byte OstrakonID bound as AD
envelope = ostrakon_seal.encrypt(b"the plaintext", pub, associated_data=record_id)
plaintext = ostrakon_seal.decrypt(envelope, priv, expected_ad=record_id)
assert plaintext == b"the plaintext"

hdr = ostrakon_seal.peek_header(envelope)             # structural only — NOT authenticated
print(f"suite=0x{hdr.suite:02x} kem_ct_len={hdr.kem_ct_len} ad_len={hdr.ad_len}")

try:  # rebinding the envelope to a different OstrakonID fails closed
    ostrakon_seal.decrypt(envelope, priv, expected_ad=ostrakon_id.new_hlc())
    raise SystemExit("AD mismatch must not decrypt")
except ostrakon_seal.DecryptionError:
    print("AD mismatch rejected (fail closed)")
