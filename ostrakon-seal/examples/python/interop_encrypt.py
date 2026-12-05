#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Interop, encrypt side: keypair from seed, encrypt with OstrakonID-as-AD.

Emits four hex lines: keypair seed, AD (an OstrakonID), envelope, plaintext.
The Go side (../go/interop) derives the same keypair from the seed,
decrypts the envelope under the same AD, and asserts the plaintext.
"""
import os

import ostrakon_id
import ostrakon_seal

seed = os.urandom(64)                                # FIPS 203 d || z
priv, pub = ostrakon_seal.generate_keypair_from_seed(seed)
record_id = ostrakon_id.new_hlc()
plaintext = b"sealed in Python, opened in Go"
envelope = ostrakon_seal.encrypt(plaintext, pub, associated_data=record_id)
assert ostrakon_seal.decrypt(envelope, priv, expected_ad=record_id) == plaintext

print(seed.hex())
print(record_id.hex())
print(envelope.hex())
print(plaintext.hex())
