#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""OstrakonHash basics: hash content, verify, decode.

Run from the repo root:
    PYTHONPATH=ostrakon-hash/python python3 ostrakon-hash/examples/python/example.py
"""
import ostrakon_hash

content = b"the bytes I want a stable content identifier for"

h = ostrakon_hash.Generator().new(content)    # 73-byte OstrakonHash (variant 0x03)
assert ostrakon_hash.verify(h, content)       # constant-time tail check
assert not ostrakon_hash.verify(h, b"tampered content")

b64 = ostrakon_hash.encode_b64(h)             # 98 chars, canonical wire text
b32 = ostrakon_hash.encode_b32(h)             # 117 chars, human-typable Crockford
assert ostrakon_hash.decode_b64(b64) == h
assert ostrakon_hash.decode_b32(b32) == h

fields = ostrakon_hash.decode(h)
print(f"hash={b64}")
print(f"variant=0x{fields.variant:02x} ts_ms={fields.timestamp_ms} counter={fields.counter}")
