#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Interop, encode side: emit one Standard OstrakonID in both text forms.

The Go side (../go/interop) decodes both lines and asserts they carry the
same 41 bytes — wire output generated in one language MUST decode
byte-identically in every other.
"""
import ostrakon_id

raw = ostrakon_id.new()
print(ostrakon_id.encode_b64(raw))
print(ostrakon_id.encode_b32(raw))
