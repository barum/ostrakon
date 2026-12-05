# ostrakon-hash (Python reference)

Python reference implementation of **OstrakonHash**, a 73-byte content identifier: a 9-byte creation
header (timestamp, variant `0x03`, counter) followed by a 64-byte SHAKE-256 digest that is the content
identity. It is the readable canonical source for the format; the normative specification is the
OstrakonHash whitepaper in the
[project directory](https://github.com/barum/ostrakon/tree/main/ostrakon-hash).

Experimental and not externally reviewed. Package version 0.9.x; see
[docs/versioning.md](https://github.com/barum/ostrakon/blob/main/docs/versioning.md) for how package,
spec and wire versions relate.

## Install

```bash
pip install -e ostrakon-hash/python    # from a checkout of https://github.com/barum/ostrakon
```

Stdlib only (`hashlib.shake_256`). The modules are flat (`ostrakon_hash`, `ostrakon_hash_cli`), so the
package carries no PEP 561 `py.typed` marker.

## Use

```python
import ostrakon_hash

raw = ostrakon_hash.Generator().new(b"content")   # 73 bytes
assert ostrakon_hash.verify(raw, b"content")
text = ostrakon_hash.encode_b64(raw)               # 98 chars, no padding
```

```bash
ostrakon-hash hash FILE     # print the Base64URL OstrakonHash of FILE
ostrakon-hash --version
```

Licensed under Apache-2.0; see `LICENSE` and `NOTICE`.
