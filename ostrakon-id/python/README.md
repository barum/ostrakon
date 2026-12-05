# ostrakon-id (Python reference)

Python reference implementation of **OstrakonID**, a 41-byte time-sortable identifier with a 256-bit
random tail (Standard variant `0x01` and Hybrid-Logical-Clock variant `0x02`). It is the readable
canonical source for the format; the normative specification is the OstrakonID whitepaper in the
[project directory](https://github.com/barum/ostrakon/tree/main/ostrakon-id).

Experimental and not externally reviewed. Package version 0.9.x; see
[docs/versioning.md](https://github.com/barum/ostrakon/blob/main/docs/versioning.md) for how package,
spec and wire versions relate.

## Install

```bash
pip install -e ostrakon-id/python    # from a checkout of https://github.com/barum/ostrakon
```

Stdlib only (randomness from `os.urandom`). The modules are flat (`ostrakon_id`, `ostrakon_id_fast`,
`ostrakon_id_cli`), so the package carries no PEP 561 `py.typed` marker.

## Use

```python
import ostrakon_id

raw = ostrakon_id.new()            # 41 bytes
text = ostrakon_id.encode_b64(raw)  # 55 chars, no padding
```

```bash
ostrakon-id new          # print a Standard OstrakonID in Base64URL
ostrakon-id --version
```

Licensed under Apache-2.0; see `LICENSE` and `NOTICE`.
