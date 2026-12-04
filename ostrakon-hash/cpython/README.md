# ostrakon-hash/cpython/

Placeholder for a standalone CPython extension binding for OstrakonHash.

## Current state

OstrakonHash bindings are not yet a standalone extension. They ship inside
[`ostrakon-id/cpython/ostrakon_id_ext.c`](../../ostrakon-id/cpython/ostrakon_id_ext.c),
which currently exposes both OstrakonID and OstrakonHash from a single module
called `ostrakon_id_ext`.

This is a known inconsistency with the rest of the monorepo (every other
language has cleanly separated bindings under `ostrakon-id/<lang>/` and
`ostrakon-hash/<lang>/`). It is preserved during the monorepo restructure because
splitting the C extension into `ostrakon_id_ext` + `ostrakon_hash_ext` requires
re-partitioning the module init code and migrating consumer imports — a
follow-up change.

## What goes here when split happens

When `ostrakon_hash_ext` becomes a real extension, this directory will contain:

- `ostrakon_hash_ext.c` — module init + method table (ostrakon_hash-only).
- `setup.py` — builds against `../c/ostrakon_hash.c` and `../../common/c/keccak.c`.
- `test_ostrakon_hash_ext.py`
- `bench_ostrakon_hash_ext.py`

Until then, all CPython-level testing of OstrakonHash goes through `ostrakon_id_ext`.
