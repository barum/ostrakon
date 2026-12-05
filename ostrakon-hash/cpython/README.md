# ostrakon-hash/cpython/

Placeholder for a standalone CPython extension binding for OstrakonHash. Working OstrakonHash
bindings already exist; they ship inside the OstrakonID extension (below).

## Current state

OstrakonHash bindings are not yet a standalone extension. They ship inside
[`ostrakon-id/cpython/ostrakon_id_ext.c`](../../ostrakon-id/cpython/ostrakon_id_ext.c),
which currently exposes both OstrakonID and OstrakonHash from a single module
called `ostrakon_id_ext`.

This is a known inconsistency with the rest of the monorepo (every other
language has cleanly separated bindings under `ostrakon-id/<lang>/` and
`ostrakon-hash/<lang>/`). It is kept on purpose.

## Status: not implemented, not scheduled

A standalone `ostrakon_hash_ext` is **not implemented and not scheduled**.
Under the port-tier rule it would be a conformance-only port, and
conformance-only ports receive no new behaviour; see
[docs/NOT-DOING.md](../../docs/NOT-DOING.md) for the reopen condition and the
[support table](../../SECURITY.md#support-table) for per-port status.

All CPython-level testing of OstrakonHash goes through `ostrakon_id_ext`.
