# ostrakon-hash/c

C reference implementation of OstrakonHash — the 73-byte SHAKE-256 content hash format (variant `0x03`).
The whitepaper at [../latex/](../latex/) is normative; the Python reference at
[../python/ostrakon_hash.py](../python/ostrakon_hash.py) is the readable canonical source.

**Support status:** **Tier 1** port for OstrakonHash. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

SHAKE-256 comes from the shared vendored Keccak in [../../common/c/keccak.c](../../common/c/keccak.c) —
never re-vendored inside this project, per the umbrella supply-chain invariants. No other dependencies.

## Build / test

```bash
cd ostrakon-hash/c
make
make test
```

## Generator never stalls (TESS-00054, TID-00031)

- `ostrakon_hash_new` reads the clock once per call. A reading at or behind `last_ts` stays on
  `last_ts` and increments the counter. Counter exhaustion emits at `last_ts + 1` with counter 0,
  without consulting the clock, so it never spins.
- A reading below 0 (pre-1970) or above `OSTRAKON_HASH_MAX_TIMESTAMP_MS`, and exhaustion at that
  maximum, return `OSTRAKON_HASH_E_CLOCK_RANGE`. The generator and `out` stay unchanged.
- `ostrakon_hash_lead_ms(g)` returns `max(0, last_ts − now)`.
- Test clock: `ostrakon_hash_set_clock_for_testing(fn, ctx)` routes every read through a
  function-pointer call that cannot be hoisted at -O3. `fn = NULL` restores the real clock. The
  `ostrakon_hash_set_now_ms_for_testing` and `_step_for_testing` setters still work and are built on
  the same hook. All three exist only with `-DOSTRAKON_HASH_TEST_HOOKS` (TESS-00062);
  `libostrakon_hash.a` does not contain them.

## Install / consumption

The library is **publish-ready but not distributed as a system package** — see the posture record at
[docs/decisions/2026-06-10-distribution-posture.md](../../docs/decisions/2026-06-10-distribution-posture.md).
Install from a checkout (TESS-00014):

```bash
cd ostrakon-hash/c
make install                          # PREFIX=/usr/local by default
make install PREFIX=/opt/ostrakon      # custom prefix
make install DESTDIR=/tmp/stage       # staged install (packaging)
```

This installs `ostrakon_hash.h` **and** `keccak.h` (the header-only C++ port, an independent implementation, needs `keccak.h`) into
`$(PREFIX)/include/ostrakon/`, `libostrakon_hash.a` (ostrakon_hash.o + keccak.o) into `$(PREFIX)/lib/`, and a
pkg-config file (generated from [ostrakon-hash.pc.in](ostrakon-hash.pc.in)) into `$(PREFIX)/lib/pkgconfig/`.
A downstream program then builds with (the `.pc` `Cflags` point inside `include/ostrakon/`, so include the
header flat — `#include <ostrakon_hash.h>`):

```bash
cc app.c $(pkg-config --cflags --libs ostrakon-hash)
```

Vendoring is equally supported: copy `ostrakon_hash.c`, `ostrakon_hash.h`, and
`../../common/c/keccak.{c,h}` into your tree (the Makefile shows the exact compile lines).
