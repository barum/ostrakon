# ostrakon-id/c

C reference implementation of OstrakonID — the 41-byte sortable identifier (Standard `0x01` + HLC `0x02`
variants). Per the authority order in [../CLAUDE.md](../CLAUDE.md), [ostrakon_id.h](ostrakon_id.h) pins the
**canonical ABI** (field offsets, error codes, function signatures); the Python reference at
[../python/ostrakon_id.py](../python/ostrakon_id.py) is the readable canonical source for semantics.

**Support status:** **Tier 1** port for OstrakonID. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

Randomness comes from the shared OS-CSPRNG wrapper in [../../common/c/random.c](../../common/c/random.c)
(`getrandom`/`getentropy`/`BCryptGenRandom`/`/dev/urandom` — no userspace PRNG fallback, per the umbrella
security invariants). No other dependencies.

## Build / test / bench

```bash
cd ostrakon-id/c
make          # builds test + bench binaries
make test     # optimised build, then the same suite under ASan + UBSan
make test-plain   # optimised build only (no sanitizer runtime needed)
make bench
```

## Text decoder contract (TID-00027)

- `ostrakon_id_decode_b64url` / `ostrakon_id_decode_crockford` take a fixed-size array and read it
  left to right, stopping at the first byte outside the alphabet. A NUL-terminated string shorter than
  55 / 66 characters is never read past its terminator and returns `OSTRAKON_ID_E_INVALID_LEN`.
- `ostrakon_id_decode_b64url_n` / `ostrakon_id_decode_crockford_n` take an explicit length, reject any
  `len` other than 55 / 66 with `OSTRAKON_ID_E_INVALID_LEN` before reading, and never read more than
  `len` bytes. Use them for input that is not NUL-terminated.
- All four write `out` only after the whole input validates (characters, pad bits, variant byte). On any
  error `out` is zero-filled.
- The Crockford guard is unchanged: the low 2 bits of the final character must be zero
  (`OSTRAKON_ID_E_PADDING_BITS`).

## Install / consumption

The library is **publish-ready but not distributed as a system package** — see the posture record at
[docs/decisions/2026-06-10-distribution-posture.md](../../docs/decisions/2026-06-10-distribution-posture.md).
Install from a checkout (TESS-00014):

```bash
cd ostrakon-id/c
make install                          # PREFIX=/usr/local by default
make install PREFIX=/opt/ostrakon      # custom prefix
make install DESTDIR=/tmp/stage       # staged install (packaging)
```

This installs `ostrakon_id.h` into `$(PREFIX)/include/ostrakon/`, `libostrakon_id.a` into `$(PREFIX)/lib/`,
and a pkg-config file (generated from [ostrakon-id.pc.in](ostrakon-id.pc.in)) into `$(PREFIX)/lib/pkgconfig/`.
A downstream program then builds with (the `.pc` `Cflags` point inside `include/ostrakon/`, so include the
header flat — `#include <ostrakon_id.h>`):

```bash
cc app.c $(pkg-config --cflags --libs ostrakon-id)
```

Vendoring is equally supported: copy `ostrakon_id.c`, `ostrakon_id.h`, and `../../common/c/random.{c,h}` into
your tree (the Makefile shows the exact compile lines).
