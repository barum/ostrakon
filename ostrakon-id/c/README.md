# ostrakon-id/c

C reference implementation of OstrakonID — the 41-byte sortable identifier (Standard `0x01` + HLC `0x02`
variants). Per the authority order in [../CLAUDE.md](../CLAUDE.md), [ostrakon_id.h](ostrakon_id.h) pins the
**canonical ABI** (field offsets, error codes, function signatures); the Python reference at
[../python/ostrakon_id.py](../python/ostrakon_id.py) is the readable canonical source for semantics.

**Support status:** **Tier 1** port for OstrakonID. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

Randomness comes from the shared OS-CSPRNG wrapper in [../../common/c/random.c](../../common/c/random.c)
(`getrandom` on Linux, `getentropy` on Apple/BSD, `/dev/urandom` on other POSIX systems — one source chosen
at compile time, no runtime fallback, no Windows path and no userspace PRNG, per the umbrella security
invariants). No other dependencies.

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

## Standard generator never stalls (TESS-00054, TID-00031)

- `ostrakon_id_std_new` reads the clock once per call. A reading at or behind `last_ts` stays on
  `last_ts`; counter exhaustion emits at `last_ts + 1` without consulting the clock, so a frozen or
  regressed clock can no longer hang the caller.
- A reading below 0 (pre-1970) or above `OSTRAKON_ID_MAX_TIMESTAMP_MS` (2^48 − 1), and exhaustion at
  that maximum, return `OSTRAKON_ID_E_CLOCK_RANGE`. The generator and `out` stay unchanged.
- `ostrakon_id_std_lead_ms(g)` returns `max(0, last_ts − now)`, so callers can raise an alert when the
  generator runs ahead of the clock.
- Test clock: `ostrakon_id_set_clock_for_testing(fn, ctx)` calls `fn(ctx)` on every read, through a
  function pointer the optimiser cannot fold into a constant. `fn = NULL` restores the real clock.
  `ostrakon_id_set_now_ms_for_testing(v)` still sets a frozen clock, and `UINT64_MAX` restores the real one.
  Both exist only when the translation unit and `ostrakon_id.c` are compiled with
  `-DOSTRAKON_ID_TEST_HOOKS` (TESS-00062); `libostrakon_id.a` does not contain them.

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
your tree (the Makefile shows the exact compile lines). Build with `-pthread`: `ostrakon_id_hlc_new()` locks a
library mutex chosen by the generator's address, so one HLC generator may be shared by many threads
(TID-00032). The Standard generator struct is still caller-synchronized (one per thread). An HLC observation
prefix must carry variant `0x02` (`OSTRAKON_ID_E_UNKNOWN_VARIANT` otherwise).
