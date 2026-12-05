# ostrakon-id/cpp

C++ reference implementation of OstrakonID — the 41-byte sortable identifier (Standard `0x01` + HLC `0x02`
variants), as a **fully self-contained header-only library** ([ostrakon_id.hpp](ostrakon_id.hpp), C++20, no
link dependency). It is an **independent implementation**, not a binding of the C library: it includes
no C source, so a fix in [../c/](../c/) does not reach it. The whitepaper at [../latex/](../latex/) is
normative; the C header at [../c/ostrakon_id.h](../c/ostrakon_id.h) pins the canonical C ABI whose
layout and error codes this header mirrors. Support tier: **conformance-only** (see the
[support table](../../SECURITY.md#support-table)) — it gets no new behaviour and must keep passing the
frozen vectors.

`StandardGenerator` never stalls (TESS-00054, TID-00034): one clock read per `next()`; at or behind
`last_ts` it stays on `last_ts`; counter exhaustion emits at `last_ts + 1` without waiting. A reading
outside `[0, kMaxTimestampMs]` (e.g. pre-1970), or exhaustion at that maximum, throws `ClockRangeError`
(an `OstrakonIdError`) with state unchanged; `lead_ms()` reports how far the generator runs ahead of the
clock. The test clock hook (`set_clock_for_testing(fn, ctx)`, `set_now_ms_for_testing`) exists only with
`-DOSTRAKON_ID_TEST_HOOKS`.

## Build / test / bench

```bash
cd ostrakon-id/cpp
make test
make bench
```

## Install / consumption

The library is **publish-ready but not distributed as a system package** — see the posture record at
[docs/decisions/2026-06-10-distribution-posture.md](../../docs/decisions/2026-06-10-distribution-posture.md).
Two equally supported paths (TESS-00014):

```bash
# 1. Install the header system-wide (or staged)
cd ostrakon-id/cpp
make install                          # → $(PREFIX)/include/ostrakon/ostrakon_id.hpp
make install PREFIX=/opt/ostrakon
make install DESTDIR=/tmp/stage

# 2. Vendor: copy the single header into your tree
cp ostrakon_id.hpp <your-project>/third_party/ostrakon/
```

Then compile with `-I$(PREFIX)/include` (or your vendored path) and `#include <ostrakon/ostrakon_id.hpp>` —
no library to link.
