# ostrakon-id/cpp

C++ reference implementation of OstrakonID — the 41-byte sortable identifier (Standard `0x01` + HLC `0x02`
variants), as a **fully self-contained header-only library** ([ostrakon_id.hpp](ostrakon_id.hpp), C++20, no
link dependency). It is an **independent implementation**, not a binding of the C library: it includes
no C source, so a fix in [../c/](../c/) does not reach it. The whitepaper at [../latex/](../latex/) is
normative; the C header at [../c/ostrakon_id.h](../c/ostrakon_id.h) pins the canonical C ABI whose
layout and error codes this header mirrors. Support tier: **conformance-only** (see the
[support table](../../SECURITY.md#support-table)) — it gets no new behaviour and must keep passing the
frozen vectors.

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
