# ostrakon-hash/cpp

C++ implementation of OstrakonHash — the 73-byte SHAKE-256 content hash format (variant `0x03`), as a
header-only library ([ostrakon_hash.hpp](ostrakon_hash.hpp), C++20). It is an **independent
implementation** of the format, not a binding of the OstrakonHash C library: layout, encodings,
validation and the (internally locked) generator are reimplemented here; only SHAKE-256 comes from the
shared C Keccak in [../../common/c/](../../common/c/). The whitepaper at [../latex/](../latex/) is
normative. Support tier: **conformance-only** (see the
[support table](../../SECURITY.md#support-table)) — it gets no new behaviour and must keep passing the
frozen vectors.

Unlike the fully self-contained OstrakonID C++ header, this header has **one link dependency**: a Keccak
object (`keccak.o`, or any of the static libs below).

## Build / test

```bash
cd ostrakon-hash/cpp
make test
```

## Generator

`Generator::next` never blocks (TESS-00054, THASH-00016): one clock read per call; a reading at or behind
the last timestamp stays on it and increments the counter; counter exhaustion emits at `last_ts + 1`,
counter 0. A clock reading outside [0, 2^48 − 1] (e.g. a pre-1970 clock), or exhaustion at 2^48 − 1, throws
`ClockRangeError` (derives from `OstrakonHashError`) with the state unchanged. `Generator::lead_ms()`
returns `max(0, last_ts − now)` for alarming. The test clock (`set_clock_for_testing`,
`set_now_ms_for_testing`, `reset_clock_for_testing`) exists only with `-DOSTRAKON_HASH_TEST_HOOKS`.

## Install / consumption

The library is **publish-ready but not distributed as a system package** — see the posture record at
[docs/decisions/2026-06-10-distribution-posture.md](../../docs/decisions/2026-06-10-distribution-posture.md).
Install from a checkout (TESS-00014):

```bash
# Headers: this Makefile installs the .hpp; the sibling C Makefile installs
# ostrakon_hash.h + keccak.h + libostrakon_hash.a + the pkg-config file.
cd ostrakon-hash/c   && make install            # C header + static lib + .pc
cd ../cpp           && make install            # → $(PREFIX)/include/ostrakon/ostrakon_hash.hpp
```

Then compile and link against the installed prefix:

```bash
c++ -std=c++20 app.cpp $(pkg-config --cflags --libs ostrakon-hash)
```

(`libostrakon_hash.a` bundles the Keccak object; `libostrakon_common.a` from
[../../common/c/](../../common/c/) works too.) Vendoring is equally supported: copy `ostrakon_hash.hpp`
plus `../../common/c/keccak.{c,h}` into your tree and compile `keccak.c` as C11.
