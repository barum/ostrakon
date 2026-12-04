# ostrakon-hash/cpp

C++ reference implementation of OstrakonHash — the 73-byte SHAKE-256 content hash format (variant `0x03`),
as a header-only wrapper ([ostrakon_hash.hpp](ostrakon_hash.hpp), C++20) over the shared C Keccak from
[../../common/c/](../../common/c/). The whitepaper at [../latex/](../latex/) is normative.

Unlike the fully self-contained OstrakonID C++ header, this header has **one link dependency**: a Keccak
object (`keccak.o`, or any of the static libs below).

## Build / test

```bash
cd ostrakon-hash/cpp
make test
```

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
