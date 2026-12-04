# TesseraSeal C reference implementation Makefile.
#
# Depends on:
#   - OpenSSL 3.5+ (ML-KEM-1024, AES-256-GCM, ChaCha20-Poly1305, SHAKE-256)
#   - ../../common/c/hkdf_sha3.{h,c}   HMAC-SHA3-256, HKDF-SHA3-256
#   - ../../common/c/tessera_header.h    shared header offsets
#
# OpenSSL discovery: Homebrew on macOS uses openssl@4 (newest), then openssl@3. Linux
# distros usually have system OpenSSL with libssl/libcrypto on the default
# search path. Override via OPENSSL_CFLAGS and OPENSSL_LDFLAGS if needed.

CC      ?= cc
AR      ?= ar
CFLAGS  ?= -O3 -Wall -Wextra -Wpedantic -Wshadow -std=c11 -fno-plt -DNDEBUG
LDFLAGS ?=

COMMON  := ../../common/c
CFLAGS  += -I$(COMMON) -I.

# Install layout (TESS-00014). Override PREFIX and/or DESTDIR as needed:
#   make install PREFIX=/opt/tessera
#   make install DESTDIR=/tmp/stage
# Consumers link OpenSSL 3.5+ themselves (see Libs.private in the .pc file).
VERSION    ?= 1.3.1
PREFIX     ?= /usr/local
INCLUDEDIR  = $(PREFIX)/include/tessera
LIBDIR      = $(PREFIX)/lib
PCDIR       = $(LIBDIR)/pkgconfig

# Detect OpenSSL via, in order:
#   1. caller-provided OPENSSL_PREFIX (highest priority)
#   2. pkg-config if installed
#   3. Homebrew default location on macOS
#   4. plain -lcrypto (works if libssl-dev / openssl-devel is on the system path)
PKG_CONFIG ?= pkg-config

ifdef OPENSSL_PREFIX
  OPENSSL_CFLAGS  ?= -I$(OPENSSL_PREFIX)/include
  OPENSSL_LDFLAGS ?= -L$(OPENSSL_PREFIX)/lib -lcrypto
else ifeq ($(shell command -v $(PKG_CONFIG) >/dev/null 2>&1 && $(PKG_CONFIG) --exists openssl && echo yes),yes)
  OPENSSL_CFLAGS  ?= $(shell $(PKG_CONFIG) --cflags openssl)
  OPENSSL_LDFLAGS ?= $(shell $(PKG_CONFIG) --libs openssl)
else ifneq ($(wildcard /opt/homebrew/opt/openssl@4/include/openssl/evp.h),)
  OPENSSL_CFLAGS  ?= -I/opt/homebrew/opt/openssl@4/include
  OPENSSL_LDFLAGS ?= -L/opt/homebrew/opt/openssl@4/lib -lcrypto
else ifneq ($(wildcard /usr/local/opt/openssl@4/include/openssl/evp.h),)
  OPENSSL_CFLAGS  ?= -I/usr/local/opt/openssl@4/include
  OPENSSL_LDFLAGS ?= -L/usr/local/opt/openssl@4/lib -lcrypto
else ifneq ($(wildcard /opt/homebrew/opt/openssl@3/include/openssl/evp.h),)
  OPENSSL_CFLAGS  ?= -I/opt/homebrew/opt/openssl@3/include
  OPENSSL_LDFLAGS ?= -L/opt/homebrew/opt/openssl@3/lib -lcrypto
else ifneq ($(wildcard /usr/local/opt/openssl@3/include/openssl/evp.h),)
  OPENSSL_CFLAGS  ?= -I/usr/local/opt/openssl@3/include
  OPENSSL_LDFLAGS ?= -L/usr/local/opt/openssl@3/lib -lcrypto
else
  OPENSSL_CFLAGS  ?=
  OPENSSL_LDFLAGS ?= -lcrypto
endif

CFLAGS  += $(OPENSSL_CFLAGS)
LDFLAGS += $(OPENSSL_LDFLAGS)

all: test_tessera_seal

hkdf_sha3.o: $(COMMON)/hkdf_sha3.c $(COMMON)/hkdf_sha3.h
	$(CC) $(CFLAGS) -c $(COMMON)/hkdf_sha3.c -o hkdf_sha3.o

tessera_seal.o: tessera_seal.c tessera_seal.h $(COMMON)/hkdf_sha3.h $(COMMON)/tessera_header.h
	$(CC) $(CFLAGS) -c tessera_seal.c -o tessera_seal.o

test_tessera_seal: test_tessera_seal.c tessera_seal.o hkdf_sha3.o
	$(CC) $(CFLAGS) test_tessera_seal.c tessera_seal.o hkdf_sha3.o -o test_tessera_seal $(LDFLAGS)

bench_tessera_seal: bench_tessera_seal.c tessera_seal.o hkdf_sha3.o
	$(CC) $(CFLAGS) bench_tessera_seal.c tessera_seal.o hkdf_sha3.o -o bench_tessera_seal $(LDFLAGS)

test: test_tessera_seal
	./test_tessera_seal

bench: bench_tessera_seal
	./bench_tessera_seal

# --- Length handling (TSEAL-00051) -----------------------------------------
# Full encrypt/decrypt round trips at INT_MAX +/- 1, UINT32_MAX +/- 1 and the
# 2^32 maximum on sparse mappings. ~9 GiB peak RSS, ~9 minutes;
# opt-in, not part of `make test`.
test-large: test_tessera_seal
	TESSERA_SEAL_LARGE_TESTS=1 ./test_tessera_seal

# ILP32 checks. check-ilp32 needs only a multilib-capable compiler driver
# (freestanding headers): it asserts TESSERA_SEAL_MAX_PLAINTEXT is 2^32 where
# size_t is 32 bits (it was 0 before TSEAL-00051). build-ilp32 compiles the
# library itself with -m32 and needs 32-bit libc headers (gcc-multilib).
check-ilp32:
	$(CC) -m32 -ffreestanding -std=c11 -Wall -Wextra -Wpedantic -Werror -I. -fsyntax-only check_ilp32.c

build-ilp32: check-ilp32
	$(CC) -m32 -std=c11 -Wall -Wextra -Wpedantic -Werror -I$(COMMON) -I. $(OPENSSL_CFLAGS) -fsyntax-only tessera_seal.c
	$(CC) -m32 -std=c11 -Wall -Wextra -Wpedantic -Werror -I$(COMMON) -I. $(OPENSSL_CFLAGS) -fsyntax-only test_tessera_seal.c

# --- Fuzzing (TESS-00016 / TP-096) ------------------------------------------
# libFuzzer + AddressSanitizer harness over peek_header/peek_ad/decrypt.
# Apple's Xcode clang does NOT ship the libFuzzer runtime; Homebrew LLVM
# does, so prefer it when present. Override with: make fuzz FUZZ_CC=...
ifneq ($(wildcard /opt/homebrew/opt/llvm/bin/clang),)
  FUZZ_CC ?= /opt/homebrew/opt/llvm/bin/clang
else
  FUZZ_CC ?= clang
endif
FUZZ_CFLAGS ?= -g -O1 -std=c11 -Wall -Wextra -fsanitize=fuzzer,address -fno-omit-frame-pointer
FUZZ_TIME   ?= 60
FUZZ_RUNS   ?= 50000

fuzz_decrypt: fuzz_decrypt.c tessera_seal.c tessera_seal.h $(COMMON)/hkdf_sha3.c
	$(FUZZ_CC) $(FUZZ_CFLAGS) -I$(COMMON) -I. $(OPENSSL_CFLAGS) \
	    fuzz_decrypt.c tessera_seal.c $(COMMON)/hkdf_sha3.c \
	    -o fuzz_decrypt $(OPENSSL_LDFLAGS)

# Seeds the corpus from the frozen KAT envelopes (read-only; vectors are
# never modified), then runs a wall-clock budget AND an iteration budget.
fuzz: fuzz_decrypt
	mkdir -p fuzz_corpus
	python3 -c 'import json, pathlib; \
	    recs = json.load(open("../conformance/vectors/decrypt.json")); \
	    [pathlib.Path("fuzz_corpus/kat_%s" % r["name"]).write_bytes(bytes.fromhex(r["envelope_hex"])) \
	     for r in recs if r.get("envelope_hex")]'
	./fuzz_decrypt -max_total_time=$(FUZZ_TIME) fuzz_corpus
	./fuzz_decrypt -runs=$(FUZZ_RUNS) fuzz_corpus

libtessera_seal.a: tessera_seal.o hkdf_sha3.o
	$(AR) rcs libtessera_seal.a tessera_seal.o hkdf_sha3.o

tessera-seal.pc: tessera-seal.pc.in
	sed -e 's|@PREFIX@|$(PREFIX)|g' -e 's|@VERSION@|$(VERSION)|g' tessera-seal.pc.in > tessera-seal.pc

install: libtessera_seal.a tessera-seal.pc
	install -d $(DESTDIR)$(INCLUDEDIR) $(DESTDIR)$(LIBDIR) $(DESTDIR)$(PCDIR)
	install -m 644 tessera_seal.h $(DESTDIR)$(INCLUDEDIR)/
	install -m 644 libtessera_seal.a $(DESTDIR)$(LIBDIR)/
	install -m 644 tessera-seal.pc $(DESTDIR)$(PCDIR)/

clean:
	rm -f *.o *.a tessera-seal.pc test_tessera_seal bench_tessera_seal fuzz_decrypt
	rm -rf fuzz_corpus fuzz_decrypt.dSYM crash-* leak-* timeout-* oom-*

.PHONY: all test test-large check-ilp32 build-ilp32 bench clean install fuzz_decrypt fuzz
