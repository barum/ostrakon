# OstrakonSeal C reference implementation Makefile.
#
# Depends on:
#   - OpenSSL 3.5+ (ML-KEM-1024, AES-256-GCM, ChaCha20-Poly1305, SHAKE-256)
#   - ../../common/c/hkdf_sha3.{h,c}   HMAC-SHA3-256, HKDF-SHA3-256
#
# OpenSSL discovery: Homebrew on macOS uses openssl@4 (newest), then openssl@3. Linux
# distros usually have system OpenSSL with libssl/libcrypto on the default
# search path. Override via OPENSSL_CFLAGS and OPENSSL_LDFLAGS if needed.
# Executables built here (test, bench, fuzz) carry an rpath to the OpenSSL
# library directory found, so they start without LD_LIBRARY_PATH when OpenSSL
# lives outside the loader's default path (TSEAL-00075, seal-c-family-3).
# Override with OPENSSL_RPATH= (empty) to drop it.

CC      ?= cc
AR      ?= ar
CFLAGS  ?= -O3 -Wall -Wextra -Wpedantic -Wshadow -std=c11 -fno-plt -DNDEBUG
LDFLAGS ?=

COMMON  := ../../common/c
CFLAGS  += -I$(COMMON) -I.

# Install layout (TESS-00014). Override PREFIX and/or DESTDIR as needed:
#   make install PREFIX=/opt/ostrakon
#   make install DESTDIR=/tmp/stage
# The .pc file names libcrypto >= 3.5 in Requires, so
# `pkg-config --cflags --libs ostrakon-seal` links OpenSSL too (TSEAL-00075).
# VERSION comes from OSTRAKON_SEAL_VERSION_STRING in ostrakon_seal.h.
VERSION    ?= $(shell sed -n 's/^\#define OSTRAKON_SEAL_VERSION_STRING *"\(.*\)"/\1/p' ostrakon_seal.h)
PREFIX     ?= /usr/local
INCLUDEDIR  = $(PREFIX)/include/ostrakon
LIBDIR      = $(PREFIX)/lib
PCDIR       = $(LIBDIR)/pkgconfig

# Detect OpenSSL via, in order:
#   1. caller-provided OPENSSL_PREFIX (highest priority)
#   2. pkg-config if installed
#   3. Homebrew default location on macOS
#   4. plain -lcrypto (works if libssl-dev / openssl-devel is on the system path)
PKG_CONFIG ?= pkg-config
comma := ,

ifdef OPENSSL_PREFIX
  OPENSSL_CFLAGS  ?= -I$(OPENSSL_PREFIX)/include
  OPENSSL_LDFLAGS ?= -L$(OPENSSL_PREFIX)/lib -lcrypto
  OPENSSL_LIBDIR  ?= $(OPENSSL_PREFIX)/lib
else ifeq ($(shell command -v $(PKG_CONFIG) >/dev/null 2>&1 && $(PKG_CONFIG) --exists openssl && echo yes),yes)
  OPENSSL_CFLAGS  ?= $(shell $(PKG_CONFIG) --cflags openssl)
  OPENSSL_LDFLAGS ?= $(shell $(PKG_CONFIG) --libs openssl)
  OPENSSL_LIBDIR  ?= $(shell $(PKG_CONFIG) --variable=libdir openssl)
else ifneq ($(wildcard /opt/homebrew/opt/openssl@4/include/openssl/evp.h),)
  OPENSSL_CFLAGS  ?= -I/opt/homebrew/opt/openssl@4/include
  OPENSSL_LDFLAGS ?= -L/opt/homebrew/opt/openssl@4/lib -lcrypto
  OPENSSL_LIBDIR  ?= /opt/homebrew/opt/openssl@4/lib
else ifneq ($(wildcard /usr/local/opt/openssl@4/include/openssl/evp.h),)
  OPENSSL_CFLAGS  ?= -I/usr/local/opt/openssl@4/include
  OPENSSL_LDFLAGS ?= -L/usr/local/opt/openssl@4/lib -lcrypto
  OPENSSL_LIBDIR  ?= /usr/local/opt/openssl@4/lib
else ifneq ($(wildcard /opt/homebrew/opt/openssl@3/include/openssl/evp.h),)
  OPENSSL_CFLAGS  ?= -I/opt/homebrew/opt/openssl@3/include
  OPENSSL_LDFLAGS ?= -L/opt/homebrew/opt/openssl@3/lib -lcrypto
  OPENSSL_LIBDIR  ?= /opt/homebrew/opt/openssl@3/lib
else ifneq ($(wildcard /usr/local/opt/openssl@3/include/openssl/evp.h),)
  OPENSSL_CFLAGS  ?= -I/usr/local/opt/openssl@3/include
  OPENSSL_LDFLAGS ?= -L/usr/local/opt/openssl@3/lib -lcrypto
  OPENSSL_LIBDIR  ?= /usr/local/opt/openssl@3/lib
else
  OPENSSL_CFLAGS  ?=
  OPENSSL_LDFLAGS ?= -lcrypto
  OPENSSL_LIBDIR  ?=
endif
OPENSSL_RPATH ?= $(if $(strip $(OPENSSL_LIBDIR)),-Wl$(comma)-rpath$(comma)$(strip $(OPENSSL_LIBDIR)))

CFLAGS  += $(OPENSSL_CFLAGS)
LDFLAGS += $(OPENSSL_LDFLAGS) $(OPENSSL_RPATH)

# `all` builds the shipped library object too: the C++ binding and other
# consumers link ostrakon_seal.o, and the test binary no longer pulls it in.
# ostrakon_seal.c compiles ../../common/c/hkdf_sha3.c into itself with
# internal linkage (TSEAL-00075), so ostrakon_seal.o is self-contained and
# exports only the ostrakon_seal_* API. hkdf_sha3.o is still built for
# callers that use the primitives directly (the conformance runner).
all: ostrakon_seal.o ostrakon_seal_v2.o hkdf_sha3.o test_ostrakon_seal test_ostrakon_seal_v2

hkdf_sha3.o: $(COMMON)/hkdf_sha3.c $(COMMON)/hkdf_sha3.h $(COMMON)/keccak_f1600.h
	$(CC) $(CFLAGS) -c $(COMMON)/hkdf_sha3.c -o hkdf_sha3.o

ostrakon_seal.o: ostrakon_seal.c ostrakon_seal.h $(COMMON)/hkdf_sha3.h $(COMMON)/hkdf_sha3.c $(COMMON)/keccak_f1600.h
	$(CC) $(CFLAGS) -c ostrakon_seal.c -o ostrakon_seal.o

# The unit-test binary links a separate build of the library with
# OSTRAKON_SEAL_TEST_SEAMS defined: it adds the derandomised encrypt entry
# points the byte-exact encrypt KATs need (TSEAL-00063) and the clock override
# ostrakon_seal_set_now_ms_for_testing (TESS-00062). The library
# (ostrakon_seal.o, libostrakon_seal.a), the bindings and the conformance
# runner are always built without it, so nothing shipped can reach them.
ostrakon_seal_testseams.o: ostrakon_seal.c ostrakon_seal.h $(COMMON)/hkdf_sha3.h $(COMMON)/hkdf_sha3.c $(COMMON)/keccak_f1600.h
	$(CC) $(CFLAGS) -DOSTRAKON_SEAL_TEST_SEAMS -c ostrakon_seal.c -o ostrakon_seal_testseams.o

test_ostrakon_seal: test_ostrakon_seal.c ostrakon_seal_testseams.o
	$(CC) $(CFLAGS) -DOSTRAKON_SEAL_TEST_SEAMS test_ostrakon_seal.c ostrakon_seal_testseams.o -o test_ostrakon_seal $(LDFLAGS)

# OstrakonSeal v2 DRAFT, profiles 0x01 (TSEAL-00094) and 0x02 (TSEAL-00114): its own object and
# header (ostrakon_seal_v2.{h,c}); the v1 ABI above is untouched. OpenSSL only.
ostrakon_seal_v2.o: ostrakon_seal_v2.c ostrakon_seal_v2.h
	$(CC) $(CFLAGS) -c ostrakon_seal_v2.c -o ostrakon_seal_v2.o

# The v2 unit test links a test-seams build, as v1 does: it adds the fixed
# file key / salt / stanza / signature seal and the Wycheproof HPKE and
# Cobblestone-256 entry points. Nothing shipped contains them. The test reads
# the Wycheproof chunked-encryption ciphertexts zlib-compressed as upstream
# ships them, so it (only it) links zlib.
ostrakon_seal_v2_testseams.o: ostrakon_seal_v2.c ostrakon_seal_v2.h
	$(CC) $(CFLAGS) -DOSTRAKON_SEAL_TEST_SEAMS -c ostrakon_seal_v2.c -o ostrakon_seal_v2_testseams.o

ZLIB_LDFLAGS ?= -lz

test_ostrakon_seal_v2: test_ostrakon_seal_v2.c ostrakon_seal_v2_testseams.o
	$(CC) $(CFLAGS) -DOSTRAKON_SEAL_TEST_SEAMS test_ostrakon_seal_v2.c ostrakon_seal_v2_testseams.o -o test_ostrakon_seal_v2 $(LDFLAGS) $(ZLIB_LDFLAGS)

# The bench also links hkdf_sha3.o: its part_1MB commit row times
# HMAC-SHA3-256 on its own (TSEAL-00089).
bench_ostrakon_seal: bench_ostrakon_seal.c ostrakon_seal.o hkdf_sha3.o
	$(CC) $(CFLAGS) bench_ostrakon_seal.c ostrakon_seal.o hkdf_sha3.o -o bench_ostrakon_seal $(LDFLAGS)

test: test_ostrakon_seal test_ostrakon_seal_v2
	./test_ostrakon_seal
	./test_ostrakon_seal_v2

bench: bench_ostrakon_seal
	./bench_ostrakon_seal

# --- Length handling (TSEAL-00051) -----------------------------------------
# Full encrypt/decrypt round trips at INT_MAX +/- 1, UINT32_MAX +/- 1 and the
# 2^32 maximum on sparse mappings. ~9 GiB peak RSS, ~9 minutes;
# opt-in, not part of `make test`.
test-large: test_ostrakon_seal
	OSTRAKON_SEAL_LARGE_TESTS=1 ./test_ostrakon_seal

# --- Constant-time evidence (TSEAL-00064) ------------------------------------
# Valgrind Memcheck with secrets marked undefined (calibrated by two planted
# leaks) plus callgrind instruction counts across failure classes. Needs
# Valgrind; opt-in, not part of `make test`. See tools/ct/memcheck.sh.
ct:
	bash ../../tools/ct/memcheck.sh

# ILP32 checks. check-ilp32 needs only a multilib-capable compiler driver
# (freestanding headers): it asserts OSTRAKON_SEAL_MAX_PLAINTEXT is 2^32 where
# size_t is 32 bits (it was 0 before TSEAL-00051). build-ilp32 compiles the
# library itself with -m32 and needs 32-bit libc headers (gcc-multilib).
check-ilp32:
	$(CC) -m32 -ffreestanding -std=c11 -Wall -Wextra -Wpedantic -Werror -I. -fsyntax-only check_ilp32.c

build-ilp32: check-ilp32
	$(CC) $(CFLAGS) -m32 -Werror -fsyntax-only ostrakon_seal.c
	$(CC) $(CFLAGS) -m32 -Werror -DOSTRAKON_SEAL_TEST_SEAMS -fsyntax-only ostrakon_seal.c
	$(CC) $(CFLAGS) -m32 -Werror -DOSTRAKON_SEAL_TEST_SEAMS -fsyntax-only test_ostrakon_seal.c
	$(CC) $(CFLAGS) -m32 -Werror -fsyntax-only ostrakon_seal_v2.c
	$(CC) $(CFLAGS) -m32 -Werror -DOSTRAKON_SEAL_TEST_SEAMS -fsyntax-only ostrakon_seal_v2.c
	$(CC) $(CFLAGS) -m32 -Werror -DOSTRAKON_SEAL_TEST_SEAMS -fsyntax-only test_ostrakon_seal_v2.c

# --- Fuzzing (TESS-00016 / TP-096; known-key seeds TSEAL-00060) ------------
# libFuzzer + AddressSanitizer + UndefinedBehaviorSanitizer harness over
# peek_header/peek_ad/decrypt/decrypt_hybrid. Inputs are
# ctrl || seed || envelope (see fuzz_decrypt.c), so the seed corpus reaches a
# successful decrypt for suites 0x01, 0x02 and 0x06 and the AD comparison.
# UBSan is non-recovering: any report aborts the run like an ASan report.
# Apple's Xcode clang does NOT ship the libFuzzer runtime; Homebrew LLVM
# does, so prefer it when present. Override with: make fuzz FUZZ_CC=...
ifneq ($(wildcard /opt/homebrew/opt/llvm/bin/clang),)
  FUZZ_CC ?= /opt/homebrew/opt/llvm/bin/clang
else
  FUZZ_CC ?= clang
endif
FUZZ_CFLAGS ?= -g -O1 -std=c11 -Wall -Wextra -fsanitize=fuzzer,address,undefined \
               -fno-sanitize-recover=undefined -fno-omit-frame-pointer
FUZZ_TIME   ?= 60
FUZZ_RUNS   ?= 50000
PYTHON      ?= python3

fuzz_decrypt: fuzz_decrypt.c ostrakon_seal.c ostrakon_seal.h $(COMMON)/hkdf_sha3.c $(COMMON)/keccak_f1600.h
	$(FUZZ_CC) $(FUZZ_CFLAGS) -I$(COMMON) -I. $(OPENSSL_CFLAGS) \
	    fuzz_decrypt.c ostrakon_seal.c \
	    -o fuzz_decrypt $(OPENSSL_LDFLAGS) $(OPENSSL_RPATH)

# Seeds the corpus from the frozen KAT records (record seed + envelope;
# read-only, vectors are never modified), then runs a wall-clock budget AND
# an iteration budget. The harness prints one line per suite the first time
# a decrypt succeeds.
fuzz-seeds:
	$(PYTHON) ../conformance/scripts/fuzz_seed_corpus.py fuzz_corpus

fuzz: fuzz_decrypt fuzz-seeds
	UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
	    ./fuzz_decrypt -max_total_time=$(FUZZ_TIME) fuzz_corpus
	UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
	    ./fuzz_decrypt -runs=$(FUZZ_RUNS) fuzz_corpus

# One object: the hash/KDF primitives are internal to it (TSEAL-00075).
libostrakon_seal.a: ostrakon_seal.o ostrakon_seal_v2.o
	rm -f libostrakon_seal.a
	$(AR) rcs libostrakon_seal.a ostrakon_seal.o ostrakon_seal_v2.o

ostrakon-seal.pc: ostrakon-seal.pc.in
	sed -e 's|@PREFIX@|$(PREFIX)|g' -e 's|@VERSION@|$(VERSION)|g' ostrakon-seal.pc.in > ostrakon-seal.pc

install: libostrakon_seal.a ostrakon-seal.pc
	install -d $(DESTDIR)$(INCLUDEDIR) $(DESTDIR)$(LIBDIR) $(DESTDIR)$(PCDIR)
	install -m 644 ostrakon_seal.h ostrakon_seal_v2.h $(DESTDIR)$(INCLUDEDIR)/
	install -m 644 libostrakon_seal.a $(DESTDIR)$(LIBDIR)/
	install -m 644 ostrakon-seal.pc $(DESTDIR)$(PCDIR)/

clean:
	rm -f *.o *.a ostrakon-seal.pc test_ostrakon_seal test_ostrakon_seal_v2 bench_ostrakon_seal fuzz_decrypt
	rm -rf fuzz_corpus fuzz_decrypt.dSYM crash-* leak-* timeout-* oom-*

.PHONY: all test test-large ct check-ilp32 build-ilp32 bench clean install fuzz_decrypt fuzz fuzz-seeds
