# OstrakonID C reference implementation Makefile.
#
# As of PQCK-00018, ostrakon_id.c delegates its CSPRNG path to
# ../../common/c/random.c::ostrakon_csprng. The Makefile compiles and links
# that as a separate object.

CC      ?= gcc
AR      ?= ar
CFLAGS  ?= -O3 -Wall -Wextra -Wpedantic -Wshadow -std=c11 -fno-plt -DNDEBUG
LDFLAGS ?=

COMMON  := ../../common/c
CFLAGS  += -I$(COMMON)

# Install layout (TESS-00014). Override PREFIX and/or DESTDIR as needed:
#   make install PREFIX=/opt/ostrakon
#   make install DESTDIR=/tmp/stage
VERSION    ?= 1.3.1
PREFIX     ?= /usr/local
INCLUDEDIR  = $(PREFIX)/include/ostrakon
LIBDIR      = $(PREFIX)/lib
PCDIR       = $(LIBDIR)/pkgconfig

all: test_ostrakon_id bench_ostrakon_id

ostrakon_id.o: ostrakon_id.c ostrakon_id.h $(COMMON)/random.h
	$(CC) $(CFLAGS) -c ostrakon_id.c -o ostrakon_id.o

random.o: $(COMMON)/random.c $(COMMON)/random.h
	$(CC) $(CFLAGS) -c $(COMMON)/random.c -o random.o

test_ostrakon_id: test_ostrakon_id.c ostrakon_id.o random.o
	$(CC) $(CFLAGS) test_ostrakon_id.c ostrakon_id.o random.o -o test_ostrakon_id $(LDFLAGS)

bench_ostrakon_id: bench_ostrakon_id.c ostrakon_id.o random.o
	$(CC) $(CFLAGS) bench_ostrakon_id.c ostrakon_id.o random.o -o bench_ostrakon_id $(LDFLAGS)

fuzz_decode: fuzz/fuzz_decode.c ostrakon_id.o random.o
	$(CC) $(CFLAGS) fuzz/fuzz_decode.c ostrakon_id.o random.o -o fuzz_decode $(LDFLAGS)

fuzz: fuzz_decode
	./fuzz_decode

# `make test` runs the suite twice: the optimised build, then an
# AddressSanitizer + UBSan build (TID-00027) that traps any decoder read past
# the terminator of a short string or past an _n length. `make test-plain`
# runs only the first, for toolchains without sanitizer runtimes.
test: test-plain asan-test

test-plain: test_ostrakon_id
	./test_ostrakon_id

asan-test:
	$(CC) -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -Wall -Wextra -std=c11 \
	    -I$(COMMON) test_ostrakon_id.c ostrakon_id.c $(COMMON)/random.c -o test_ostrakon_id_asan
	./test_ostrakon_id_asan; rc=$$?; rm -f test_ostrakon_id_asan; exit $$rc

bench: bench_ostrakon_id
	./bench_ostrakon_id

libostrakon_id.a: ostrakon_id.o random.o
	$(AR) rcs libostrakon_id.a ostrakon_id.o random.o

ostrakon-id.pc: ostrakon-id.pc.in
	sed -e 's|@PREFIX@|$(PREFIX)|g' -e 's|@VERSION@|$(VERSION)|g' ostrakon-id.pc.in > ostrakon-id.pc

install: libostrakon_id.a ostrakon-id.pc
	install -d $(DESTDIR)$(INCLUDEDIR) $(DESTDIR)$(LIBDIR) $(DESTDIR)$(PCDIR)
	install -m 644 ostrakon_id.h $(DESTDIR)$(INCLUDEDIR)/
	install -m 644 libostrakon_id.a $(DESTDIR)$(LIBDIR)/
	install -m 644 ostrakon-id.pc $(DESTDIR)$(PCDIR)/

clean:
	rm -f *.o *.a ostrakon-id.pc test_ostrakon_id test_ostrakon_id_asan bench_ostrakon_id fuzz_decode

.PHONY: all test test-plain asan-test bench clean fuzz install
