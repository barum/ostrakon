# OstrakonHash C reference implementation Makefile.
#
# Depends on shared Keccak/SHAKE-256 primitives from ../../common/c/.

CC      ?= gcc
AR      ?= ar
CFLAGS  ?= -O3 -Wall -Wextra -Wpedantic -Wshadow -std=c11 -fno-plt -DNDEBUG
LDFLAGS ?=

COMMON  := ../../common/c

CFLAGS += -I$(COMMON)

# Install layout (TESS-00014). Override PREFIX and/or DESTDIR as needed:
#   make install PREFIX=/opt/ostrakon
#   make install DESTDIR=/tmp/stage
VERSION    ?= 1.3.1
PREFIX     ?= /usr/local
INCLUDEDIR  = $(PREFIX)/include/ostrakon
LIBDIR      = $(PREFIX)/lib
PCDIR       = $(LIBDIR)/pkgconfig

all: test_ostrakon_hash

keccak.o: $(COMMON)/keccak.c $(COMMON)/keccak.h
	$(CC) $(CFLAGS) -c $(COMMON)/keccak.c -o keccak.o

ostrakon_hash.o: ostrakon_hash.c ostrakon_hash.h $(COMMON)/keccak.h
	$(CC) $(CFLAGS) -c ostrakon_hash.c -o ostrakon_hash.o

# The unit test links a separate build with OSTRAKON_HASH_TEST_HOOKS (the
# clock override, TESS-00062); ostrakon_hash.o and the library never have it.
ostrakon_hash_testhooks.o: ostrakon_hash.c ostrakon_hash.h $(COMMON)/keccak.h
	$(CC) $(CFLAGS) -DOSTRAKON_HASH_TEST_HOOKS -c ostrakon_hash.c -o ostrakon_hash_testhooks.o

test_ostrakon_hash: test_ostrakon_hash.c ostrakon_hash_testhooks.o keccak.o
	$(CC) $(CFLAGS) -DOSTRAKON_HASH_TEST_HOOKS test_ostrakon_hash.c ostrakon_hash_testhooks.o keccak.o -o test_ostrakon_hash $(LDFLAGS)

test: test_ostrakon_hash
	./test_ostrakon_hash

libostrakon_hash.a: ostrakon_hash.o keccak.o
	$(AR) rcs libostrakon_hash.a ostrakon_hash.o keccak.o

ostrakon-hash.pc: ostrakon-hash.pc.in
	sed -e 's|@PREFIX@|$(PREFIX)|g' -e 's|@VERSION@|$(VERSION)|g' ostrakon-hash.pc.in > ostrakon-hash.pc

# keccak.h is installed alongside ostrakon_hash.h because the header-only C++
# wrapper (../cpp/ostrakon_hash.hpp) includes it.
install: libostrakon_hash.a ostrakon-hash.pc
	install -d $(DESTDIR)$(INCLUDEDIR) $(DESTDIR)$(LIBDIR) $(DESTDIR)$(PCDIR)
	install -m 644 ostrakon_hash.h $(COMMON)/keccak.h $(DESTDIR)$(INCLUDEDIR)/
	install -m 644 libostrakon_hash.a $(DESTDIR)$(LIBDIR)/
	install -m 644 ostrakon-hash.pc $(DESTDIR)$(PCDIR)/

clean:
	rm -f *.o *.a ostrakon-hash.pc test_ostrakon_hash

.PHONY: all test clean install
