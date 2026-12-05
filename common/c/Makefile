# common/c — shared C primitives for ostrakon projects.
#
# Targets:
#   make test     — build and run common/c self-tests (SHA3-256, HMAC-SHA3-256,
#                   HKDF-SHA3-256 round-trip, CSPRNG smoke) and then `make kat`
#   make sanitize — the same self-tests and the upstream KATs under
#                   AddressSanitizer + UBSan (TESS-00059: catches the
#                   NULL-pointer memcpy UB and out-of-bounds reads the plain
#                   build cannot see; KATs added by THASH-00017); part of
#                   `make test`
#   make kat      — upstream known-answer tests (TESS-00053): NIST ACVP SHA3-256
#                   and SHAKE-256 plus Wycheproof HMAC-SHA3-256 from the pinned
#                   subsets in ../../tools/upstream-vectors/data/
#   make install  — install headers + libostrakon_common.a + pkg-config file
#   make clean    — remove build artifacts
#
# This Makefile is NOT used by consuming projects (ostrakon_id/c, ostrakon_hash/c, ostrakon_seal/c
# build the shared sources directly via -I and explicit -c references). It
# exists so `common/c/` can be independently validated, and (TESS-00014) so the
# shared primitives can be installed standalone for downstream C consumers.

CC     ?= cc
AR     ?= ar
CFLAGS ?= -Wall -Wextra -Wpedantic -std=c11 -O2

# Install layout (TESS-00014). Override PREFIX and/or DESTDIR as needed:
#   make install PREFIX=/opt/ostrakon
#   make install DESTDIR=/tmp/stage
VERSION    ?= 0.9.0
PREFIX     ?= /usr/local
INCLUDEDIR  = $(PREFIX)/include/ostrakon
LIBDIR      = $(PREFIX)/lib
PCDIR       = $(LIBDIR)/pkgconfig

HEADERS := keccak.h hkdf_sha3.h random.h

.PHONY: all test kat sanitize clean install

KAT_DATA ?= ../../tools/upstream-vectors/data

all: test

test_common: test_common.c hkdf_sha3.c random.c hkdf_sha3.h random.h keccak_f1600.h
	$(CC) $(CFLAGS) test_common.c hkdf_sha3.c random.c -o test_common

test: test_common kat sanitize
	./test_common

SAN_FLAGS ?= -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer

test_common_san: test_common.c hkdf_sha3.c random.c hkdf_sha3.h random.h keccak_f1600.h
	$(CC) $(CFLAGS) -O1 -g $(SAN_FLAGS) test_common.c hkdf_sha3.c random.c -o test_common_san

# The upstream KATs under the sanitizers too (THASH-00017): they drive both
# sponges over the shared permutation (keccak_f1600.h) through every rate
# boundary.
test_upstream_kat_san: test_upstream_kat.c keccak.c hkdf_sha3.c keccak.h hkdf_sha3.h keccak_f1600.h
	$(CC) $(CFLAGS) -O1 -g $(SAN_FLAGS) test_upstream_kat.c keccak.c hkdf_sha3.c -o test_upstream_kat_san

sanitize: test_common_san test_upstream_kat_san
	./test_common_san > /dev/null
	./test_upstream_kat_san $(KAT_DATA) > /dev/null
	@echo "PASS common/c self-tests and upstream KATs under ASan+UBSan"

test_upstream_kat: test_upstream_kat.c keccak.c hkdf_sha3.c keccak.h hkdf_sha3.h keccak_f1600.h
	$(CC) $(CFLAGS) test_upstream_kat.c keccak.c hkdf_sha3.c -o test_upstream_kat

kat: test_upstream_kat
	./test_upstream_kat $(KAT_DATA)

keccak.o: keccak.c keccak.h keccak_f1600.h
	$(CC) $(CFLAGS) -c keccak.c -o keccak.o

hkdf_sha3.o: hkdf_sha3.c hkdf_sha3.h keccak_f1600.h
	$(CC) $(CFLAGS) -c hkdf_sha3.c -o hkdf_sha3.o

random.o: random.c random.h
	$(CC) $(CFLAGS) -c random.c -o random.o

libostrakon_common.a: keccak.o hkdf_sha3.o random.o
	$(AR) rcs libostrakon_common.a keccak.o hkdf_sha3.o random.o

ostrakon-common.pc: ostrakon-common.pc.in
	sed -e 's|@PREFIX@|$(PREFIX)|g' -e 's|@VERSION@|$(VERSION)|g' ostrakon-common.pc.in > ostrakon-common.pc

install: libostrakon_common.a ostrakon-common.pc
	install -d $(DESTDIR)$(INCLUDEDIR) $(DESTDIR)$(LIBDIR) $(DESTDIR)$(PCDIR)
	install -m 644 $(HEADERS) $(DESTDIR)$(INCLUDEDIR)/
	install -m 644 libostrakon_common.a $(DESTDIR)$(LIBDIR)/
	install -m 644 ostrakon-common.pc $(DESTDIR)$(PCDIR)/

clean:
	rm -f test_common test_common_san test_upstream_kat test_upstream_kat_san *.o *.a ostrakon-common.pc
