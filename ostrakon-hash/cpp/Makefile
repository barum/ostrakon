# OstrakonHash C++ reference Makefile.
#
# ostrakon_hash.hpp is header-only C++ that wraps the C Keccak implementation
# from ../../common/c/. keccak.o is built from C and linked in.
#
# Consumption: include ostrakon_hash.hpp (which includes keccak.h) and link a
# Keccak object — either keccak.o built here, libostrakon_hash.a, or
# libostrakon_common.a from the sibling C installs. `make install` in ../c
# installs both headers + the static lib; this Makefile installs the .hpp.

CXX      ?= g++
CC       ?= gcc
CXXFLAGS ?= -O3 -Wall -Wextra -Wpedantic -Wshadow -std=c++20 -DNDEBUG
CFLAGS   ?= -O3 -Wall -std=c11
LDFLAGS  ?=

COMMON   := ../../common/c

CXXFLAGS += -I$(COMMON)

# Install layout (TESS-00014). Override PREFIX and/or DESTDIR as needed.
PREFIX     ?= /usr/local
INCLUDEDIR  = $(PREFIX)/include/ostrakon

all: test_ostrakon_hash

keccak.o: $(COMMON)/keccak.c $(COMMON)/keccak.h $(COMMON)/keccak_f1600.h
	$(CC) $(CFLAGS) -c $(COMMON)/keccak.c -o keccak.o

# The unit test compiles the header with the test-only clock hooks
# (TESS-00062); the installed header exposes none unless a consumer defines
# OSTRAKON_HASH_TEST_HOOKS itself.
test_ostrakon_hash: test_ostrakon_hash.cpp ostrakon_hash.hpp keccak.o
	$(CXX) $(CXXFLAGS) -DOSTRAKON_HASH_TEST_HOOKS test_ostrakon_hash.cpp keccak.o -o test_ostrakon_hash $(LDFLAGS)

# `make test` also runs the unit suite under AddressSanitizer + UBSan, with
# the shared Keccak compiled under the same sanitizers (THASH-00017,
# c-family-id-hash-12).
test: test_ostrakon_hash asan-test
	./test_ostrakon_hash

SAN_FLAGS ?= -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer

asan-test:
	$(CC) -O1 -g $(SAN_FLAGS) -Wall -std=c11 -c $(COMMON)/keccak.c -o keccak_asan.o
	$(CXX) -O1 -g $(SAN_FLAGS) -Wall -Wextra -std=c++20 -I$(COMMON) -DOSTRAKON_HASH_TEST_HOOKS \
	    test_ostrakon_hash.cpp keccak_asan.o -o test_ostrakon_hash_asan
	./test_ostrakon_hash_asan > /dev/null; rc=$$?; rm -f test_ostrakon_hash_asan keccak_asan.o; \
	    if [ $$rc -eq 0 ]; then echo "PASS ostrakon-hash C++ unit suite under ASan+UBSan"; fi; exit $$rc

install:
	install -d $(DESTDIR)$(INCLUDEDIR)
	install -m 644 ostrakon_hash.hpp $(DESTDIR)$(INCLUDEDIR)/

clean:
	rm -f test_ostrakon_hash test_ostrakon_hash_asan *.o

.PHONY: all test asan-test clean install
