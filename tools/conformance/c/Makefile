# Cross-project C conformance runner.
#
# Reads vectors from BOTH ostrakon-id/conformance/vectors/ and ostrakon-hash/conformance/vectors/
# via a single binary. The runner is test infrastructure, not part of either
# library's normative surface, so it lives under tools/.

CC      ?= gcc
CFLAGS  ?= -O3 -Wall -Wextra -Wpedantic -Wshadow -std=c11 -fno-plt -DNDEBUG
LDFLAGS ?=

REPO_ROOT := ../../..
OSTRAKON_ID_DIR  := $(REPO_ROOT)/ostrakon-id/c
OSTRAKON_HASH_DIR:= $(REPO_ROOT)/ostrakon-hash/c
OSTRAKON_SEAL_DIR := $(REPO_ROOT)/ostrakon-seal/c
COMMON    := $(REPO_ROOT)/common/c

CFLAGS += -I$(OSTRAKON_ID_DIR) -I$(OSTRAKON_HASH_DIR) -I$(OSTRAKON_SEAL_DIR) -I$(COMMON)
# ostrakon_id.c locks its HLC generator with pthread mutexes (TID-00032).
CFLAGS += -pthread

# OpenSSL discovery for ostrakon-seal (mirrors ostrakon-seal/c/Makefile).
PKG_CONFIG ?= pkg-config
ifdef OPENSSL_PREFIX
  OPENSSL_CFLAGS  ?= -I$(OPENSSL_PREFIX)/include
  OPENSSL_LDFLAGS ?= -L$(OPENSSL_PREFIX)/lib -lcrypto
else ifeq ($(shell command -v $(PKG_CONFIG) >/dev/null 2>&1 && $(PKG_CONFIG) --exists openssl && echo yes),yes)
  OPENSSL_CFLAGS  ?= $(shell $(PKG_CONFIG) --cflags openssl)
  OPENSSL_LDFLAGS ?= $(shell $(PKG_CONFIG) --libs openssl)
else ifneq ($(wildcard /opt/homebrew/opt/openssl@3/include/openssl/evp.h),)
  OPENSSL_CFLAGS  ?= -I/opt/homebrew/opt/openssl@3/include
  OPENSSL_LDFLAGS ?= -L/opt/homebrew/opt/openssl@3/lib -lcrypto
else
  OPENSSL_CFLAGS  ?=
  OPENSSL_LDFLAGS ?= -lcrypto
endif

all: conformance_runner ostrakon_seal_runner

# The runner drives HLC scenarios with the OstrakonID clock hook, which exists
# only with OSTRAKON_ID_TEST_HOOKS (TESS-00062); the libraries never have it.
ostrakon_id.o: $(OSTRAKON_ID_DIR)/ostrakon_id.c $(OSTRAKON_ID_DIR)/ostrakon_id.h
	$(CC) $(CFLAGS) -DOSTRAKON_ID_TEST_HOOKS -c $(OSTRAKON_ID_DIR)/ostrakon_id.c -o ostrakon_id.o

ostrakon_hash.o: $(OSTRAKON_HASH_DIR)/ostrakon_hash.c $(OSTRAKON_HASH_DIR)/ostrakon_hash.h $(COMMON)/keccak.h
	$(CC) $(CFLAGS) -c $(OSTRAKON_HASH_DIR)/ostrakon_hash.c -o ostrakon_hash.o

keccak.o: $(COMMON)/keccak.c $(COMMON)/keccak.h
	$(CC) $(CFLAGS) -c $(COMMON)/keccak.c -o keccak.o

# PQCK-00018: ostrakon_id.c now depends on ostrakon_csprng from common/c/random.c.
random.o: $(COMMON)/random.c $(COMMON)/random.h
	$(CC) $(CFLAGS) -c $(COMMON)/random.c -o random.o

conformance_runner: conformance_runner.c ostrakon_id.o ostrakon_hash.o keccak.o random.o
	$(CC) $(CFLAGS) -DOSTRAKON_ID_TEST_HOOKS conformance_runner.c ostrakon_id.o ostrakon_hash.o keccak.o random.o -o conformance_runner $(LDFLAGS)

ostrakon_seal.o: $(OSTRAKON_SEAL_DIR)/ostrakon_seal.c $(OSTRAKON_SEAL_DIR)/ostrakon_seal.h $(COMMON)/hkdf_sha3.h
	$(CC) $(CFLAGS) $(OPENSSL_CFLAGS) -c $(OSTRAKON_SEAL_DIR)/ostrakon_seal.c -o ostrakon_seal.o

hkdf_sha3.o: $(COMMON)/hkdf_sha3.c $(COMMON)/hkdf_sha3.h
	$(CC) $(CFLAGS) -c $(COMMON)/hkdf_sha3.c -o hkdf_sha3.o

ostrakon_seal_runner: ostrakon_seal_runner.c ostrakon_seal.o hkdf_sha3.o
	$(CC) $(CFLAGS) $(OPENSSL_CFLAGS) ostrakon_seal_runner.c ostrakon_seal.o hkdf_sha3.o \
		-o ostrakon_seal_runner $(LDFLAGS) $(OPENSSL_LDFLAGS)

clean:
	rm -f *.o conformance_runner ostrakon_seal_runner

.PHONY: all clean
