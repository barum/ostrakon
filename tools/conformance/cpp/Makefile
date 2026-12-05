# Cross-project C++ conformance runner.
#
# Links the header-only OstrakonID and OstrakonHash libraries plus shared Keccak (C).

CXX      ?= g++
CC       ?= gcc
CXXFLAGS ?= -O3 -Wall -Wextra -Wpedantic -Wshadow -std=c++20 -DNDEBUG
CFLAGS   ?= -O3 -Wall -std=c11
LDFLAGS  ?=

REPO_ROOT       := ../../..
OSTRAKON_ID_DIR   := $(REPO_ROOT)/ostrakon-id/cpp
OSTRAKON_HASH_DIR := $(REPO_ROOT)/ostrakon-hash/cpp
COMMON          := $(REPO_ROOT)/common/c

CXXFLAGS += -I$(OSTRAKON_ID_DIR) -I$(OSTRAKON_HASH_DIR) -I$(COMMON)
# The HLC drift/overflow records pin the clock: enable the OstrakonID test hook
# (set_now_ms_for_testing exists only with this macro; TESS-00062).
CXXFLAGS += -DOSTRAKON_ID_TEST_HOOKS

all: conformance_runner

keccak.o: $(COMMON)/keccak.c $(COMMON)/keccak.h $(COMMON)/keccak_f1600.h
	$(CC) $(CFLAGS) -c $(COMMON)/keccak.c -o keccak.o

conformance_runner: conformance_runner.cpp $(OSTRAKON_ID_DIR)/ostrakon_id.hpp $(OSTRAKON_HASH_DIR)/ostrakon_hash.hpp keccak.o
	$(CXX) $(CXXFLAGS) conformance_runner.cpp keccak.o -o conformance_runner $(LDFLAGS)

clean:
	rm -f conformance_runner *.o

.PHONY: all clean
