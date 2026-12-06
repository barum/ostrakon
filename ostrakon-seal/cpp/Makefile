# OstrakonSeal C++ wrapper Makefile.
#
# Builds against the C reference's self-contained object (../c/ostrakon_seal_testseams.o,
# which compiles common/c/hkdf_sha3.c in, TSEAL-00075) and libcrypto. The C reference is built first via `(cd ../c && make)`.
#
# Consumption: include ostrakon_seal.hpp (which includes ostrakon_seal.h) and
# link libostrakon_seal.a + libcrypto (OpenSSL 3.5+). `make install` in ../c
# installs the C header + static lib + pkg-config file; this Makefile installs
# the .hpp.

CXX      ?= c++
CXXFLAGS ?= -O3 -Wall -Wextra -Wpedantic -std=c++20

# Install layout (TESS-00014). Override PREFIX and/or DESTDIR as needed.
PREFIX     ?= /usr/local
INCLUDEDIR  = $(PREFIX)/include/ostrakon

C_DIR    := ../c
COMMON   := ../../common/c
CXXFLAGS += -I$(C_DIR) -I$(COMMON) -I.

# The test binary carries an rpath to the OpenSSL library directory found,
# so `make test` starts without LD_LIBRARY_PATH (TSEAL-00075, seal-c-family-3).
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
else ifneq ($(wildcard /opt/homebrew/opt/openssl@3/include/openssl/evp.h),)
  OPENSSL_CFLAGS  ?= -I/opt/homebrew/opt/openssl@3/include
  OPENSSL_LDFLAGS ?= -L/opt/homebrew/opt/openssl@3/lib -lcrypto
  OPENSSL_LIBDIR  ?= /opt/homebrew/opt/openssl@3/lib
else
  OPENSSL_CFLAGS  ?=
  OPENSSL_LDFLAGS ?= -lcrypto
  OPENSSL_LIBDIR  ?=
endif
OPENSSL_RPATH ?= $(if $(strip $(OPENSSL_LIBDIR)),-Wl$(comma)-rpath$(comma)$(strip $(OPENSSL_LIBDIR)))

CXXFLAGS += $(OPENSSL_CFLAGS)
LDFLAGS  += $(OPENSSL_LDFLAGS) $(OPENSSL_RPATH)

# The unit test links the C test-seams object (OSTRAKON_SEAL_TEST_SEAMS): it
# carries the clock override set_now_ms_for_testing wraps (TESS-00062). The
# shipped C object ostrakon_seal.o does not. The object is self-contained: it
# compiles common/c/hkdf_sha3.c in with internal linkage (TSEAL-00075).
C_OBJS := $(C_DIR)/ostrakon_seal_testseams.o

# OstrakonSeal v2 DRAFT, profile 0x01 (TSEAL-00107): ostrakon_seal_v2.hpp
# wraps ../c/ostrakon_seal_v2.h. Its unit test links the C v2 test-seams object
# for the epoch clock seam only (ostrakon_seal_v2_test_set_epoch_now). A
# consumer links ostrakon_seal_v2.o (or libostrakon_seal.a) + libcrypto.
C_V2_OBJS := $(C_DIR)/ostrakon_seal_v2_testseams.o

all: test_ostrakon_seal test_ostrakon_seal_v2

$(C_OBJS):
	$(MAKE) -C $(C_DIR) ostrakon_seal_testseams.o

$(C_V2_OBJS): $(C_DIR)/ostrakon_seal_v2.c $(C_DIR)/ostrakon_seal_v2.h
	$(MAKE) -C $(C_DIR) ostrakon_seal_v2_testseams.o

test_ostrakon_seal: test_ostrakon_seal.cpp ostrakon_seal.hpp $(C_OBJS)
	$(CXX) $(CXXFLAGS) -DOSTRAKON_SEAL_TEST_SEAMS test_ostrakon_seal.cpp $(C_OBJS) -o test_ostrakon_seal $(LDFLAGS)

test_ostrakon_seal_v2: test_ostrakon_seal_v2.cpp ostrakon_seal_v2.hpp $(C_V2_OBJS)
	$(CXX) $(CXXFLAGS) -DOSTRAKON_SEAL_TEST_SEAMS test_ostrakon_seal_v2.cpp $(C_V2_OBJS) -o test_ostrakon_seal_v2 $(LDFLAGS)

test: test_ostrakon_seal test_ostrakon_seal_v2
	./test_ostrakon_seal
	./test_ostrakon_seal_v2

# ILP32 compile check (TSEAL-00112, follow-up of TSEAL-00107), the C++
# counterpart of `make -C ../c build-ilp32` (TSEAL-00051, TSEAL-00101).
# Compile-only, never linked: there is no 32-bit OpenSSL. Needs a multilib
# C++ compiler (g++-multilib on Debian/Ubuntu). check_ilp32.cpp includes both
# headers and is compiled with -Wconversion -Wsign-conversion, with and
# without the test seams, so every size_t / uint64_t conversion in the
# wrappers is checked where size_t is 32 bits; the unit tests are compiled
# with their test seams (they call set_now_ms_for_testing and
# v2::test_set_epoch_now, which exist only with OSTRAKON_SEAL_TEST_SEAMS).
ILP32_CXXFLAGS := $(CXXFLAGS) -m32 -Werror
ILP32_CONV     := -Wconversion -Wsign-conversion

build-ilp32:
	$(CXX) $(ILP32_CXXFLAGS) $(ILP32_CONV) -fsyntax-only check_ilp32.cpp
	$(CXX) $(ILP32_CXXFLAGS) $(ILP32_CONV) -DOSTRAKON_SEAL_TEST_SEAMS -fsyntax-only check_ilp32.cpp
	$(CXX) $(ILP32_CXXFLAGS) -DOSTRAKON_SEAL_TEST_SEAMS -fsyntax-only test_ostrakon_seal.cpp
	$(CXX) $(ILP32_CXXFLAGS) -DOSTRAKON_SEAL_TEST_SEAMS -fsyntax-only test_ostrakon_seal_v2.cpp

install:
	install -d $(DESTDIR)$(INCLUDEDIR)
	install -m 644 ostrakon_seal.hpp ostrakon_seal_v2.hpp $(DESTDIR)$(INCLUDEDIR)/

clean:
	rm -f test_ostrakon_seal test_ostrakon_seal_v2

.PHONY: all test clean install build-ilp32
