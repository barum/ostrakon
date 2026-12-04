# OstrakonID C++ reference Makefile (header-only library).
#
# Consumption: ostrakon_id.hpp is fully self-contained (no link dependency).
# `make install` copies it into $(PREFIX)/include/ostrakon; vendoring the single
# header into a downstream tree is equally supported.

CXX      ?= g++
CXXFLAGS ?= -O3 -Wall -Wextra -Wpedantic -Wshadow -std=c++20 -DNDEBUG
LDFLAGS  ?=

# Install layout (TESS-00014). Override PREFIX and/or DESTDIR as needed.
PREFIX     ?= /usr/local
INCLUDEDIR  = $(PREFIX)/include/ostrakon

all: test_ostrakon_id bench_ostrakon_id

test_ostrakon_id: test_ostrakon_id.cpp ostrakon_id.hpp
	$(CXX) $(CXXFLAGS) test_ostrakon_id.cpp -o test_ostrakon_id $(LDFLAGS)

bench_ostrakon_id: bench_ostrakon_id.cpp ostrakon_id.hpp
	$(CXX) $(CXXFLAGS) bench_ostrakon_id.cpp -o bench_ostrakon_id $(LDFLAGS)

fuzz_decode: fuzz/fuzz_decode.cpp ostrakon_id.hpp
	$(CXX) $(CXXFLAGS) fuzz/fuzz_decode.cpp -o fuzz_decode $(LDFLAGS)

fuzz: fuzz_decode
	./fuzz_decode

test: test_ostrakon_id
	./test_ostrakon_id

bench: bench_ostrakon_id
	./bench_ostrakon_id

install:
	install -d $(DESTDIR)$(INCLUDEDIR)
	install -m 644 ostrakon_id.hpp $(DESTDIR)$(INCLUDEDIR)/

clean:
	rm -f test_ostrakon_id bench_ostrakon_id fuzz_decode *.o

.PHONY: all test bench clean fuzz install
