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

# `make test` also runs test_hlc_threads.cpp under ThreadSanitizer (TID-00032):
# a shared HLCGenerator with concurrent next() and set_max_drift_ms() must be
# race-free. TSan needs a non-randomised address layout on recent Linux
# kernels, hence `setarch -R` where it works.
#
# It also runs the unit suite under AddressSanitizer + UBSan (THASH-00017,
# c-family-id-hash-12), so an out-of-bounds read or undefined behaviour in
# the decoders fails `make test`.
test: test_ostrakon_id tsan-test asan-test
	./test_ostrakon_id

SAN_FLAGS ?= -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer

asan-test:
	$(CXX) -O1 -g $(SAN_FLAGS) -Wall -Wextra -std=c++20 test_ostrakon_id.cpp -o test_ostrakon_id_asan
	./test_ostrakon_id_asan > /dev/null; rc=$$?; rm -f test_ostrakon_id_asan; \
	    if [ $$rc -eq 0 ]; then echo "PASS ostrakon-id C++ unit suite under ASan+UBSan"; fi; exit $$rc

tsan-test:
	$(CXX) -O1 -g -fsanitize=thread -fno-omit-frame-pointer -pthread -Wall -Wextra -std=c++20 \
	    test_hlc_threads.cpp -o test_hlc_threads_tsan
	if command -v setarch >/dev/null 2>&1 && setarch "$$(uname -m)" -R true 2>/dev/null; then \
	    TSAN_OPTIONS=halt_on_error=1 setarch "$$(uname -m)" -R ./test_hlc_threads_tsan; \
	else TSAN_OPTIONS=halt_on_error=1 ./test_hlc_threads_tsan; fi; rc=$$?; rm -f test_hlc_threads_tsan; exit $$rc

bench: bench_ostrakon_id
	./bench_ostrakon_id

install:
	install -d $(DESTDIR)$(INCLUDEDIR)
	install -m 644 ostrakon_id.hpp $(DESTDIR)$(INCLUDEDIR)/

clean:
	rm -f test_ostrakon_id test_ostrakon_id_asan test_hlc_threads_tsan bench_ostrakon_id fuzz_decode *.o

.PHONY: all test tsan-test asan-test bench clean fuzz install
