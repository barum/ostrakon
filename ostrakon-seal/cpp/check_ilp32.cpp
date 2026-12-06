// SPDX-License-Identifier: Apache-2.0

// check_ilp32.cpp — compile-time checks of the header-only C++ wrappers on a
// 32-bit (ILP32) target (TSEAL-00112, follow-up of TSEAL-00107).
//
// Compiled with `-m32 -fsyntax-only` by `make build-ilp32`, with and without
// OSTRAKON_SEAL_TEST_SEAMS and with -Wconversion -Wsign-conversion -Werror, so
// every size_t / uint64_t conversion inside ostrakon_seal.hpp and
// ostrakon_seal_v2.hpp is checked where size_t is 32 bits; never linked.
// The C-side counterpart is ../c/check_ilp32.c (TSEAL-00051).
#include "ostrakon_seal.hpp"
#include "ostrakon_seal_v2.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>

static_assert(sizeof(std::size_t) == 4, "check_ilp32.cpp must be compiled for a 32-bit target (-m32)");
static_assert(sizeof(OSTRAKON_SEAL_MAX_PLAINTEXT) == 8, "OSTRAKON_SEAL_MAX_PLAINTEXT must be 64-bit typed");
static_assert(OSTRAKON_SEAL_MAX_PLAINTEXT == 4294967296ULL, "OSTRAKON_SEAL_MAX_PLAINTEXT must be 2^32");
// The v2 size constants the wrapper stores as std::size_t must fit it.
static_assert(ostrakon_seal::v2::kRandomAccessMaxRead == OSTRAKON_SEAL_V2_RANDOM_ACCESS_MAX_READ,
              "kRandomAccessMaxRead narrowed on ILP32");
static_assert(ostrakon_seal::v2::kTrailerMaxBytes == OSTRAKON_SEAL_V2_TRAILER_MAX_BYTES,
              "kTrailerMaxBytes narrowed on ILP32");
static_assert(ostrakon_seal::v2::kMaxAdBytes == OSTRAKON_SEAL_V2_MAX_AD_BYTES, "kMaxAdBytes narrowed on ILP32");
static_assert(ostrakon_seal::v2::kP1EpochBundleBytes == OSTRAKON_SEAL_V2_P1_EPOCH_BUNDLE_BYTES,
              "kP1EpochBundleBytes narrowed on ILP32");
// Epoch times stay 64-bit on every target.
static_assert(sizeof(ostrakon_seal::v2::kEpochMaxLifetime) == 8, "epoch lifetime must be 64-bit typed");
