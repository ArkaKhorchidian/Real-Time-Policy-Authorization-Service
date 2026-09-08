// Portable random primitives for deterministic, cross-platform generation.
//
// std::mt19937_64 produces the same sequence on every standard library, but
// std::uniform_int_distribution and std::uniform_real_distribution do NOT — their
// algorithms differ between libc++ (macOS) and libstdc++ (Linux), so a golden
// corpus or synthetic roster generated with them on one platform will not
// reproduce byte for byte on another. These helpers derive their values directly
// from the engine output, so anything built on them is stdlib-independent.
//
// The modulo has a negligible bias for the ranges used here; what matters is
// that the bias is identical everywhere, which the distributions cannot promise.
#pragma once

#include <cstddef>
#include <cstdint>
#include <random>

namespace policy {

/// Uniform double in [0, 1): the top 53 bits of a 64-bit draw scaled by 2^-53.
[[nodiscard]] inline double portable_unit(std::mt19937_64& rng) {
  return static_cast<double>(rng() >> 11) * (1.0 / 9007199254740992.0);  // 2^53
}

/// Uniform integer in [lo, hi] inclusive.
[[nodiscard]] inline std::uint64_t portable_uint(std::mt19937_64& rng, std::uint64_t lo,
                                                 std::uint64_t hi) {
  return lo + rng() % (hi - lo + 1);
}

/// Uniform index in [0, n): for picking an element of an n-sized container.
[[nodiscard]] inline std::size_t portable_index(std::mt19937_64& rng, std::size_t n) {
  return static_cast<std::size_t>(rng() % n);
}

/// Uniform int in [lo, hi] inclusive.
[[nodiscard]] inline int portable_int(std::mt19937_64& rng, int lo, int hi) {
  return lo + static_cast<int>(rng() % static_cast<std::uint32_t>(hi - lo + 1));
}

}  // namespace policy
