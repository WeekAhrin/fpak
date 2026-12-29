#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace fpak_test {

  inline std::span<const uint8_t> asBytes(std::string_view sv) noexcept {
    return {reinterpret_cast<const uint8_t*>(sv.data()), sv.size()};
  }

  inline std::string_view asString(std::span<const uint8_t> bytes) noexcept {
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
  }

  template <std::size_t N>
  std::array<uint8_t, N> hexToBytes(std::string_view hex) {
    auto nibble = [](char c) -> uint8_t {
      if (c >= '0' && c <= '9') {
        return static_cast<uint8_t>(c - '0');
      }
      if (c >= 'a' && c <= 'f') {
        return static_cast<uint8_t>(10 + (c - 'a'));
      }
      return static_cast<uint8_t>(10 + (c - 'A'));
    };
    std::array<uint8_t, N> out{};
    for (std::size_t i = 0; i < N; ++i) {
      out[i] = static_cast<uint8_t>((nibble(hex[i * 2]) << 4u) | nibble(hex[i * 2 + 1]));
    }
    return out;
  }

  inline std::array<uint8_t, 32> hexToDigest(std::string_view hex) {
    return hexToBytes<32>(hex);
  }

  inline std::vector<uint8_t> makePseudoRandomBytes(std::size_t size, uint64_t seed) {
    std::vector<uint8_t> out(size);
    uint64_t state = seed;
    for (std::size_t i = 0; i < size; ++i) {
      // SplitMix64 stream for deterministic high-entropy test data (non-cryptographic).
      state += 0x9e3779b97f4a7c15ull;
      uint64_t z = state;
      z = (z ^ (z >> 30u)) * 0xbf58476d1ce4e5b9ull;
      z = (z ^ (z >> 27u)) * 0x94d049bb133111ebull;
      z = z ^ (z >> 31u);
      out[i] = static_cast<uint8_t>(z & 0xFFu);
    }
    return out;
  }

}  // namespace fpak_test
