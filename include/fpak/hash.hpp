#pragma once

/// @file hash.hpp
/// @brief Zero-allocation constexpr FNV-1a 64-bit, IEEE 802.3 CRC-32, SHA-256, and HMAC-SHA256.

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>
#include <type_traits>

namespace fpak {

  inline constexpr uint64_t kFnv1a64OffsetBasis = 14695981039346656037ull;
  inline constexpr uint64_t kFnv1a64Prime = 1099511628211ull;

  /// @brief Compile-time and runtime 64-bit FNV-1a hash.
  [[nodiscard]] constexpr uint64_t fnv1a64(std::string_view name) noexcept {
    uint64_t h = kFnv1a64OffsetBasis;
    for (const char ch : name) {
      h ^= static_cast<uint64_t>(static_cast<uint8_t>(ch));
      h *= kFnv1a64Prime;
    }
    return h;
  }

  namespace detail {

    [[nodiscard]] consteval std::array<std::array<uint32_t, 256>, 4> buildCrc32Tables() noexcept {
      std::array<std::array<uint32_t, 256>, 4> tables{};
      for (uint32_t i = 0; i < 256u; ++i) {
        uint32_t c = i;
        for (int bit = 0; bit < 8; ++bit) {
          const uint32_t mask = static_cast<uint32_t>(-static_cast<int32_t>(c & 1u));
          c = (c >> 1u) ^ (0xEDB88320u & mask);
        }
        tables[0][i] = c;
      }
      for (std::size_t t = 1u; t < 4u; ++t) {
        for (uint32_t i = 0; i < 256u; ++i) {
          const uint32_t prev = tables[t - 1u][i];
          tables[t][i] = (prev >> 8u) ^ tables[0][prev & 0xFFu];
        }
      }
      return tables;
    }

    inline constexpr std::array<std::array<uint32_t, 256>, 4> kCrc32Tables = buildCrc32Tables();

    [[nodiscard]] constexpr uint32_t byteswap32(uint32_t v) noexcept {
#if defined(__cpp_lib_byteswap) && __cpp_lib_byteswap >= 202110L
      return std::byteswap(v);
#else
      return ((v & 0x000000FFu) << 24u) | ((v & 0x0000FF00u) << 8u) | ((v & 0x00FF0000u) >> 8u) |
             ((v & 0xFF000000u) >> 24u);
#endif
    }

    [[nodiscard]] constexpr uint32_t readLe32(const uint8_t* p) noexcept {
      if (!std::is_constant_evaluated()) {
        uint32_t w = 0u;
        std::memcpy(&w, p, sizeof(w));
        if constexpr (std::endian::native == std::endian::big) {
          w = byteswap32(w);
        }
        return w;
      }
      return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8u) | (static_cast<uint32_t>(p[2]) << 16u) |
             (static_cast<uint32_t>(p[3]) << 24u);
    }

    [[nodiscard]] constexpr uint32_t rotr32(uint32_t x, uint32_t n) noexcept {
      return (x >> n) | (x << (32u - n));
    }

    [[nodiscard]] constexpr uint32_t readBe32(const uint8_t* p) noexcept {
      return (static_cast<uint32_t>(p[0]) << 24u) | (static_cast<uint32_t>(p[1]) << 16u) |
             (static_cast<uint32_t>(p[2]) << 8u) | static_cast<uint32_t>(p[3]);
    }

  }  // namespace detail

  /// @brief Standard IEEE 802.3 CRC-32 (constexpr-ready, slicing-by-4, zero heap allocations).
  [[nodiscard]] constexpr uint32_t crc32(std::span<const uint8_t> data) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    std::size_t i = 0u;
    const std::size_t len = data.size();
    const uint8_t* ptr = data.data();
    while (i + 4u <= len) {
      crc ^= detail::readLe32(ptr + i);
      crc = detail::kCrc32Tables[3][crc & 0xFFu] ^ detail::kCrc32Tables[2][(crc >> 8u) & 0xFFu] ^
            detail::kCrc32Tables[1][(crc >> 16u) & 0xFFu] ^ detail::kCrc32Tables[0][(crc >> 24u) & 0xFFu];
      i += 4u;
    }
    while (i < len) {
      const uint8_t idx = static_cast<uint8_t>(crc ^ ptr[i]);
      crc = (crc >> 8u) ^ detail::kCrc32Tables[0][idx];
      ++i;
    }
    return ~crc;
  }

  /// @brief Zero-allocation stack-only FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256 implementation.
  class Sha256 {
   public:
    static constexpr std::size_t kDigestSize = 32;
    static constexpr std::size_t kBlockSize = 64;

    constexpr Sha256() noexcept {
      reset();
    }

    constexpr void reset() noexcept {
      state_ = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
      bit_len_ = 0u;
      buf_len_ = 0u;
    }

    constexpr void update(std::span<const uint8_t> data) noexcept {
      const uint8_t* ptr = data.data();
      std::size_t remaining = data.size();
      if (buf_len_ > 0u && remaining > 0u) {
        const std::size_t take = std::min(kBlockSize - buf_len_, remaining);
        if (!std::is_constant_evaluated()) {
          std::memcpy(buf_.data() + buf_len_, ptr, take);
        } else {
          for (std::size_t i = 0u; i < take; ++i) {
            buf_[buf_len_ + i] = ptr[i];
          }
        }
        buf_len_ += take;
        ptr += take;
        remaining -= take;
        if (buf_len_ == kBlockSize) {
          compress(buf_.data());
          bit_len_ += 512u;
          buf_len_ = 0u;
        }
      }
      while (remaining >= kBlockSize) {
        compress(ptr);
        bit_len_ += 512u;
        ptr += kBlockSize;
        remaining -= kBlockSize;
      }
      if (remaining > 0u) {
        if (!std::is_constant_evaluated()) {
          std::memcpy(buf_.data() + buf_len_, ptr, remaining);
        } else {
          for (std::size_t i = 0u; i < remaining; ++i) {
            buf_[buf_len_ + i] = ptr[i];
          }
        }
        buf_len_ += remaining;
      }
    }

    [[nodiscard]] constexpr std::array<uint8_t, kDigestSize> finalize() noexcept {
      bit_len_ += static_cast<uint64_t>(buf_len_) * 8u;
      buf_[buf_len_++] = 0x80u;
      if (buf_len_ > 56u) {
        while (buf_len_ < kBlockSize) {
          buf_[buf_len_++] = 0u;
        }
        compress(buf_.data());
        buf_len_ = 0u;
      }
      while (buf_len_ < 56u) {
        buf_[buf_len_++] = 0u;
      }
      for (int i = 7; i >= 0; --i) {
        buf_[buf_len_++] = static_cast<uint8_t>((bit_len_ >> (i * 8)) & 0xFFu);
      }
      compress(buf_.data());

      std::array<uint8_t, kDigestSize> out{};
      for (std::size_t i = 0u; i < 8u; ++i) {
        out[i * 4u + 0u] = static_cast<uint8_t>((state_[i] >> 24u) & 0xFFu);
        out[i * 4u + 1u] = static_cast<uint8_t>((state_[i] >> 16u) & 0xFFu);
        out[i * 4u + 2u] = static_cast<uint8_t>((state_[i] >> 8u) & 0xFFu);
        out[i * 4u + 3u] = static_cast<uint8_t>(state_[i] & 0xFFu);
      }
      return out;
    }

    [[nodiscard]] static constexpr std::array<uint8_t, kDigestSize> hash(std::span<const uint8_t> data) noexcept {
      Sha256 ctx;
      ctx.update(data);
      return ctx.finalize();
    }

    [[nodiscard]] static constexpr std::array<uint8_t, kDigestSize> hmac(std::span<const uint8_t> key,
                                                                         std::span<const uint8_t> data) noexcept {
      std::array<uint8_t, kBlockSize> key_block{};
      if (key.size() > kBlockSize) {
        const auto hashed = hash(key);
        for (std::size_t i = 0u; i < kDigestSize; ++i) {
          key_block[i] = hashed[i];
        }
      } else {
        for (std::size_t i = 0u; i < key.size(); ++i) {
          key_block[i] = key[i];
        }
      }

      std::array<uint8_t, kBlockSize> ipad{};
      std::array<uint8_t, kBlockSize> opad{};
      for (std::size_t i = 0u; i < kBlockSize; ++i) {
        ipad[i] = static_cast<uint8_t>(key_block[i] ^ 0x36u);
        opad[i] = static_cast<uint8_t>(key_block[i] ^ 0x5cu);
      }

      Sha256 inner;
      inner.update(ipad);
      inner.update(data);
      const auto inner_digest = inner.finalize();

      Sha256 outer;
      outer.update(opad);
      outer.update(inner_digest);
      return outer.finalize();
    }

    [[nodiscard]] static constexpr bool constantTimeEquals(std::span<const uint8_t> a,
                                                           std::span<const uint8_t> b) noexcept {
      if (a.size() != b.size()) {
        return false;
      }
      uint8_t diff = 0u;
      for (std::size_t i = 0u; i < a.size(); ++i) {
        diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(a[i] ^ b[i]));
      }
      return diff == 0u;
    }

   private:
    static constexpr std::array<uint32_t, 64> kRoundConstants = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

    constexpr void compress(const uint8_t* block) noexcept {
      std::array<uint32_t, 64> w{};
      for (std::size_t i = 0u; i < 16u; ++i) {
        w[i] = detail::readBe32(block + i * 4u);
      }
      for (std::size_t i = 16u; i < 64u; ++i) {
        const uint32_t s0 = detail::rotr32(w[i - 15u], 7u) ^ detail::rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        const uint32_t s1 = detail::rotr32(w[i - 2u], 17u) ^ detail::rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
      }

      uint32_t a = state_[0];
      uint32_t b = state_[1];
      uint32_t c = state_[2];
      uint32_t d = state_[3];
      uint32_t e = state_[4];
      uint32_t f = state_[5];
      uint32_t g = state_[6];
      uint32_t h = state_[7];

      for (std::size_t i = 0u; i < 64u; ++i) {
        const uint32_t s1 = detail::rotr32(e, 6u) ^ detail::rotr32(e, 11u) ^ detail::rotr32(e, 25u);
        const uint32_t ch = (e & f) ^ (~e & g);
        const uint32_t temp1 = h + s1 + ch + kRoundConstants[i] + w[i];
        const uint32_t s0 = detail::rotr32(a, 2u) ^ detail::rotr32(a, 13u) ^ detail::rotr32(a, 22u);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t temp2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
      }

      state_[0] += a;
      state_[1] += b;
      state_[2] += c;
      state_[3] += d;
      state_[4] += e;
      state_[5] += f;
      state_[6] += g;
      state_[7] += h;
    }

    std::array<uint32_t, 8> state_{};
    std::array<uint8_t, kBlockSize> buf_{};
    uint64_t bit_len_{0u};
    std::size_t buf_len_{0u};
  };

}  // namespace fpak
