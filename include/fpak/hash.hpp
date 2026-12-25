#pragma once

/// @file hash.hpp
/// @brief Zero-allocation FNV-1a 64-bit, IEEE 802.3 CRC-32, and OpenSSL 3 EVP SHA-256 / HMAC-SHA256.

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string_view>
#include <type_traits>

namespace fpak {

  inline constexpr uint64_t kFnv1a64OffsetBasis = 14695981039346656037ull;
  inline constexpr uint64_t kFnv1a64Prime = 1099511628211ull;

  using Hash256 = std::array<uint8_t, 32>;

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

    [[nodiscard]] inline const uint8_t* safeEmptyBytePtr() noexcept {
      static constexpr uint8_t kDummy = 0u;
      return &kDummy;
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

  /// @brief OpenSSL 3 EVP-backed SHA-256 and HMAC-SHA256 wrapper (exception-free, RTTI-free).
  class Sha256 {
   public:
    static constexpr std::size_t kDigestSize = 32;
    static constexpr std::size_t kBlockSize = 64;

    Sha256() noexcept : ctx_(EVP_MD_CTX_new()) {
      reset();
    }

    ~Sha256() noexcept {
      if (ctx_ != nullptr) {
        EVP_MD_CTX_free(ctx_);
        ctx_ = nullptr;
      }
    }

    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;

    Sha256(Sha256&& other) noexcept : ctx_(other.ctx_), ok_(other.ok_) {
      other.ctx_ = nullptr;
      other.ok_ = false;
    }

    Sha256& operator=(Sha256&& other) noexcept {
      if (this != &other) {
        if (ctx_ != nullptr) {
          EVP_MD_CTX_free(ctx_);
        }
        ctx_ = other.ctx_;
        ok_ = other.ok_;
        other.ctx_ = nullptr;
        other.ok_ = false;
      }
      return *this;
    }

    void reset() noexcept {
      ok_ = (ctx_ != nullptr) && (EVP_DigestInit_ex(ctx_, EVP_sha256(), nullptr) == 1);
    }

    void update(std::span<const uint8_t> data) noexcept {
      if (!ok_ || data.empty()) {
        return;
      }
      ok_ = (EVP_DigestUpdate(ctx_, data.data(), data.size()) == 1);
    }

    [[nodiscard]] Hash256 finalize() noexcept {
      Hash256 out{};
      if (!ok_) {
        return out;
      }
      unsigned int out_len = 0u;
      if (EVP_DigestFinal_ex(ctx_, out.data(), &out_len) != 1 || out_len != kDigestSize) {
        out.fill(0u);
      }
      ok_ = false;
      return out;
    }

    [[nodiscard]] static Hash256 hash(std::span<const uint8_t> data) noexcept {
      Hash256 out{};
      unsigned int out_len = 0u;
      const uint8_t* ptr = data.empty() ? detail::safeEmptyBytePtr() : data.data();
      if (EVP_Digest(ptr, data.size(), out.data(), &out_len, EVP_sha256(), nullptr) != 1 || out_len != kDigestSize) {
        out.fill(0u);
      }
      return out;
    }

    [[nodiscard]] static Hash256 hmac(std::span<const uint8_t> key, std::span<const uint8_t> data) noexcept {
      Hash256 out{};
      if (key.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return out;
      }
      unsigned int out_len = 0u;
      const uint8_t* key_ptr = key.empty() ? detail::safeEmptyBytePtr() : key.data();
      const uint8_t* data_ptr = data.empty() ? detail::safeEmptyBytePtr() : data.data();
      if (HMAC(EVP_sha256(), key_ptr, static_cast<int>(key.size()), data_ptr, data.size(), out.data(), &out_len) ==
              nullptr ||
          out_len != kDigestSize) {
        out.fill(0u);
      }
      return out;
    }

    [[nodiscard]] static bool constantTimeEquals(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept {
      if (a.size() != b.size()) {
        return false;
      }
      if (a.empty()) {
        return true;
      }
      return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
    }

   private:
    EVP_MD_CTX* ctx_{nullptr};
    bool ok_{false};
  };

  /// @brief Convenience helper returning HMAC-SHA256 via OpenSSL 3.
  [[nodiscard]] inline Hash256 hmacSha256(std::span<const uint8_t> key, std::span<const uint8_t> data) noexcept {
    return Sha256::hmac(key, data);
  }

  /// @brief Convenience constant-time byte comparison backed by OpenSSL `CRYPTO_memcmp`.
  [[nodiscard]] inline bool constantTimeEqual(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept {
    return Sha256::constantTimeEquals(a, b);
  }

}  // namespace fpak
