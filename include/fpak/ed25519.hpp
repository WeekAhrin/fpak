#pragma once

/// @file ed25519.hpp
/// @brief RFC 8032 Ed25519 signing and verification backed by OpenSSL 3 EVP (ISO C++20/23/26, no exceptions/RTTI).

#include <openssl/evp.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace fpak::ed25519 {

  inline constexpr std::size_t kSeedSize = 32;
  inline constexpr std::size_t kPublicKeySize = 32;
  inline constexpr std::size_t kSignatureSize = 64;

  using Seed = std::array<uint8_t, kSeedSize>;
  using PublicKey = std::array<uint8_t, kPublicKeySize>;
  using Signature = std::array<uint8_t, kSignatureSize>;

  namespace detail {

    [[nodiscard]] inline const uint8_t* safeEmptyBytePtr() noexcept {
      static constexpr uint8_t kDummy = 0u;
      return &kDummy;
    }

    struct EvpPkeyDeleter {
      void operator()(EVP_PKEY* p) const noexcept {
        EVP_PKEY_free(p);
      }
    };

    struct EvpMdCtxDeleter {
      void operator()(EVP_MD_CTX* p) const noexcept {
        EVP_MD_CTX_free(p);
      }
    };

    template <typename T, typename Deleter>
    class ScopedHandle {
     public:
      explicit ScopedHandle(T* ptr = nullptr) noexcept : ptr_(ptr) {
      }
      ~ScopedHandle() noexcept {
        if (ptr_ != nullptr) {
          Deleter{}(ptr_);
        }
      }
      ScopedHandle(const ScopedHandle&) = delete;
      ScopedHandle& operator=(const ScopedHandle&) = delete;

      [[nodiscard]] T* get() const noexcept {
        return ptr_;
      }
      [[nodiscard]] explicit operator bool() const noexcept {
        return ptr_ != nullptr;
      }

     private:
      T* ptr_{nullptr};
    };

    using ScopedPkey = ScopedHandle<EVP_PKEY, EvpPkeyDeleter>;
    using ScopedMdCtx = ScopedHandle<EVP_MD_CTX, EvpMdCtxDeleter>;

  }  // namespace detail

  /// @brief Derives the 32-byte Ed25519 public key from a 32-byte private seed (RFC 8032 Section 5.1.5).
  [[nodiscard]] inline PublicKey derivePublicKey(std::span<const uint8_t, kSeedSize> seed) noexcept {
    PublicKey pub{};
    detail::ScopedPkey pkey(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()));
    if (!pkey) {
      return pub;
    }
    std::size_t pub_len = pub.size();
    if (EVP_PKEY_get_raw_public_key(pkey.get(), pub.data(), &pub_len) != 1 || pub_len != kPublicKeySize) {
      pub.fill(0u);
    }
    return pub;
  }

  /// @brief Signs `message` using a 32-byte Ed25519 private seed (RFC 8032 Section 5.1.6).
  [[nodiscard]] inline Signature sign(std::span<const uint8_t, kSeedSize> seed,
                                      std::span<const uint8_t> message) noexcept {
    Signature sig{};
    detail::ScopedPkey pkey(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()));
    if (!pkey) {
      return sig;
    }
    detail::ScopedMdCtx ctx(EVP_MD_CTX_new());
    if (!ctx) {
      return sig;
    }
    if (EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
      return sig;
    }
    std::size_t sig_len = sig.size();
    const uint8_t* msg_ptr = message.empty() ? detail::safeEmptyBytePtr() : message.data();
    if (EVP_DigestSign(ctx.get(), sig.data(), &sig_len, msg_ptr, message.size()) != 1 || sig_len != kSignatureSize) {
      sig.fill(0u);
    }
    return sig;
  }

  /// @brief Strictly verifies an Ed25519 signature via OpenSSL 3 (RFC 8032 Section 5.1.7).
  [[nodiscard]] inline bool verify(std::span<const uint8_t, kPublicKeySize> public_key,
                                   std::span<const uint8_t> message,
                                   std::span<const uint8_t, kSignatureSize> signature) noexcept {
    detail::ScopedPkey pkey(
        EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, public_key.data(), public_key.size()));
    if (!pkey) {
      return false;
    }
    detail::ScopedMdCtx ctx(EVP_MD_CTX_new());
    if (!ctx) {
      return false;
    }
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
      return false;
    }
    const uint8_t* msg_ptr = message.empty() ? detail::safeEmptyBytePtr() : message.data();
    return EVP_DigestVerify(ctx.get(), signature.data(), signature.size(), msg_ptr, message.size()) == 1;
  }

}  // namespace fpak::ed25519
