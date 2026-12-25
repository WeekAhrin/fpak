#pragma once

/// @file ed25519.hpp
/// @brief Zero-allocation, self-contained RFC 8032 Ed25519 signing and verification (ISO C++20/23/26).

#include <fpak/hash.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

namespace fpak::ed25519 {

  inline constexpr std::size_t kSeedSize = 32;
  inline constexpr std::size_t kPublicKeySize = 32;
  inline constexpr std::size_t kSignatureSize = 64;

  using Seed = std::array<uint8_t, kSeedSize>;
  using PublicKey = std::array<uint8_t, kPublicKeySize>;
  using Signature = std::array<uint8_t, kSignatureSize>;

  namespace detail {

    // -------------------------------------------------------------------------
    // FIPS 180-4 SHA-512 (zero heap allocations, stack-only).
    // -------------------------------------------------------------------------
    class Sha512 {
     public:
      static constexpr std::size_t kDigestSize = 64;
      static constexpr std::size_t kBlockSize = 128;

      Sha512() noexcept {
        reset();
      }

      void reset() noexcept {
        state_ = {0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull, 0xa54ff53a5f1d36f1ull,
                  0x510e527fade682d1ull, 0x9b05688c2b3e6c1full, 0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull};
        bit_len_lo_ = 0u;
        bit_len_hi_ = 0u;
        buf_len_ = 0u;
      }

      void update(std::span<const uint8_t> data) noexcept {
        const uint8_t* ptr = data.data();
        std::size_t remaining = data.size();
        if (buf_len_ > 0u && remaining > 0u) {
          const std::size_t take = (kBlockSize - buf_len_) < remaining ? (kBlockSize - buf_len_) : remaining;
          std::memcpy(buf_.data() + buf_len_, ptr, take);
          buf_len_ += take;
          ptr += take;
          remaining -= take;
          if (buf_len_ == kBlockSize) {
            compress(buf_.data());
            addBits(1024u);
            buf_len_ = 0u;
          }
        }
        while (remaining >= kBlockSize) {
          compress(ptr);
          addBits(1024u);
          ptr += kBlockSize;
          remaining -= kBlockSize;
        }
        if (remaining > 0u) {
          std::memcpy(buf_.data() + buf_len_, ptr, remaining);
          buf_len_ += remaining;
        }
      }

      [[nodiscard]] std::array<uint8_t, kDigestSize> finalize() noexcept {
        addBits(static_cast<uint64_t>(buf_len_) * 8u);
        buf_[buf_len_++] = 0x80u;
        if (buf_len_ > 112u) {
          while (buf_len_ < kBlockSize) {
            buf_[buf_len_++] = 0u;
          }
          compress(buf_.data());
          buf_len_ = 0u;
        }
        while (buf_len_ < 112u) {
          buf_[buf_len_++] = 0u;
        }
        for (int i = 7; i >= 0; --i) {
          buf_[buf_len_++] = static_cast<uint8_t>((bit_len_hi_ >> (i * 8)) & 0xFFu);
        }
        for (int i = 7; i >= 0; --i) {
          buf_[buf_len_++] = static_cast<uint8_t>((bit_len_lo_ >> (i * 8)) & 0xFFu);
        }
        compress(buf_.data());

        std::array<uint8_t, kDigestSize> out{};
        for (std::size_t i = 0u; i < 8u; ++i) {
          for (int b = 0; b < 8; ++b) {
            out[i * 8u + static_cast<std::size_t>(b)] = static_cast<uint8_t>((state_[i] >> ((7 - b) * 8)) & 0xFFu);
          }
        }
        return out;
      }

      [[nodiscard]] static std::array<uint8_t, kDigestSize> hash(std::span<const uint8_t> data) noexcept {
        Sha512 ctx;
        ctx.update(data);
        return ctx.finalize();
      }

     private:
      static constexpr std::array<uint64_t, 80> kRoundConstants = {
          0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full, 0xe9b5dba58189dbbcull,
          0x3956c25bf348b538ull, 0x59f111f1b605d019ull, 0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull,
          0xd807aa98a3030242ull, 0x12835b0145706fbeull, 0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull,
          0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull, 0xc19bf174cf692694ull,
          0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull, 0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull,
          0x2de92c6f592b0275ull, 0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull,
          0x983e5152ee66dfabull, 0xa831c66d2db43210ull, 0xb00327c898fb213full, 0xbf597fc7beef0ee4ull,
          0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull, 0x06ca6351e003826full, 0x142929670a0e6e70ull,
          0x27b70a8546d22ffcull, 0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull, 0x53380d139d95b3dfull,
          0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull, 0x92722c851482353bull,
          0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull, 0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull,
          0xd192e819d6ef5218ull, 0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull,
          0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull, 0x2748774cdf8eeb99ull, 0x34b0bcb5e19b48a8ull,
          0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull, 0x5b9cca4f7763e373ull, 0x682e6ff3d6b2b8a3ull,
          0x748f82ee5defb2fcull, 0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
          0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull, 0xc67178f2e372532bull,
          0xca273eceea26619cull, 0xd186b8c721c0c207ull, 0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull,
          0x06f067aa72176fbaull, 0x0a637dc5a2c898a6ull, 0x113f9804bef90daeull, 0x1b710b35131c471bull,
          0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull, 0x431d67c49c100d4cull,
          0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull, 0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull};

      [[nodiscard]] static constexpr uint64_t rotr64(uint64_t x, uint32_t n) noexcept {
        return (x >> n) | (x << (64u - n));
      }

      [[nodiscard]] static constexpr uint64_t readBe64(const uint8_t* p) noexcept {
        return (static_cast<uint64_t>(p[0]) << 56u) | (static_cast<uint64_t>(p[1]) << 48u) |
               (static_cast<uint64_t>(p[2]) << 40u) | (static_cast<uint64_t>(p[3]) << 32u) |
               (static_cast<uint64_t>(p[4]) << 24u) | (static_cast<uint64_t>(p[5]) << 16u) |
               (static_cast<uint64_t>(p[6]) << 8u) | static_cast<uint64_t>(p[7]);
      }

      void addBits(uint64_t bits) noexcept {
        const uint64_t prev = bit_len_lo_;
        bit_len_lo_ += bits;
        if (bit_len_lo_ < prev) {
          ++bit_len_hi_;
        }
      }

      void compress(const uint8_t* block) noexcept {
        std::array<uint64_t, 80> w{};
        for (std::size_t i = 0u; i < 16u; ++i) {
          w[i] = readBe64(block + i * 8u);
        }
        for (std::size_t i = 16u; i < 80u; ++i) {
          const uint64_t s0 = rotr64(w[i - 15u], 1u) ^ rotr64(w[i - 15u], 8u) ^ (w[i - 15u] >> 7u);
          const uint64_t s1 = rotr64(w[i - 2u], 19u) ^ rotr64(w[i - 2u], 61u) ^ (w[i - 2u] >> 6u);
          w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
        }

        uint64_t a = state_[0];
        uint64_t b = state_[1];
        uint64_t c = state_[2];
        uint64_t d = state_[3];
        uint64_t e = state_[4];
        uint64_t f = state_[5];
        uint64_t g = state_[6];
        uint64_t h = state_[7];

        for (std::size_t i = 0u; i < 80u; ++i) {
          const uint64_t s1 = rotr64(e, 14u) ^ rotr64(e, 18u) ^ rotr64(e, 41u);
          const uint64_t ch = (e & f) ^ (~e & g);
          const uint64_t t1 = h + s1 + ch + kRoundConstants[i] + w[i];
          const uint64_t s0 = rotr64(a, 28u) ^ rotr64(a, 34u) ^ rotr64(a, 39u);
          const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
          const uint64_t t2 = s0 + maj;

          h = g;
          g = f;
          f = e;
          e = d + t1;
          d = c;
          c = b;
          b = a;
          a = t1 + t2;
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

      std::array<uint64_t, 8> state_{};
      std::array<uint8_t, kBlockSize> buf_{};
      uint64_t bit_len_lo_{0u};
      uint64_t bit_len_hi_{0u};
      std::size_t buf_len_{0u};
    };

    // -------------------------------------------------------------------------
    // GF(2^255 - 19) field arithmetic (16 signed 64-bit limbs, radix 2^16).
    // Standard ISO C++ only — no non-standard 128-bit integer extensions.
    // -------------------------------------------------------------------------
    using Fe = std::array<int64_t, 16>;

    inline constexpr Fe kFeZero = {0};
    inline constexpr Fe kFeOne = {1};

    // d = -121665 / 121666 mod (2^255 - 19)
    inline constexpr Fe kFeD = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
                                0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203};

    // 2 * d mod (2^255 - 19)
    inline constexpr Fe kFeD2 = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
                                 0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406};

    // Base point X coordinate
    inline constexpr Fe kBaseX = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
                                  0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169};

    // Base point Y coordinate (4/5 mod p)
    inline constexpr Fe kBaseY = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                                  0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666};

    // sqrt(-1) = 2^((p - 1) / 4) mod (2^255 - 19)
    inline constexpr Fe kSqrtM1 = {0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
                                   0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83};

    inline void feCarry(Fe& o) noexcept {
      for (std::size_t i = 0u; i < 16u; ++i) {
        o[i] += (int64_t{1} << 16);
        const int64_t c = o[i] >> 16;
        o[(i + 1u) * static_cast<std::size_t>(i < 15u)] += c - 1 + 37 * (c - 1) * static_cast<int64_t>(i == 15u);
        o[i] -= static_cast<int64_t>(static_cast<uint64_t>(c) << 16);
      }
    }

    inline void feSel(Fe& p, Fe& q, int64_t bit) noexcept {
      const int64_t mask = -bit;
      for (std::size_t i = 0u; i < 16u; ++i) {
        const int64_t t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
      }
    }

    [[nodiscard]] inline Fe feAdd(const Fe& a, const Fe& b) noexcept {
      Fe o{};
      for (std::size_t i = 0u; i < 16u; ++i) {
        o[i] = a[i] + b[i];
      }
      return o;
    }

    [[nodiscard]] inline Fe feSub(const Fe& a, const Fe& b) noexcept {
      Fe o{};
      for (std::size_t i = 0u; i < 16u; ++i) {
        o[i] = a[i] - b[i];
      }
      return o;
    }

    [[nodiscard]] inline Fe feMul(const Fe& a, const Fe& b) noexcept {
      int64_t t[31]{};
      for (std::size_t i = 0u; i < 16u; ++i) {
        for (std::size_t j = 0u; j < 16u; ++j) {
          t[i + j] += a[i] * b[j];
        }
      }
      for (std::size_t i = 0u; i < 15u; ++i) {
        t[i] += 38 * t[i + 16u];
      }
      Fe o{};
      for (std::size_t i = 0u; i < 16u; ++i) {
        o[i] = t[i];
      }
      feCarry(o);
      feCarry(o);
      return o;
    }

    [[nodiscard]] inline Fe feSq(const Fe& a) noexcept {
      return feMul(a, a);
    }

    [[nodiscard]] inline std::array<uint8_t, 32> fePack(const Fe& n) noexcept {
      Fe t = n;
      feCarry(t);
      feCarry(t);
      feCarry(t);
      for (int j = 0; j < 2; ++j) {
        Fe m{};
        m[0] = t[0] - 0xffed;
        for (std::size_t i = 1u; i < 15u; ++i) {
          m[i] = t[i] - 0xffff - ((m[i - 1u] >> 16) & 1);
          m[i - 1u] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        const int64_t b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        feSel(t, m, 1 - b);
      }
      std::array<uint8_t, 32> out{};
      for (std::size_t i = 0u; i < 16u; ++i) {
        out[2u * i] = static_cast<uint8_t>(t[i] & 0xff);
        out[2u * i + 1u] = static_cast<uint8_t>(t[i] >> 8);
      }
      return out;
    }

    [[nodiscard]] inline Fe feUnpack(const uint8_t* in) noexcept {
      Fe o{};
      for (std::size_t i = 0u; i < 16u; ++i) {
        o[i] = static_cast<int64_t>(in[2u * i]) | (static_cast<int64_t>(in[2u * i + 1u]) << 8);
      }
      o[15] &= 0x7fff;
      return o;
    }

    [[nodiscard]] inline bool feEqual(const Fe& a, const Fe& b) noexcept {
      const auto pa = fePack(a);
      const auto pb = fePack(b);
      return Sha256::constantTimeEquals(pa, pb);
    }

    [[nodiscard]] inline bool feIsZero(const Fe& a) noexcept {
      const auto pa = fePack(a);
      const std::array<uint8_t, 32> zero{};
      return Sha256::constantTimeEquals(pa, zero);
    }

    [[nodiscard]] inline uint8_t feParity(const Fe& a) noexcept {
      return static_cast<uint8_t>(fePack(a)[0] & 1u);
    }

    [[nodiscard]] inline Fe feInv(const Fe& i) noexcept {
      Fe c = i;
      for (int a = 253; a >= 0; --a) {
        c = feSq(c);
        if (a != 2 && a != 4) {
          c = feMul(c, i);
        }
      }
      return c;
    }

    [[nodiscard]] inline Fe fePow22523(const Fe& i) noexcept {
      Fe c = i;
      for (int a = 250; a >= 0; --a) {
        c = feSq(c);
        if (a != 1) {
          c = feMul(c, i);
        }
      }
      return c;
    }

    // -------------------------------------------------------------------------
    // Extended homogeneous Edwards coordinates (X, Y, Z, T).
    // -------------------------------------------------------------------------
    struct Point {
      Fe x{kFeZero};
      Fe y{kFeOne};
      Fe z{kFeOne};
      Fe t{kFeZero};
    };

    inline void pointCswap(Point& p, Point& q, int64_t bit) noexcept {
      feSel(p.x, q.x, bit);
      feSel(p.y, q.y, bit);
      feSel(p.z, q.z, bit);
      feSel(p.t, q.t, bit);
    }

    [[nodiscard]] inline Point pointAdd(const Point& p, const Point& q) noexcept {
      const Fe a = feMul(feSub(p.y, p.x), feSub(q.y, q.x));
      const Fe b = feMul(feAdd(p.y, p.x), feAdd(q.y, q.x));
      const Fe c = feMul(feMul(p.t, q.t), kFeD2);
      const Fe d = feMul(feAdd(p.z, p.z), q.z);
      const Fe e = feSub(b, a);
      const Fe f = feSub(d, c);
      const Fe g = feAdd(d, c);
      const Fe h = feAdd(b, a);
      return Point{feMul(e, f), feMul(g, h), feMul(f, g), feMul(e, h)};
    }

    [[nodiscard]] inline Point pointScalarMult(const Point& base, const uint8_t s[32]) noexcept {
      Point r{};
      Point q = base;
      for (int i = 255; i >= 0; --i) {
        const int64_t b = (s[i >> 3] >> (i & 7)) & 1;
        pointCswap(r, q, b);
        q = pointAdd(q, r);
        r = pointAdd(r, r);
        pointCswap(r, q, b);
      }
      return r;
    }

    [[nodiscard]] inline Point basePoint() noexcept {
      return Point{kBaseX, kBaseY, kFeOne, feMul(kBaseX, kBaseY)};
    }

    [[nodiscard]] inline std::array<uint8_t, 32> pointPack(const Point& p) noexcept {
      const Fe zi = feInv(p.z);
      const Fe tx = feMul(p.x, zi);
      const Fe ty = feMul(p.y, zi);
      auto out = fePack(ty);
      out[31] = static_cast<uint8_t>(out[31] ^ static_cast<uint8_t>(feParity(tx) << 7u));
      return out;
    }

    // Strict RFC 8032 Section 5.1.3 point decompression.
    [[nodiscard]] inline bool pointUnpack(Point& out, const uint8_t in[32]) noexcept {
      std::array<uint8_t, 32> expected_y{};
      std::memcpy(expected_y.data(), in, 32u);
      const uint8_t sign = static_cast<uint8_t>(expected_y[31] >> 7u);
      expected_y[31] &= 0x7fu;

      const Fe y = feUnpack(in);
      // Reject non-canonical y >= p.
      if (!Sha256::constantTimeEquals(fePack(y), expected_y)) {
        return false;
      }

      const Fe y2 = feSq(y);
      const Fe u = feSub(y2, kFeOne);
      const Fe v = feAdd(feMul(y2, kFeD), kFeOne);
      const Fe v3 = feMul(feSq(v), v);
      const Fe v7 = feMul(feSq(v3), v);
      Fe x = feMul(feMul(u, v3), fePow22523(feMul(u, v7)));

      const Fe vx2 = feMul(v, feSq(x));
      if (!feEqual(vx2, u)) {
        const Fe neg_u = feSub(kFeZero, u);
        if (!feEqual(vx2, neg_u)) {
          return false;
        }
        x = feMul(x, kSqrtM1);
      }

      if (feIsZero(x)) {
        if (sign != 0u) {
          return false;
        }
      } else if (feParity(x) != sign) {
        x = feSub(kFeZero, x);
      }

      out = Point{x, y, kFeOne, feMul(x, y)};
      return true;
    }

    // -------------------------------------------------------------------------
    // Scalar arithmetic mod L = 2^252 + 27742317777372353535851937790883648493.
    // -------------------------------------------------------------------------
    inline constexpr std::array<uint8_t, 32> kOrderL = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10};

    [[nodiscard]] inline bool scalarIsCanonical(const uint8_t s[32]) noexcept {
      for (int i = 31; i >= 0; --i) {
        if (s[i] < kOrderL[static_cast<std::size_t>(i)]) {
          return true;
        }
        if (s[i] > kOrderL[static_cast<std::size_t>(i)]) {
          return false;
        }
      }
      return false;  // Equal to L is non-canonical.
    }

    inline std::array<uint8_t, 32> modL(int64_t x[64]) noexcept {
      for (int i = 63; i >= 32; --i) {
        int64_t carry = 0;
        for (int j = i - 32; j < i - 12; ++j) {
          x[j] += carry - 16 * x[i] * static_cast<int64_t>(kOrderL[static_cast<std::size_t>(j - (i - 32))]);
          carry = (x[j] + 128) >> 8;
          x[j] -= static_cast<int64_t>(static_cast<uint64_t>(carry) << 8);
        }
        x[i - 12] += carry;
        x[i] = 0;
      }

      int64_t carry = 0;
      for (int j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] >> 4) * static_cast<int64_t>(kOrderL[static_cast<std::size_t>(j)]);
        carry = x[j] >> 8;
        x[j] &= 255;
      }
      for (int j = 0; j < 32; ++j) {
        x[j] -= carry * static_cast<int64_t>(kOrderL[static_cast<std::size_t>(j)]);
      }

      std::array<uint8_t, 32> out{};
      for (int i = 0; i < 32; ++i) {
        x[i + 1] += x[i] >> 8;
        out[static_cast<std::size_t>(i)] = static_cast<uint8_t>(x[i] & 255);
      }
      return out;
    }

    [[nodiscard]] inline std::array<uint8_t, 32> scalarReduce64(const std::array<uint8_t, 64>& in) noexcept {
      int64_t x[64]{};
      for (std::size_t i = 0u; i < 64u; ++i) {
        x[i] = static_cast<int64_t>(in[i]);
      }
      return modL(x);
    }

    [[nodiscard]] inline std::array<uint8_t, 32> scalarMulAdd(const std::array<uint8_t, 32>& a,
                                                              const std::array<uint8_t, 32>& b,
                                                              const std::array<uint8_t, 32>& c) noexcept {
      int64_t x[64]{};
      for (std::size_t i = 0u; i < 32u; ++i) {
        x[i] = static_cast<int64_t>(c[i]);
      }
      for (std::size_t i = 0u; i < 32u; ++i) {
        for (std::size_t j = 0u; j < 32u; ++j) {
          x[i + j] += static_cast<int64_t>(a[i]) * static_cast<int64_t>(b[j]);
        }
      }
      return modL(x);
    }

    [[nodiscard]] inline std::array<uint8_t, 32> clampScalar(const std::array<uint8_t, 64>& seed_hash) noexcept {
      std::array<uint8_t, 32> a{};
      std::memcpy(a.data(), seed_hash.data(), 32u);
      a[0] &= 248u;
      a[31] &= 127u;
      a[31] |= 64u;
      return a;
    }

  }  // namespace detail

  /// @brief Derives the 32-byte Ed25519 public key from a 32-byte private seed (RFC 8032 Section 5.1.5).
  [[nodiscard]] inline PublicKey derivePublicKey(std::span<const uint8_t, kSeedSize> seed) noexcept {
    const auto h = detail::Sha512::hash(seed);
    const auto a = detail::clampScalar(h);
    return detail::pointPack(detail::pointScalarMult(detail::basePoint(), a.data()));
  }

  /// @brief Signs `message` using a 32-byte Ed25519 private seed (RFC 8032 Section 5.1.6).
  [[nodiscard]] inline Signature sign(std::span<const uint8_t, kSeedSize> seed,
                                      std::span<const uint8_t> message) noexcept {
    const auto h = detail::Sha512::hash(seed);
    const auto a = detail::clampScalar(h);
    const std::span<const uint8_t> prefix(h.data() + 32u, 32u);
    const PublicKey pub = detail::pointPack(detail::pointScalarMult(detail::basePoint(), a.data()));

    detail::Sha512 r_hash;
    r_hash.update(prefix);
    r_hash.update(message);
    const auto r = detail::scalarReduce64(r_hash.finalize());
    const auto r_enc = detail::pointPack(detail::pointScalarMult(detail::basePoint(), r.data()));

    detail::Sha512 k_hash;
    k_hash.update(r_enc);
    k_hash.update(pub);
    k_hash.update(message);
    const auto k = detail::scalarReduce64(k_hash.finalize());
    const auto s = detail::scalarMulAdd(k, a, r);

    Signature sig{};
    std::memcpy(sig.data(), r_enc.data(), 32u);
    std::memcpy(sig.data() + 32u, s.data(), 32u);
    return sig;
  }

  /// @brief Strictly verifies an Ed25519 signature (RFC 8032 Section 5.1.7, canonical S < L and point encoding).
  [[nodiscard]] inline bool verify(std::span<const uint8_t, kPublicKeySize> public_key,
                                   std::span<const uint8_t> message,
                                   std::span<const uint8_t, kSignatureSize> signature) noexcept {
    if (!detail::scalarIsCanonical(signature.data() + 32u)) {
      return false;
    }

    detail::Point a_point{};
    if (!detail::pointUnpack(a_point, public_key.data())) {
      return false;
    }

    detail::Point r_point{};
    if (!detail::pointUnpack(r_point, signature.data())) {
      return false;
    }

    detail::Sha512 k_hash;
    k_hash.update(signature.first<32>());
    k_hash.update(public_key);
    k_hash.update(message);
    const auto k = detail::scalarReduce64(k_hash.finalize());

    const auto lhs = detail::pointPack(detail::pointScalarMult(detail::basePoint(), signature.data() + 32u));
    const auto rhs = detail::pointPack(detail::pointAdd(r_point, detail::pointScalarMult(a_point, k.data())));
    return Sha256::constantTimeEquals(lhs, rhs);
  }

}  // namespace fpak::ed25519
