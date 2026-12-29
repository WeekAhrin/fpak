#pragma once

/// @file lz4_block.hpp
/// @brief Standalone raw LZ4 block encoder (fast + HC) and strict bounds-checked decoder (ISO C++20/23/26).

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <vector>

namespace fpak {

  namespace lz4 {

    namespace detail {

      inline constexpr std::size_t kMinMatch = 4u;
      inline constexpr std::size_t kLastLiterals = 5u;
      inline constexpr std::size_t kMfLimit = 12u;
      inline constexpr std::size_t kMaxDistance = 65535u;

      [[nodiscard]] inline uint32_t readU32(const uint8_t* p) noexcept {
        uint32_t v = 0u;
        std::memcpy(&v, p, sizeof(v));
        return v;
      }

      [[nodiscard]] inline uint32_t hash4(uint32_t v, uint32_t shift_bits) noexcept {
        return (v * 2654435761u) >> shift_bits;
      }

      inline void writeVarInt(std::vector<uint8_t>& out, std::size_t value) {
        while (value >= 255u) {
          out.push_back(255u);
          value -= 255u;
        }
        out.push_back(static_cast<uint8_t>(value));
      }

      inline void emitSequence(std::vector<uint8_t>& out,
                               std::span<const uint8_t> literals,
                               std::size_t offset,
                               std::size_t match_len) {
        const std::size_t lit_len = literals.size();
        const uint8_t lit_nibble = static_cast<uint8_t>(std::min<std::size_t>(lit_len, 15u));
        const uint8_t match_nibble =
            (match_len >= kMinMatch) ? static_cast<uint8_t>(std::min<std::size_t>(match_len - kMinMatch, 15u)) : 0u;
        out.push_back(static_cast<uint8_t>((lit_nibble << 4u) | match_nibble));

        if (lit_len >= 15u) {
          writeVarInt(out, lit_len - 15u);
        }
        if (lit_len > 0u) {
          out.insert(out.end(), literals.begin(), literals.end());
        }

        if (match_len >= kMinMatch) {
          out.push_back(static_cast<uint8_t>(offset & 0xFFu));
          out.push_back(static_cast<uint8_t>((offset >> 8u) & 0xFFu));
          const std::size_t ml = match_len - kMinMatch;
          if (ml >= 15u) {
            writeVarInt(out, ml - 15u);
          }
        }
      }

      [[nodiscard]] inline std::size_t extendMatch(const uint8_t* data,
                                                   std::size_t ref,
                                                   std::size_t ip,
                                                   std::size_t match_limit) noexcept {
        std::size_t len = kMinMatch;
        while (ip + len < match_limit && data[ref + len] == data[ip + len]) {
          ++len;
        }
        return len;
      }

    }  // namespace detail

    /// @brief Returns the worst-case raw LZ4 block compressed size for `input_size` bytes, or 0 on overflow.
    [[nodiscard]] inline constexpr std::size_t compressBound(std::size_t input_size) noexcept {
      const std::size_t overhead = (input_size / 255u) + 16u;
      if (input_size > std::numeric_limits<std::size_t>::max() - overhead) {
        return 0u;
      }
      return input_size + overhead;
    }

    /// @brief Decodes a raw LZ4 block into `dst[0 .. expected_size)`.
    /// Rejects malformed tokens, truncated inputs, integer overflows, `offset == 0`, `offset > out_pos`,
    /// or decoded lengths not matching `expected_size`.
    [[nodiscard]] inline bool decompressBlock(std::span<const uint8_t> src,
                                              std::span<uint8_t> dst,
                                              std::size_t expected_size) noexcept {
      if (dst.size() < expected_size) {
        return false;
      }
      if (src.empty()) {
        return expected_size == 0u;
      }

      std::size_t in_pos = 0u;
      std::size_t out_pos = 0u;
      const std::size_t src_size = src.size();

      while (in_pos < src_size) {
        const uint8_t token = src[in_pos++];

        // 1. Literal length.
        std::size_t lit_len = static_cast<std::size_t>(token >> 4u);
        if (lit_len == 15u) {
          uint8_t extra = 0u;
          do {
            if (in_pos >= src_size) {
              return false;
            }
            extra = src[in_pos++];
            if (lit_len > std::numeric_limits<std::size_t>::max() - static_cast<std::size_t>(extra)) {
              return false;
            }
            lit_len += static_cast<std::size_t>(extra);
            if (lit_len > src_size - in_pos || lit_len > expected_size - out_pos) {
              return false;
            }
          } while (extra == 255u);
        }

        if (lit_len > src_size - in_pos || lit_len > expected_size - out_pos) {
          return false;
        }

        if (lit_len > 0u) {
          std::memcpy(dst.data() + out_pos, src.data() + in_pos, lit_len);
          in_pos += lit_len;
          out_pos += lit_len;
        }

        // The last LZ4 block sequence ends immediately after its literals.
        if (in_pos == src_size) {
          break;
        }

        // 2. 16-bit little-endian match offset.
        if (src_size - in_pos < 2u) {
          return false;
        }
        const std::size_t offset =
            static_cast<std::size_t>(src[in_pos]) | (static_cast<std::size_t>(src[in_pos + 1u]) << 8u);
        in_pos += 2u;
        if (offset == 0u || offset > out_pos) {
          return false;
        }

        // 3. Match length (minimum 4 bytes).
        std::size_t match_len = static_cast<std::size_t>(token & 0x0Fu);
        if (match_len == 15u) {
          uint8_t extra = 0u;
          do {
            if (in_pos >= src_size) {
              return false;
            }
            extra = src[in_pos++];
            if (match_len > std::numeric_limits<std::size_t>::max() - static_cast<std::size_t>(extra)) {
              return false;
            }
            match_len += static_cast<std::size_t>(extra);
            if (match_len > expected_size - out_pos) {
              return false;
            }
          } while (extra == 255u);
        }

        if (match_len > std::numeric_limits<std::size_t>::max() - detail::kMinMatch) {
          return false;
        }
        match_len += detail::kMinMatch;
        if (match_len > expected_size - out_pos) {
          return false;
        }

        // 4. Match copy (byte-by-byte when offset < match_len so overlapping RLE expands properly).
        if (offset < match_len) {
          for (std::size_t i = 0u; i < match_len; ++i) {
            dst[out_pos + i] = dst[out_pos - offset + i];
          }
        } else {
          std::memcpy(dst.data() + out_pos, dst.data() + (out_pos - offset), match_len);
        }
        out_pos += match_len;
      }

      return in_pos == src_size && out_pos == expected_size;
    }

    /// @brief Encodes `src` as a raw LZ4 block using a fast 4-byte hash table.
    /// Empty input produces an empty `out` vector and returns true.
    [[nodiscard]] inline bool compressBlock(std::span<const uint8_t> src, std::vector<uint8_t>& out) {
      out.clear();
      if (src.empty()) {
        return true;
      }
      const std::size_t bound = compressBound(src.size());
      if (bound == 0u) {
        return false;
      }
      out.reserve(bound);

      if (src.size() <= detail::kMfLimit) {
        detail::emitSequence(out, src, 0u, 0u);
        return true;
      }

      constexpr uint32_t kHashLog = 12u;
      constexpr std::size_t kHashSize = std::size_t{1} << kHashLog;
      std::array<std::size_t, kHashSize> table{};

      const std::size_t match_limit = src.size() - detail::kLastLiterals;
      const std::size_t mf_limit = src.size() - detail::kMfLimit;

      std::size_t anchor = 0u;
      std::size_t ip = 1u;
      table[detail::hash4(detail::readU32(src.data()), 32u - kHashLog)] = 0u;

      std::size_t search_misses = 1u << 6u;

      while (ip <= mf_limit) {
        const uint32_t seq = detail::readU32(src.data() + ip);
        const uint32_t h = detail::hash4(seq, 32u - kHashLog);
        const std::size_t ref = table[h];
        table[h] = ip;

        if (ref >= ip || (ip - ref) > detail::kMaxDistance || detail::readU32(src.data() + ref) != seq) {
          const std::size_t step = search_misses >> 6u;
          ++search_misses;
          if (step > mf_limit - ip) {
            break;
          }
          ip += step;
          continue;
        }

        search_misses = 1u << 6u;

        // Extend match backwards into pending literals to maximize match length.
        std::size_t match_ip = ip;
        std::size_t match_ref = ref;
        while (match_ip > anchor && match_ref > 0u && src[match_ip - 1u] == src[match_ref - 1u]) {
          --match_ip;
          --match_ref;
        }

        const std::size_t match_len = detail::extendMatch(src.data(), match_ref, match_ip, match_limit);
        const std::size_t offset = match_ip - match_ref;
        detail::emitSequence(out, src.subspan(anchor, match_ip - anchor), offset, match_len);

        ip = match_ip + match_len;
        anchor = ip;

        if (ip > mf_limit) {
          break;
        }

        const std::size_t prev_pos = ip - 2u;
        table[detail::hash4(detail::readU32(src.data() + prev_pos), 32u - kHashLog)] = prev_pos;
      }

      detail::emitSequence(out, src.subspan(anchor), 0u, 0u);
      return true;
    }

    /// @brief Encodes `src` as a raw LZ4 block using hash-chain HC matching with lazy evaluation.
    /// Produces standard LZ4 block bytes compatible with `decompressBlock`.
    [[nodiscard]] inline bool compressBlockHC(std::span<const uint8_t> src, std::vector<uint8_t>& out) {
      out.clear();
      if (src.empty()) {
        return true;
      }
      const std::size_t bound = compressBound(src.size());
      if (bound == 0u) {
        return false;
      }
      out.reserve(bound);

      if (src.size() <= detail::kMfLimit) {
        detail::emitSequence(out, src, 0u, 0u);
        return true;
      }

      constexpr uint32_t kHashLog = 15u;
      constexpr std::size_t kHashSize = std::size_t{1} << kHashLog;
      constexpr std::size_t kWindowSize = 65536u;
      constexpr std::size_t kWindowMask = kWindowSize - 1u;
      constexpr std::size_t kNoPos = std::numeric_limits<std::size_t>::max();
      constexpr std::size_t kMaxChainAttempts = 128u;

      std::vector<std::size_t> head(kHashSize, kNoPos);
      std::vector<std::size_t> chain(kWindowSize, kNoPos);

      const std::size_t match_limit = src.size() - detail::kLastLiterals;
      const std::size_t mf_limit = src.size() - detail::kMfLimit;
      std::size_t next_to_update = 0u;

      auto insert_up_to = [&](std::size_t target) {
        const std::size_t limit = std::min(target, mf_limit);
        while (next_to_update <= limit) {
          const uint32_t h = detail::hash4(detail::readU32(src.data() + next_to_update), 32u - kHashLog);
          chain[next_to_update & kWindowMask] = head[h];
          head[h] = next_to_update;
          ++next_to_update;
        }
      };

      struct Match {
        std::size_t len{0u};
        std::size_t offset{0u};
      };

      auto find_best_match = [&](std::size_t pos) -> Match {
        insert_up_to(pos);
        Match best{};
        const uint32_t seq = detail::readU32(src.data() + pos);
        const uint32_t h = detail::hash4(seq, 32u - kHashLog);
        std::size_t cur = head[h];
        while (cur != kNoPos && cur >= pos) {
          cur = chain[cur & kWindowMask];
        }
        std::size_t attempts = 0u;
        std::size_t prev_cur = pos;

        while (cur != kNoPos && cur < prev_cur && (pos - cur) <= detail::kMaxDistance && attempts < kMaxChainAttempts) {
          if (detail::readU32(src.data() + cur) == seq) {
            const std::size_t len = detail::extendMatch(src.data(), cur, pos, match_limit);
            if (len > best.len) {
              best.len = len;
              best.offset = pos - cur;
              if (pos + len >= match_limit) {
                break;
              }
            }
          }
          prev_cur = cur;
          cur = chain[cur & kWindowMask];
          ++attempts;
        }
        return best;
      };

      std::size_t anchor = 0u;
      std::size_t ip = 0u;

      while (ip <= mf_limit) {
        Match m = find_best_match(ip);
        if (m.len < detail::kMinMatch) {
          ++ip;
          continue;
        }

        // Lazy evaluation: defer if starting one byte later produces a strictly longer match.
        while (ip + 1u <= mf_limit) {
          const Match next_m = find_best_match(ip + 1u);
          if (next_m.len > m.len) {
            ++ip;
            m = next_m;
          } else {
            break;
          }
        }

        detail::emitSequence(out, src.subspan(anchor, ip - anchor), m.offset, m.len);
        ip += m.len;
        anchor = ip;
      }

      detail::emitSequence(out, src.subspan(anchor), 0u, 0u);
      return true;
    }

  }  // namespace lz4

}  // namespace fpak
