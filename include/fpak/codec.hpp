#pragma once

/// @file codec.hpp
/// @brief Entry compression and binary delta codecs backed by built-in LZ4 and optional libzstd / liblzma (ISO
/// C++20/23/26).

#ifndef FPAK_ENABLE_ZSTD
#define FPAK_ENABLE_ZSTD 1
#endif

#ifndef FPAK_ENABLE_LZMA
#define FPAK_ENABLE_LZMA 1
#endif

#include <fpak/hash.hpp>
#include <fpak/lz4_block.hpp>

#if FPAK_ENABLE_LZMA
#include <lzma.h>
#endif
#if FPAK_ENABLE_ZSTD
#include <zstd.h>
#endif

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <vector>

namespace fpak {

  namespace entry_flags {
    inline constexpr uint8_t kNone = 0;
    inline constexpr uint8_t kTombstone = 1u << 0;
    inline constexpr uint8_t kCompressedZstd = 1u << 1;
    inline constexpr uint8_t kCompressedLzma = 1u << 2;
    inline constexpr uint8_t kDeltaZstd = 1u << 3;
    inline constexpr uint8_t kDeltaLzma = 1u << 4;
    inline constexpr uint8_t kCompressedLz4 = 1u << 5;
    inline constexpr uint8_t kCodecMask = kCompressedZstd | kCompressedLzma | kDeltaZstd | kDeltaLzma | kCompressedLz4;
  }  // namespace entry_flags

  /// @brief Compression algorithm identifier for standalone compressed entries.
  enum class CompressionCodec : uint8_t {
    Zstd = 0,
    Lzma = 1,
    Lz4 = 2,
  };

  /// @brief Binary delta algorithm identifier for base-relative patch entries.
  enum class DeltaCodec : uint8_t {
    Zstd = 0,
    Lzma = 1,
  };

  /// @brief 16-byte little-endian header placed at the start of every compressed or delta entry payload.
  struct EncodedHeader {
    static constexpr std::size_t kSize = 16u;

    uint32_t original_size{0};
    uint32_t original_crc32{0};
    uint32_t base_crc32{0};  // 0 for non-delta entries.
    uint32_t reserved{0};    // Must be 0.
  };
  static_assert(sizeof(EncodedHeader) == 16);

  /// @brief Default safety cap for decoded entry sizes (256 MiB) to mitigate zip-bomb attacks.
  inline constexpr std::size_t kDefaultMaxDecodedSize = 256u * 1024u * 1024u;

  namespace codec {

    namespace detail {

#if FPAK_ENABLE_LZMA
      inline constexpr std::size_t kLzmaDeltaBlockSize = 64u;
      inline constexpr uint8_t kLzmaDeltaMagic[4] = {'L', 'Z', 'D', '1'};
      inline constexpr uint8_t kOpLiteral = 0x00u;
      inline constexpr uint8_t kOpCopy = 0x01u;
      inline constexpr uint8_t kOpXor = 0x02u;

      inline void appendLe32(std::vector<uint8_t>& out, uint32_t v) {
        out.push_back(static_cast<uint8_t>(v & 0xFFu));
        out.push_back(static_cast<uint8_t>((v >> 8u) & 0xFFu));
        out.push_back(static_cast<uint8_t>((v >> 16u) & 0xFFu));
        out.push_back(static_cast<uint8_t>((v >> 24u) & 0xFFu));
      }

      [[nodiscard]] inline uint32_t readLe32(const uint8_t* p) noexcept {
        return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8u) |
               (static_cast<uint32_t>(p[2]) << 16u) | (static_cast<uint32_t>(p[3]) << 24u);
      }
#endif

      inline void writeHeader(uint8_t* dst, const EncodedHeader& hdr) noexcept {
        EncodedHeader wire = hdr;
        if constexpr (std::endian::native == std::endian::big) {
          wire.original_size = ::fpak::detail::byteswap32(wire.original_size);
          wire.original_crc32 = ::fpak::detail::byteswap32(wire.original_crc32);
          wire.base_crc32 = ::fpak::detail::byteswap32(wire.base_crc32);
          wire.reserved = ::fpak::detail::byteswap32(wire.reserved);
        }
        std::memcpy(dst, &wire, sizeof(EncodedHeader));
      }

      [[nodiscard]] inline EncodedHeader readHeader(const uint8_t* src) noexcept {
        EncodedHeader hdr{};
        std::memcpy(&hdr, src, sizeof(EncodedHeader));
        if constexpr (std::endian::native == std::endian::big) {
          hdr.original_size = ::fpak::detail::byteswap32(hdr.original_size);
          hdr.original_crc32 = ::fpak::detail::byteswap32(hdr.original_crc32);
          hdr.base_crc32 = ::fpak::detail::byteswap32(hdr.base_crc32);
          hdr.reserved = ::fpak::detail::byteswap32(hdr.reserved);
        }
        return hdr;
      }

      [[nodiscard]] inline bool validateCodecFlags(uint8_t flags) noexcept {
        const uint8_t codec_bits = static_cast<uint8_t>(flags & entry_flags::kCodecMask);
        if (codec_bits == 0u) {
          return true;
        }
        if ((flags & entry_flags::kTombstone) != 0u) {
          return false;
        }
        // At most one codec flag bit may be set.
        return (codec_bits & static_cast<uint8_t>(codec_bits - 1u)) == 0u;
      }

#if FPAK_ENABLE_ZSTD
      [[nodiscard]] inline bool compressZstdImpl(std::span<const uint8_t> src,
                                                 std::span<const uint8_t> prefix,
                                                 std::vector<uint8_t>& out_payload) {
        const std::size_t bound = ZSTD_compressBound(src.size());
        if (ZSTD_isError(bound) != 0u) {
          return false;
        }
        out_payload.resize(bound);

        ZSTD_CCtx* cctx = ZSTD_createCCtx();
        if (cctx == nullptr) {
          out_payload.clear();
          return false;
        }

        std::size_t rc = ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, 6);
        if (ZSTD_isError(rc) != 0u) {
          ZSTD_freeCCtx(cctx);
          out_payload.clear();
          return false;
        }

        if (!prefix.empty()) {
          // Ensure the window can reference the entire base prefix for patch-style delta coding.
          uint32_t window_log = 20u;
          while (window_log < 30u && (std::size_t{1} << window_log) < prefix.size()) {
            ++window_log;
          }
          rc = ZSTD_CCtx_setParameter(cctx, ZSTD_c_windowLog, static_cast<int>(window_log));
          if (ZSTD_isError(rc) == 0u) {
            rc = ZSTD_CCtx_refPrefix(cctx, prefix.data(), prefix.size());
          }
          if (ZSTD_isError(rc) != 0u) {
            ZSTD_freeCCtx(cctx);
            out_payload.clear();
            return false;
          }
        }

        const uint8_t* src_ptr = src.empty() ? ::fpak::detail::safeEmptyBytePtr() : src.data();
        const std::size_t written = ZSTD_compress2(cctx, out_payload.data(), out_payload.size(), src_ptr, src.size());
        ZSTD_freeCCtx(cctx);
        if (ZSTD_isError(written) != 0u) {
          out_payload.clear();
          return false;
        }
        out_payload.resize(written);
        return true;
      }

      [[nodiscard]] inline bool decompressZstdImpl(std::span<const uint8_t> payload,
                                                   std::span<const uint8_t> prefix,
                                                   std::size_t expected_size,
                                                   std::vector<uint8_t>& out) {
        out.resize(expected_size);
        ZSTD_DCtx* dctx = ZSTD_createDCtx();
        if (dctx == nullptr) {
          out.clear();
          return false;
        }

        if (!prefix.empty()) {
          uint32_t window_log = 20u;
          while (window_log < 30u && (std::size_t{1} << window_log) < prefix.size()) {
            ++window_log;
          }
          const std::size_t w_rc = ZSTD_DCtx_setParameter(dctx, ZSTD_d_windowLogMax, static_cast<int>(window_log));
          const std::size_t p_rc =
              ZSTD_isError(w_rc) == 0u ? ZSTD_DCtx_refPrefix(dctx, prefix.data(), prefix.size()) : w_rc;
          if (ZSTD_isError(p_rc) != 0u) {
            ZSTD_freeDCtx(dctx);
            out.clear();
            return false;
          }
        }

        uint8_t* dst_ptr = out.empty() ? nullptr : out.data();
        uint8_t dummy = 0u;
        if (dst_ptr == nullptr) {
          dst_ptr = &dummy;
        }
        const std::size_t written = ZSTD_decompressDCtx(dctx, dst_ptr, expected_size, payload.data(), payload.size());
        ZSTD_freeDCtx(dctx);
        if (ZSTD_isError(written) != 0u || written != expected_size) {
          out.clear();
          return false;
        }
        return true;
      }
#endif  // FPAK_ENABLE_ZSTD

#if FPAK_ENABLE_LZMA
      [[nodiscard]] inline bool compressLzmaImpl(std::span<const uint8_t> src, std::vector<uint8_t>& out_payload) {
        const std::size_t bound = lzma_stream_buffer_bound(src.size());
        if (bound == 0u) {
          return false;
        }
        out_payload.resize(bound);
        std::size_t out_pos = 0u;
        const uint8_t* src_ptr = src.empty() ? ::fpak::detail::safeEmptyBytePtr() : src.data();
        const lzma_ret ret = lzma_easy_buffer_encode(6u, LZMA_CHECK_CRC32, nullptr, src_ptr, src.size(),
                                                     out_payload.data(), &out_pos, out_payload.size());
        if (ret != LZMA_OK) {
          out_payload.clear();
          return false;
        }
        out_payload.resize(out_pos);
        return true;
      }

      [[nodiscard]] inline bool decompressLzmaImpl(std::span<const uint8_t> payload,
                                                   std::size_t expected_size,
                                                   std::vector<uint8_t>& out) {
        out.resize(expected_size);
        uint64_t memlimit = UINT64_MAX;
        std::size_t in_pos = 0u;
        std::size_t out_pos = 0u;
        uint8_t dummy = 0u;
        uint8_t* dst_ptr = out.empty() ? &dummy : out.data();
        const lzma_ret ret = lzma_stream_buffer_decode(&memlimit, 0u, nullptr, payload.data(), &in_pos, payload.size(),
                                                       dst_ptr, &out_pos, expected_size);
        if (ret != LZMA_OK || in_pos != payload.size() || out_pos != expected_size) {
          out.clear();
          return false;
        }
        return true;
      }

      // Simple block-copy / byte-diff stream compressed with LZMA2/XZ.
      // Format before XZ compression:
      //   "LZD1" (4 bytes)
      //   Repeated ops until output reaches `original_size`:
      //     kOpCopy (1B) + base_offset (u32 LE) + len (u32 LE)
      //     kOpXor  (1B) + base_offset (u32 LE) + len (u32 LE) + delta_bytes[len] (new[i] ^ base[off+i])
      //     kOpLiteral (1B) + len (u32 LE) + literal_bytes[len]
      [[nodiscard]] inline bool buildLzmaDeltaStream(std::span<const uint8_t> base,
                                                     std::span<const uint8_t> target,
                                                     std::vector<uint8_t>& out_stream) {
        out_stream.clear();
        out_stream.insert(out_stream.end(), std::begin(kLzmaDeltaMagic), std::end(kLzmaDeltaMagic));

        const std::size_t shared = std::min(base.size(), target.size());
        std::size_t pos = 0u;
        std::vector<uint8_t> pending_literal;

        auto flush_literal = [&]() {
          if (pending_literal.empty()) {
            return;
          }
          out_stream.push_back(kOpLiteral);
          appendLe32(out_stream, static_cast<uint32_t>(pending_literal.size()));
          out_stream.insert(out_stream.end(), pending_literal.begin(), pending_literal.end());
          pending_literal.clear();
        };

        while (pos < shared) {
          const std::size_t rem = shared - pos;
          const std::size_t chunk = std::min(kLzmaDeltaBlockSize, rem);
          std::size_t diff_bytes = 0u;
          for (std::size_t i = 0u; i < chunk; ++i) {
            if (base[pos + i] != target[pos + i]) {
              ++diff_bytes;
            }
          }

          if (diff_bytes == 0u) {
            // Extend contiguous identical region.
            std::size_t run_end = pos + chunk;
            while (run_end < shared && base[run_end] == target[run_end]) {
              ++run_end;
            }
            flush_literal();
            out_stream.push_back(kOpCopy);
            appendLe32(out_stream, static_cast<uint32_t>(pos));
            appendLe32(out_stream, static_cast<uint32_t>(run_end - pos));
            pos = run_end;
          } else if (diff_bytes <= chunk / 2u) {
            // Sparse differences: XOR delta compresses extremely tightly under LZMA2.
            flush_literal();
            out_stream.push_back(kOpXor);
            appendLe32(out_stream, static_cast<uint32_t>(pos));
            appendLe32(out_stream, static_cast<uint32_t>(chunk));
            for (std::size_t i = 0u; i < chunk; ++i) {
              out_stream.push_back(static_cast<uint8_t>(target[pos + i] ^ base[pos + i]));
            }
            pos += chunk;
          } else {
            pending_literal.insert(pending_literal.end(), target.begin() + static_cast<std::ptrdiff_t>(pos),
                                   target.begin() + static_cast<std::ptrdiff_t>(pos + chunk));
            pos += chunk;
          }
        }

        if (pos < target.size()) {
          pending_literal.insert(pending_literal.end(), target.begin() + static_cast<std::ptrdiff_t>(pos),
                                 target.end());
        }
        flush_literal();
        return true;
      }

      [[nodiscard]] inline bool applyLzmaDeltaStream(std::span<const uint8_t> base,
                                                     std::span<const uint8_t> stream,
                                                     std::size_t expected_size,
                                                     std::vector<uint8_t>& out) {
        out.clear();
        if (stream.size() < 4u || std::memcmp(stream.data(), kLzmaDeltaMagic, 4u) != 0) {
          return false;
        }
        out.reserve(expected_size);

        std::size_t in_pos = 4u;
        while (in_pos < stream.size()) {
          const uint8_t op = stream[in_pos++];
          if (op == kOpLiteral) {
            if (stream.size() - in_pos < 4u) {
              out.clear();
              return false;
            }
            const uint32_t len = readLe32(stream.data() + in_pos);
            in_pos += 4u;
            if (len > stream.size() - in_pos || len > expected_size - out.size()) {
              out.clear();
              return false;
            }
            out.insert(out.end(), stream.begin() + static_cast<std::ptrdiff_t>(in_pos),
                       stream.begin() + static_cast<std::ptrdiff_t>(in_pos + len));
            in_pos += len;
          } else if (op == kOpCopy) {
            if (stream.size() - in_pos < 8u) {
              out.clear();
              return false;
            }
            const uint32_t off = readLe32(stream.data() + in_pos);
            const uint32_t len = readLe32(stream.data() + in_pos + 4u);
            in_pos += 8u;
            if (off > base.size() || len > base.size() - off || len > expected_size - out.size()) {
              out.clear();
              return false;
            }
            out.insert(out.end(), base.begin() + static_cast<std::ptrdiff_t>(off),
                       base.begin() + static_cast<std::ptrdiff_t>(off + len));
          } else if (op == kOpXor) {
            if (stream.size() - in_pos < 8u) {
              out.clear();
              return false;
            }
            const uint32_t off = readLe32(stream.data() + in_pos);
            const uint32_t len = readLe32(stream.data() + in_pos + 4u);
            in_pos += 8u;
            if (off > base.size() || len > base.size() - off || len > stream.size() - in_pos ||
                len > expected_size - out.size()) {
              out.clear();
              return false;
            }
            const std::size_t out_start = out.size();
            out.resize(out_start + len);
            for (uint32_t i = 0u; i < len; ++i) {
              out[out_start + i] = static_cast<uint8_t>(base[off + i] ^ stream[in_pos + i]);
            }
            in_pos += len;
          } else {
            out.clear();
            return false;
          }
        }

        if (out.size() != expected_size) {
          out.clear();
          return false;
        }
        return true;
      }
#endif  // FPAK_ENABLE_LZMA

      [[nodiscard]] inline std::vector<uint8_t> wrapEncoded(const EncodedHeader& hdr,
                                                            std::span<const uint8_t> payload) {
        std::vector<uint8_t> out(EncodedHeader::kSize + payload.size());
        writeHeader(out.data(), hdr);
        if (!payload.empty()) {
          std::memcpy(out.data() + EncodedHeader::kSize, payload.data(), payload.size());
        }
        return out;
      }

    }  // namespace detail

    /// @brief Encodes `data` as a standalone compressed entry payload (16-byte `EncodedHeader` + stream).
    [[nodiscard]] inline std::vector<uint8_t> encodeCompressed(std::span<const uint8_t> data, CompressionCodec codec) {
      if (data.size() > std::numeric_limits<uint32_t>::max()) {
        return {};
      }
      std::vector<uint8_t> payload;
      bool ok = false;
      if (codec == CompressionCodec::Zstd) {
#if FPAK_ENABLE_ZSTD
        ok = detail::compressZstdImpl(data, {}, payload);
#endif
      } else if (codec == CompressionCodec::Lzma) {
#if FPAK_ENABLE_LZMA
        ok = detail::compressLzmaImpl(data, payload);
#endif
      } else if (codec == CompressionCodec::Lz4) {
        ok = lz4::compressBlockHC(data, payload);
      }
      if (!ok) {
        return {};
      }
      EncodedHeader hdr{};
      hdr.original_size = static_cast<uint32_t>(data.size());
      hdr.original_crc32 = crc32(data);
      hdr.base_crc32 = 0u;
      hdr.reserved = 0u;
      return detail::wrapEncoded(hdr, payload);
    }

    /// @brief Encodes `new_data` relative to `base_data` (16-byte `EncodedHeader` + delta stream).
    [[nodiscard]] inline std::vector<uint8_t> encodeDelta(std::span<const uint8_t> base_data,
                                                          std::span<const uint8_t> new_data,
                                                          DeltaCodec codec) {
      if (new_data.size() > std::numeric_limits<uint32_t>::max()) {
        return {};
      }
      std::vector<uint8_t> payload;
      bool ok = false;
      if (codec == DeltaCodec::Zstd) {
#if FPAK_ENABLE_ZSTD
        ok = detail::compressZstdImpl(new_data, base_data, payload);
#endif
      } else if (codec == DeltaCodec::Lzma) {
#if FPAK_ENABLE_LZMA
        std::vector<uint8_t> delta_stream;
        if (detail::buildLzmaDeltaStream(base_data, new_data, delta_stream)) {
          ok = detail::compressLzmaImpl(delta_stream, payload);
        }
#endif
      }
#if !FPAK_ENABLE_ZSTD && !FPAK_ENABLE_LZMA
      (void)base_data;
#endif
      if (!ok) {
        return {};
      }
      EncodedHeader hdr{};
      hdr.original_size = static_cast<uint32_t>(new_data.size());
      hdr.original_crc32 = crc32(new_data);
      hdr.base_crc32 = crc32(base_data);
      hdr.reserved = 0u;
      return detail::wrapEncoded(hdr, payload);
    }

    /// @brief Decodes a compressed or delta entry payload according to `entry_flags`.
    /// Validates `EncodedHeader`, `max_decoded_size`, base CRC-32 (for delta entries), and output CRC-32.
    [[nodiscard]] inline bool decode(uint8_t flags,
                                     std::span<const uint8_t> encoded_payload,
                                     std::span<const uint8_t> base_data,
                                     bool has_base,
                                     std::vector<uint8_t>& out_buf,
                                     std::size_t max_decoded_size = kDefaultMaxDecodedSize) {
      out_buf.clear();
      if (!detail::validateCodecFlags(flags)) {
        return false;
      }

      const uint8_t codec_bits = static_cast<uint8_t>(flags & entry_flags::kCodecMask);
      if (codec_bits == 0u) {
        if (encoded_payload.size() > max_decoded_size) {
          return false;
        }
        out_buf.assign(encoded_payload.begin(), encoded_payload.end());
        return true;
      }

      if (encoded_payload.size() < EncodedHeader::kSize) {
        return false;
      }
      const EncodedHeader hdr = detail::readHeader(encoded_payload.data());
      if (hdr.reserved != 0u || hdr.original_size > max_decoded_size) {
        return false;
      }
      const std::span<const uint8_t> stream = encoded_payload.subspan(EncodedHeader::kSize);

#if !FPAK_ENABLE_ZSTD && !FPAK_ENABLE_LZMA
      (void)base_data;
      (void)has_base;
#endif

      if (codec_bits == entry_flags::kCompressedZstd) {
#if FPAK_ENABLE_ZSTD
        if (!detail::decompressZstdImpl(stream, {}, hdr.original_size, out_buf)) {
          return false;
        }
#else
        return false;
#endif
      } else if (codec_bits == entry_flags::kCompressedLzma) {
#if FPAK_ENABLE_LZMA
        if (!detail::decompressLzmaImpl(stream, hdr.original_size, out_buf)) {
          return false;
        }
#else
        return false;
#endif
      } else if (codec_bits == entry_flags::kCompressedLz4) {
        out_buf.resize(hdr.original_size);
        if (!lz4::decompressBlock(stream, out_buf, hdr.original_size)) {
          out_buf.clear();
          return false;
        }
      } else if (codec_bits == entry_flags::kDeltaZstd) {
#if FPAK_ENABLE_ZSTD
        if (!has_base || crc32(base_data) != hdr.base_crc32) {
          return false;
        }
        if (!detail::decompressZstdImpl(stream, base_data, hdr.original_size, out_buf)) {
          return false;
        }
#else
        return false;
#endif
      } else if (codec_bits == entry_flags::kDeltaLzma) {
#if FPAK_ENABLE_LZMA
        if (!has_base || crc32(base_data) != hdr.base_crc32) {
          return false;
        }
        // Cap intermediate delta stream proportionally to avoid amplification bombs.
        const std::size_t stream_cap = std::min(max_decoded_size + (max_decoded_size / 4u) + 4096u,
                                                static_cast<std::size_t>(512u * 1024u * 1024u));
        std::vector<uint8_t> delta_stream;
        uint64_t memlimit = UINT64_MAX;
        std::size_t in_pos = 0u;
        lzma_stream strm = LZMA_STREAM_INIT;
        if (lzma_auto_decoder(&strm, memlimit, 0u) != LZMA_OK) {
          return false;
        }
        strm.next_in = stream.data();
        strm.avail_in = stream.size();
        uint8_t chunk[16384];
        lzma_ret ret = LZMA_OK;
        while (ret == LZMA_OK) {
          strm.next_out = chunk;
          strm.avail_out = sizeof(chunk);
          ret = lzma_code(&strm, strm.avail_in == 0u ? LZMA_FINISH : LZMA_RUN);
          const std::size_t produced = sizeof(chunk) - strm.avail_out;
          if (produced > stream_cap - delta_stream.size()) {
            lzma_end(&strm);
            return false;
          }
          delta_stream.insert(delta_stream.end(), chunk, chunk + produced);
          in_pos = stream.size() - strm.avail_in;
        }
        lzma_end(&strm);
        if (ret != LZMA_STREAM_END || in_pos != stream.size()) {
          return false;
        }
        if (!detail::applyLzmaDeltaStream(base_data, delta_stream, hdr.original_size, out_buf)) {
          return false;
        }
#else
        return false;
#endif
      } else {
        return false;
      }

      if (crc32(out_buf) != hdr.original_crc32) {
        out_buf.clear();
        return false;
      }
      return true;
    }

  }  // namespace codec

}  // namespace fpak
