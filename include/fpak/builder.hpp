#pragma once

/// @file builder.hpp
/// @brief Cold-path `.fpak` v1 archive builder.

#include <fpak/fpak.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string_view>
#include <vector>

namespace fpak {

  /// @brief Cold-path builder that produces canonical, sorted `.fpak` v1 archives.
  class Builder {
   public:
    static constexpr std::size_t kPayloadAlignment = 16u;

    void add(uint64_t id, std::span<const uint8_t> data, uint8_t kind = 0u, uint8_t flags = entry_flags::kNone) {
      Record rec;
      rec.id = id;
      rec.kind = kind;
      rec.flags = flags;
      if ((flags & entry_flags::kTombstone) == 0u) {
        rec.bytes.assign(data.begin(), data.end());
      }
      upsert(std::move(rec));
    }

    void add(std::string_view name,
             std::span<const uint8_t> data,
             uint8_t kind = 0u,
             uint8_t flags = entry_flags::kNone) {
      add(fnv1a64(name), data, kind, flags);
    }

    void addTombstone(uint64_t id, uint8_t kind = 0u) {
      Record rec;
      rec.id = id;
      rec.kind = kind;
      rec.flags = entry_flags::kTombstone;
      upsert(std::move(rec));
    }

    void addTombstone(std::string_view name, uint8_t kind = 0u) {
      addTombstone(fnv1a64(name), kind);
    }

    /// @brief Compresses `data` with Zstd, LZMA, or LZ4 and inserts the encoded entry. Returns false on codec failure.
    [[nodiscard]] bool addCompressed(uint64_t id,
                                     std::span<const uint8_t> data,
                                     CompressionCodec codec,
                                     uint8_t kind = 0u,
                                     uint8_t extra_flags = entry_flags::kNone) {
      uint8_t flag = entry_flags::kNone;
      switch (codec) {
        case CompressionCodec::Zstd:
          flag = entry_flags::kCompressedZstd;
          break;
        case CompressionCodec::Lzma:
          flag = entry_flags::kCompressedLzma;
          break;
        case CompressionCodec::Lz4:
          flag = entry_flags::kCompressedLz4;
          break;
        default:
          return false;
      }
      const auto encoded = codec::encodeCompressed(data, codec);
      if (encoded.empty()) {
        return false;
      }
      add(id, encoded, kind, static_cast<uint8_t>((extra_flags & ~entry_flags::kCodecMask) | flag));
      return true;
    }

    [[nodiscard]] bool addCompressed(std::string_view name,
                                     std::span<const uint8_t> data,
                                     CompressionCodec codec,
                                     uint8_t kind = 0u,
                                     uint8_t extra_flags = entry_flags::kNone) {
      return addCompressed(fnv1a64(name), data, codec, kind, extra_flags);
    }

    /// @brief Delta-encodes `new_data` against `base_data` with Zstd or LZMA and inserts the entry.
    [[nodiscard]] bool addDelta(uint64_t id,
                                std::span<const uint8_t> base_data,
                                std::span<const uint8_t> new_data,
                                DeltaCodec codec,
                                uint8_t kind = 0u,
                                uint8_t extra_flags = entry_flags::kNone) {
      const auto encoded = codec::encodeDelta(base_data, new_data, codec);
      if (encoded.empty()) {
        return false;
      }
      const uint8_t flag = codec == DeltaCodec::Zstd ? entry_flags::kDeltaZstd : entry_flags::kDeltaLzma;
      add(id, encoded, kind, static_cast<uint8_t>((extra_flags & ~entry_flags::kCodecMask) | flag));
      return true;
    }

    [[nodiscard]] bool addDelta(std::string_view name,
                                std::span<const uint8_t> base_data,
                                std::span<const uint8_t> new_data,
                                DeltaCodec codec,
                                uint8_t kind = 0u,
                                uint8_t extra_flags = entry_flags::kNone) {
      return addDelta(fnv1a64(name), base_data, new_data, codec, kind, extra_flags);
    }

    /// @brief Tries enabled codecs (Zstd, LZMA, LZ4, and Zstd-delta / LZMA-delta if `base_data` is given),
    /// storing the smallest representation strictly smaller than 95% of the raw size (otherwise falling back to raw).
    void addAutoEncoded(uint64_t id,
                        std::span<const uint8_t> new_data,
                        std::optional<std::span<const uint8_t>> base_data = std::nullopt,
                        uint8_t kind = 0u,
                        uint8_t extra_flags = entry_flags::kNone) {
      uint8_t best_flag = entry_flags::kNone;
      std::vector<uint8_t> best_bytes;
      const std::size_t raw_size = new_data.size();
      std::size_t best_size = raw_size;

      auto consider = [&](uint8_t flag, std::vector<uint8_t> candidate) {
        if (candidate.empty()) {
          return;
        }
        const bool under_threshold =
            static_cast<uint64_t>(candidate.size()) * 100ull < static_cast<uint64_t>(raw_size) * 95ull;
        if (under_threshold && candidate.size() < best_size) {
          best_size = candidate.size();
          best_flag = flag;
          best_bytes = std::move(candidate);
        }
      };

#if FPAK_ENABLE_ZSTD
      consider(entry_flags::kCompressedZstd, codec::encodeCompressed(new_data, CompressionCodec::Zstd));
#endif
#if FPAK_ENABLE_LZMA
      consider(entry_flags::kCompressedLzma, codec::encodeCompressed(new_data, CompressionCodec::Lzma));
#endif
      consider(entry_flags::kCompressedLz4, codec::encodeCompressed(new_data, CompressionCodec::Lz4));
      if (base_data.has_value()) {
#if FPAK_ENABLE_ZSTD
        consider(entry_flags::kDeltaZstd, codec::encodeDelta(*base_data, new_data, DeltaCodec::Zstd));
#endif
#if FPAK_ENABLE_LZMA
        consider(entry_flags::kDeltaLzma, codec::encodeDelta(*base_data, new_data, DeltaCodec::Lzma));
#endif
      }
#if !FPAK_ENABLE_ZSTD && !FPAK_ENABLE_LZMA
      (void)base_data;
#endif

      const uint8_t clean_extra = static_cast<uint8_t>(extra_flags & ~entry_flags::kCodecMask);
      if (best_flag == entry_flags::kNone) {
        add(id, new_data, kind, clean_extra);
      } else {
        add(id, best_bytes, kind, static_cast<uint8_t>(clean_extra | best_flag));
      }
    }

    void addAutoEncoded(std::string_view name,
                        std::span<const uint8_t> new_data,
                        std::optional<std::span<const uint8_t>> base_data = std::nullopt,
                        uint8_t kind = 0u,
                        uint8_t extra_flags = entry_flags::kNone) {
      addAutoEncoded(fnv1a64(name), new_data, base_data, kind, extra_flags);
    }

    void clear() noexcept {
      records_.clear();
    }

    [[nodiscard]] std::size_t size() const noexcept {
      return records_.size();
    }

    [[nodiscard]] bool empty() const noexcept {
      return records_.empty();
    }

    /// @brief Builds the serialized `.fpak` v1 archive.
    /// @param header_flags Combination of `fpak::flags::*`. If `kHasHmacSha256` is set, `hmac_key` must be non-empty.
    /// @param hmac_key Signing key used when `header_flags` includes `flags::kHasHmacSha256`.
    /// @return Archive bytes, or an empty vector if arguments exceed format limits or required key is missing.
    [[nodiscard]] std::vector<uint8_t> build(uint16_t header_flags = flags::kHasSha256,
                                             std::span<const uint8_t> hmac_key = {}) const {
      if ((header_flags & flags::kHasEd25519) != 0u) {
        return {};
      }
      return buildInternal(header_flags, hmac_key);
    }

    /// @brief Builds an Ed25519-signed `.fpak` v1 archive.
    /// Sets `flags::kHasSha256 | flags::kHasEd25519 | extra_flags`, writes the SHA-256 digest over
    /// `[toc_offset .. total_size)` into `Header::digest`, and appends a 64-byte Ed25519 signature
    /// over the 64-byte serialized header at `[total_size .. total_size + 64)`.
    [[nodiscard]] std::vector<uint8_t> buildEd25519(std::span<const uint8_t, ed25519::kSeedSize> seed,
                                                    uint16_t extra_flags = flags::kNone) const {
      if ((extra_flags & flags::kHasHmacSha256) != 0u) {
        return {};
      }
      const uint16_t hflags = static_cast<uint16_t>(extra_flags | flags::kHasSha256 | flags::kHasEd25519);
      std::vector<uint8_t> out = buildInternal(hflags, {});
      if (out.empty()) {
        return {};
      }
      const std::span<const uint8_t> header_bytes(out.data(), sizeof(Header));
      const ed25519::Signature sig = ed25519::sign(seed, header_bytes);
      out.insert(out.end(), sig.begin(), sig.end());
      return out;
    }

   private:
    [[nodiscard]] std::vector<uint8_t> buildInternal(uint16_t header_flags, std::span<const uint8_t> hmac_key) const {
      const bool has_hmac = (header_flags & flags::kHasHmacSha256) != 0u;
      const bool has_sha256 = (header_flags & flags::kHasSha256) != 0u;
      if (has_hmac && hmac_key.empty()) {
        return {};
      }
      if (records_.size() > std::numeric_limits<uint32_t>::max()) {
        return {};
      }

      if (has_hmac && has_sha256) {
        header_flags = static_cast<uint16_t>(header_flags & ~flags::kHasSha256);
      }

      std::vector<std::size_t> order(records_.size());
      for (std::size_t i = 0u; i < order.size(); ++i) {
        order[i] = i;
      }
      std::sort(order.begin(), order.end(),
                [this](std::size_t a, std::size_t b) { return records_[a].id < records_[b].id; });

      const uint64_t toc_offset = sizeof(Header);
      const uint64_t toc_bytes = static_cast<uint64_t>(order.size()) * sizeof(Entry);
      const uint64_t payload_offset = alignUp(toc_offset + toc_bytes, kPayloadAlignment);

      std::vector<Entry> toc;
      toc.reserve(order.size());

      uint64_t cursor = payload_offset;
      for (const std::size_t idx : order) {
        const Record& rec = records_[idx];
        Entry entry{};
        entry.id = rec.id;
        entry.kind = rec.kind;
        entry.flags = rec.flags;

        if ((rec.flags & entry_flags::kTombstone) != 0u) {
          entry.offset = 0u;
          entry.size = 0u;
          entry.crc32 = 0u;
        } else {
          if (rec.bytes.size() > std::numeric_limits<uint32_t>::max() ||
              cursor > std::numeric_limits<uint32_t>::max()) {
            return {};
          }
          entry.offset = static_cast<uint32_t>(cursor);
          entry.size = static_cast<uint32_t>(rec.bytes.size());
          entry.crc32 = crc32(rec.bytes);
          cursor = alignUp(cursor + static_cast<uint64_t>(rec.bytes.size()), kPayloadAlignment);
        }
        toc.push_back(entry);
      }

      const uint64_t total_size = cursor;
      if (total_size > static_cast<uint64_t>(std::numeric_limits<std::size_t>::max())) {
        return {};
      }

      std::vector<uint8_t> out(static_cast<std::size_t>(total_size), 0u);

      // Write sorted TOC entries.
      for (std::size_t i = 0u; i < toc.size(); ++i) {
        Entry wire = toc[i];
        detail::swapEntryEndianIfBig(wire);
        std::memcpy(out.data() + static_cast<std::size_t>(toc_offset) + i * sizeof(Entry), &wire, sizeof(Entry));
      }

      // Write payloads.
      for (std::size_t i = 0u; i < order.size(); ++i) {
        const Record& rec = records_[order[i]];
        if ((rec.flags & entry_flags::kTombstone) == 0u && !rec.bytes.empty()) {
          std::memcpy(out.data() + toc[i].offset, rec.bytes.data(), rec.bytes.size());
        }
      }

      Header hdr{};
      hdr.magic = Header::kMagic;
      hdr.version = Header::kVersion;
      hdr.flags = header_flags;
      hdr.entry_count = static_cast<uint32_t>(toc.size());
      hdr.toc_offset = static_cast<uint32_t>(toc_offset);
      hdr.payload_offset = payload_offset;
      hdr.total_size = total_size;

      const std::span<const uint8_t> hashed_region(out.data() + static_cast<std::size_t>(toc_offset),
                                                   static_cast<std::size_t>(total_size - toc_offset));
      if (has_hmac) {
        const auto mac = Sha256::hmac(hmac_key, hashed_region);
        std::memcpy(hdr.digest, mac.data(), mac.size());
      } else if (has_sha256) {
        const auto digest = Sha256::hash(hashed_region);
        std::memcpy(hdr.digest, digest.data(), digest.size());
      }

      detail::swapHeaderEndianIfBig(hdr);
      std::memcpy(out.data(), &hdr, sizeof(Header));
      return out;
    }

    struct Record {
      uint64_t id{0u};
      uint8_t kind{0u};
      uint8_t flags{0u};
      std::vector<uint8_t> bytes{};
    };

    [[nodiscard]] static constexpr uint64_t alignUp(uint64_t value, uint64_t alignment) noexcept {
      const uint64_t rem = value % alignment;
      return rem == 0u ? value : (value + (alignment - rem));
    }

    void upsert(Record rec) {
      for (auto& existing : records_) {
        if (existing.id == rec.id) {
          existing = std::move(rec);
          return;
        }
      }
      records_.push_back(std::move(rec));
    }

    std::vector<Record> records_{};
  };

}  // namespace fpak
