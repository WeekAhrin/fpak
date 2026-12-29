#pragma once

/// @file fpak.hpp
/// @brief Zero-allocation `.fpak` v1 archive reader (`View`) and binary format definitions.

#include <fpak/codec.hpp>
#include <fpak/ed25519.hpp>
#include <fpak/hash.hpp>

#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string_view>

namespace fpak {

  /// @brief Flags stored in `Header::flags`.
  namespace flags {
    inline constexpr uint16_t kNone = 0;
    inline constexpr uint16_t kHasSha256 = 1u << 0;
    inline constexpr uint16_t kHasHmacSha256 = 1u << 1;
    inline constexpr uint16_t kStaticRoData = 1u << 2;
    inline constexpr uint16_t kHasEd25519 = 1u << 3;
  }  // namespace flags

  /// @brief Flags stored in `Entry::flags`. Codec flags are defined in `<fpak/codec.hpp>`; bits 6..7 are reserved.
  namespace entry_flags {
    // kNone, kTombstone, kCompressedZstd, kCompressedLzma, kDeltaZstd, kDeltaLzma, kCompressedLz4, and kCodecMask are
    // defined in codec.hpp.
  }  // namespace entry_flags

  /// @brief 64-byte binary header at offset 0 of a `.fpak` v1 archive (little-endian).
  struct alignas(8) Header {
    static constexpr uint32_t kMagic = 0x4B415046u;  // "FPAK" little-endian
    static constexpr uint16_t kVersion = 1u;

    uint32_t magic{kMagic};
    uint16_t version{kVersion};
    uint16_t flags{flags::kNone};
    uint32_t entry_count{0};
    uint32_t toc_offset{64};
    uint64_t payload_offset{64};
    uint64_t total_size{64};
    uint8_t digest[32]{};  // SHA-256 or HMAC-SHA256 over [toc_offset .. total_size)
  };
  static_assert(sizeof(Header) == 64);

  /// @brief 24-byte sorted TOC entry inside a `.fpak` v1 archive (little-endian).
  struct alignas(8) Entry {
    uint64_t id{0};
    uint32_t offset{0};
    uint32_t size{0};
    uint8_t kind{0};   // Opaque caller-defined tag.
    uint8_t flags{0};  // Bit 0: entry_flags::kTombstone; bits 1..7 reserved for callers.
    uint16_t reserved{0};
    uint32_t crc32{0};
  };
  static_assert(sizeof(Entry) == 24);

  /// @brief Validation and lookup status codes returned by `View` and `OverlayStack`.
  enum class Status : uint8_t {
    Ok,
    InvalidHeader,
    InvalidBounds,
    InvalidDigest,
    MissingKey,
    NotFound,
    CrcMismatch,
    Tombstoned,
  };

  namespace detail {

    [[nodiscard]] inline uint16_t byteswap16(uint16_t v) noexcept {
#if defined(__cpp_lib_byteswap) && __cpp_lib_byteswap >= 202110L
      return std::byteswap(v);
#else
      return static_cast<uint16_t>((v >> 8u) | (v << 8u));
#endif
    }

    [[nodiscard]] inline uint64_t byteswap64(uint64_t v) noexcept {
#if defined(__cpp_lib_byteswap) && __cpp_lib_byteswap >= 202110L
      return std::byteswap(v);
#else
      return ((v & 0x00000000000000FFull) << 56u) | ((v & 0x000000000000FF00ull) << 40u) |
             ((v & 0x0000000000FF0000ull) << 24u) | ((v & 0x00000000FF000000ull) << 8u) |
             ((v & 0x000000FF00000000ull) >> 8u) | ((v & 0x0000FF0000000000ull) >> 24u) |
             ((v & 0x00FF000000000000ull) >> 40u) | ((v & 0xFF00000000000000ull) >> 56u);
#endif
    }

    inline void swapHeaderEndianIfBig(Header& hdr) noexcept {
      if constexpr (std::endian::native == std::endian::big) {
        hdr.magic = byteswap32(hdr.magic);
        hdr.version = byteswap16(hdr.version);
        hdr.flags = byteswap16(hdr.flags);
        hdr.entry_count = byteswap32(hdr.entry_count);
        hdr.toc_offset = byteswap32(hdr.toc_offset);
        hdr.payload_offset = byteswap64(hdr.payload_offset);
        hdr.total_size = byteswap64(hdr.total_size);
      }
    }

    inline void swapEntryEndianIfBig(Entry& entry) noexcept {
      if constexpr (std::endian::native == std::endian::big) {
        entry.id = byteswap64(entry.id);
        entry.offset = byteswap32(entry.offset);
        entry.size = byteswap32(entry.size);
        entry.reserved = byteswap16(entry.reserved);
        entry.crc32 = byteswap32(entry.crc32);
      }
    }

    [[nodiscard]] inline Header readHeaderUnaligned(const uint8_t* ptr) noexcept {
      Header hdr{};
      std::memcpy(&hdr, ptr, sizeof(Header));
      swapHeaderEndianIfBig(hdr);
      return hdr;
    }

    [[nodiscard]] inline Entry readEntryUnaligned(const uint8_t* ptr) noexcept {
      Entry entry{};
      std::memcpy(&entry, ptr, sizeof(Entry));
      swapEntryEndianIfBig(entry);
      return entry;
    }

  }  // namespace detail

  /// @brief Non-owning, zero-allocation view over a `.fpak` v1 archive buffer.
  class View {
   public:
    constexpr View() noexcept = default;

    /// @brief Mounts and validates a `.fpak` buffer, optionally verifying SHA-256 or HMAC-SHA256.
    [[nodiscard]] static std::optional<View> mount(std::span<const uint8_t> data,
                                                   std::span<const uint8_t> verify_key = {},
                                                   Status* out_status = nullptr) noexcept {
      auto fail = [out_status](Status s) noexcept -> std::optional<View> {
        if (out_status != nullptr) {
          *out_status = s;
        }
        return std::nullopt;
      };

      if (data.size() < sizeof(Header)) {
        return fail(Status::InvalidHeader);
      }

      const Header hdr = detail::readHeaderUnaligned(data.data());
      if (hdr.magic != Header::kMagic || hdr.version != Header::kVersion) {
        return fail(Status::InvalidHeader);
      }

      const bool has_hmac = (hdr.flags & flags::kHasHmacSha256) != 0u;
      const bool has_sha256 = (hdr.flags & flags::kHasSha256) != 0u;
      const bool has_ed25519 = (hdr.flags & flags::kHasEd25519) != 0u;
      if (has_hmac && has_sha256) {
        return fail(Status::InvalidHeader);
      }
      if (has_ed25519) {
        return fail(Status::MissingKey);
      }

      if (hdr.total_size > data.size() || hdr.toc_offset < sizeof(Header) || hdr.payload_offset < hdr.toc_offset ||
          hdr.payload_offset > hdr.total_size) {
        return fail(Status::InvalidBounds);
      }

      const uint64_t toc_bytes = static_cast<uint64_t>(hdr.entry_count) * sizeof(Entry);
      if (toc_bytes > hdr.payload_offset - hdr.toc_offset) {
        return fail(Status::InvalidBounds);
      }

      const std::span<const uint8_t> hashed_region =
          data.subspan(hdr.toc_offset, static_cast<std::size_t>(hdr.total_size - hdr.toc_offset));
      if (has_hmac) {
        if (verify_key.empty()) {
          return fail(Status::MissingKey);
        }
        const auto expected = Sha256::hmac(verify_key, hashed_region);
        if (!Sha256::constantTimeEquals(expected, hdr.digest)) {
          return fail(Status::InvalidDigest);
        }
      } else if (has_sha256) {
        const auto expected = Sha256::hash(hashed_region);
        if (!Sha256::constantTimeEquals(expected, hdr.digest)) {
          return fail(Status::InvalidDigest);
        }
      }

      return validateTocAndFinalize(data, hdr, out_status);
    }

    /// @brief Mounts and validates an Ed25519-signed `.fpak` v1 buffer.
    /// Requires `flags::kHasEd25519 | flags::kHasSha256` (without `kHasHmacSha256`), verifies the
    /// 64-byte trailer signature at `[total_size .. total_size + 64)` over the 64-byte serialized
    /// header, and verifies the header SHA-256 digest over `[toc_offset .. total_size)`.
    [[nodiscard]] static std::optional<View> mountEd25519(std::span<const uint8_t> data,
                                                          std::span<const uint8_t, ed25519::kPublicKeySize> public_key,
                                                          Status* out_status = nullptr) noexcept {
      auto fail = [out_status](Status s) noexcept -> std::optional<View> {
        if (out_status != nullptr) {
          *out_status = s;
        }
        return std::nullopt;
      };

      if (data.size() < sizeof(Header)) {
        return fail(Status::InvalidHeader);
      }

      const Header hdr = detail::readHeaderUnaligned(data.data());
      if (hdr.magic != Header::kMagic || hdr.version != Header::kVersion) {
        return fail(Status::InvalidHeader);
      }

      const bool has_hmac = (hdr.flags & flags::kHasHmacSha256) != 0u;
      const bool has_sha256 = (hdr.flags & flags::kHasSha256) != 0u;
      const bool has_ed25519 = (hdr.flags & flags::kHasEd25519) != 0u;
      if (!has_ed25519 || !has_sha256 || has_hmac) {
        return fail(Status::InvalidHeader);
      }

      if (hdr.total_size > data.size() || data.size() - hdr.total_size < ed25519::kSignatureSize ||
          hdr.toc_offset < sizeof(Header) || hdr.payload_offset < hdr.toc_offset ||
          hdr.payload_offset > hdr.total_size) {
        return fail(Status::InvalidBounds);
      }

      const uint64_t toc_bytes = static_cast<uint64_t>(hdr.entry_count) * sizeof(Entry);
      if (toc_bytes > hdr.payload_offset - hdr.toc_offset) {
        return fail(Status::InvalidBounds);
      }

      const auto header_bytes = data.first<sizeof(Header)>();
      const auto sig_bytes = data.subspan(static_cast<std::size_t>(hdr.total_size), ed25519::kSignatureSize);
      if (!ed25519::verify(public_key, header_bytes, sig_bytes.first<ed25519::kSignatureSize>())) {
        return fail(Status::InvalidDigest);
      }

      const std::span<const uint8_t> hashed_region =
          data.subspan(hdr.toc_offset, static_cast<std::size_t>(hdr.total_size - hdr.toc_offset));
      const auto expected = Sha256::hash(hashed_region);
      if (!Sha256::constantTimeEquals(expected, hdr.digest)) {
        return fail(Status::InvalidDigest);
      }

      return validateTocAndFinalize(data, hdr, out_status);
    }

    [[nodiscard]] constexpr bool isValid() const noexcept {
      return valid_;
    }

    [[nodiscard]] constexpr bool isImmutableRoData() const noexcept {
      return valid_ && (header_.flags & flags::kStaticRoData) != 0u;
    }

    [[nodiscard]] constexpr const Header& header() const noexcept {
      return header_;
    }

    [[nodiscard]] constexpr uint32_t entryCount() const noexcept {
      return valid_ ? header_.entry_count : 0u;
    }

    /// @brief Returns a value copy of TOC entry `index` using `std::memcpy` for unaligned safety.
    [[nodiscard]] std::optional<Entry> entryAt(uint32_t index) const noexcept {
      if (!valid_ || index >= header_.entry_count) {
        return std::nullopt;
      }
      const std::size_t byte_off =
          static_cast<std::size_t>(header_.toc_offset) + static_cast<std::size_t>(index) * sizeof(Entry);
      return detail::readEntryUnaligned(data_.data() + byte_off);
    }

    /// @brief Binary-searches the sorted TOC for `id`.
    [[nodiscard]] std::optional<Entry> findEntry(uint64_t id) const noexcept {
      if (!valid_ || header_.entry_count == 0u) {
        return std::nullopt;
      }
      uint32_t lo = 0u;
      uint32_t hi = header_.entry_count;
      while (lo < hi) {
        const uint32_t mid = lo + (hi - lo) / 2u;
        const auto entry = entryAt(mid);
        if (!entry.has_value()) {
          return std::nullopt;
        }
        if (entry->id == id) {
          return entry;
        }
        if (entry->id < id) {
          lo = mid + 1u;
        } else {
          hi = mid;
        }
      }
      return std::nullopt;
    }

    /// @brief Binary-searches the sorted TOC for `fnv1a64(name)`.
    [[nodiscard]] std::optional<Entry> findEntry(std::string_view name) const noexcept {
      return findEntry(fnv1a64(name));
    }

    /// @brief Returns the raw payload slice for `entry`, or `std::nullopt` for tombstones or invalid bounds.
    [[nodiscard]] std::optional<std::span<const uint8_t>> payloadFor(const Entry& entry) const noexcept {
      if (!valid_ || (entry.flags & entry_flags::kTombstone) != 0u) {
        return std::nullopt;
      }
      if (entry.size == 0u) {
        if (entry.offset != 0u && (entry.offset < header_.payload_offset || entry.offset > header_.total_size)) {
          return std::nullopt;
        }
        return std::span<const uint8_t>{};
      }
      const uint64_t end = static_cast<uint64_t>(entry.offset) + static_cast<uint64_t>(entry.size);
      if (entry.offset < header_.payload_offset || end > header_.total_size) {
        return std::nullopt;
      }
      return data_.subspan(entry.offset, entry.size);
    }

    /// @brief Verifies the IEEE 802.3 CRC-32 stored in `entry` against its payload bytes.
    [[nodiscard]] bool verifyEntryCrc(const Entry& entry) const noexcept {
      if (!valid_) {
        return false;
      }
      if ((entry.flags & entry_flags::kTombstone) != 0u) {
        return entry.size == 0u && entry.crc32 == 0u;
      }
      const auto payload = payloadFor(entry);
      if (!payload.has_value()) {
        return false;
      }
      return crc32(*payload) == entry.crc32;
    }

    /// @brief Looks up `id`, rejects tombstones, verifies entry CRC-32, and returns its raw payload slice.
    [[nodiscard]] std::optional<std::span<const uint8_t>> findPayload(uint64_t id,
                                                                      Status* out_status = nullptr) const noexcept {
      const auto entry = findEntry(id);
      if (!entry.has_value()) {
        if (out_status != nullptr) {
          *out_status = Status::NotFound;
        }
        return std::nullopt;
      }
      if ((entry->flags & entry_flags::kTombstone) != 0u) {
        if (out_status != nullptr) {
          *out_status = Status::Tombstoned;
        }
        return std::nullopt;
      }
      const auto payload = payloadFor(*entry);
      if (!payload.has_value()) {
        if (out_status != nullptr) {
          *out_status = Status::InvalidBounds;
        }
        return std::nullopt;
      }
      if (crc32(*payload) != entry->crc32) {
        if (out_status != nullptr) {
          *out_status = Status::CrcMismatch;
        }
        return std::nullopt;
      }
      if (out_status != nullptr) {
        *out_status = Status::Ok;
      }
      return payload;
    }

    /// @brief Looks up `fnv1a64(name)`, rejects tombstones, verifies entry CRC-32, and returns its payload slice.
    [[nodiscard]] std::optional<std::span<const uint8_t>> findPayload(std::string_view name,
                                                                      Status* out_status = nullptr) const noexcept {
      return findPayload(fnv1a64(name), out_status);
    }

    /// @brief Verifies and decodes an entry's payload (raw, compressed, or base-relative delta) into `out_buf`.
    [[nodiscard]] Status decodeEntry(const Entry& entry,
                                     std::optional<std::span<const uint8_t>> base_data,
                                     std::vector<uint8_t>& out_buf,
                                     std::size_t max_decoded_size = kDefaultMaxDecodedSize) const {
      out_buf.clear();
      if (!valid_) {
        return Status::InvalidHeader;
      }
      if ((entry.flags & entry_flags::kTombstone) != 0u) {
        return Status::Tombstoned;
      }
      if (!codec::detail::validateCodecFlags(entry.flags)) {
        return Status::InvalidHeader;
      }
      const auto payload = payloadFor(entry);
      if (!payload.has_value()) {
        return Status::InvalidBounds;
      }
      if (crc32(*payload) != entry.crc32) {
        return Status::CrcMismatch;
      }
      const std::span<const uint8_t> base_span = base_data.has_value() ? *base_data : std::span<const uint8_t>{};
      if (!codec::decode(entry.flags, *payload, base_span, base_data.has_value(), out_buf, max_decoded_size)) {
        return Status::InvalidBounds;
      }
      return Status::Ok;
    }

    /// @brief Looks up `id`, verifies entry integrity, and decodes its payload into `out_buf`.
    [[nodiscard]] Status decodeEntry(uint64_t id,
                                     std::optional<std::span<const uint8_t>> base_data,
                                     std::vector<uint8_t>& out_buf,
                                     std::size_t max_decoded_size = kDefaultMaxDecodedSize) const {
      out_buf.clear();
      const auto entry = findEntry(id);
      if (!entry.has_value()) {
        return Status::NotFound;
      }
      return decodeEntry(*entry, base_data, out_buf, max_decoded_size);
    }

    /// @brief Looks up `fnv1a64(name)`, verifies entry integrity, and decodes its payload into `out_buf`.
    [[nodiscard]] Status decodeEntry(std::string_view name,
                                     std::optional<std::span<const uint8_t>> base_data,
                                     std::vector<uint8_t>& out_buf,
                                     std::size_t max_decoded_size = kDefaultMaxDecodedSize) const {
      return decodeEntry(fnv1a64(name), base_data, out_buf, max_decoded_size);
    }

   private:
    [[nodiscard]] static std::optional<View> validateTocAndFinalize(std::span<const uint8_t> data,
                                                                    const Header& hdr,
                                                                    Status* out_status) noexcept {
      auto fail = [out_status](Status s) noexcept -> std::optional<View> {
        if (out_status != nullptr) {
          *out_status = s;
        }
        return std::nullopt;
      };

      // Verify strict ID ordering and payload bounds for every TOC entry.
      const uint8_t* toc_base = data.data() + hdr.toc_offset;
      for (uint32_t i = 0u; i < hdr.entry_count; ++i) {
        const Entry entry = detail::readEntryUnaligned(toc_base + static_cast<std::size_t>(i) * sizeof(Entry));
        if (i > 0u) {
          const Entry prev = detail::readEntryUnaligned(toc_base + static_cast<std::size_t>(i - 1u) * sizeof(Entry));
          if (entry.id <= prev.id) {
            return fail(Status::InvalidBounds);
          }
        }
        if (!codec::detail::validateCodecFlags(entry.flags)) {
          return fail(Status::InvalidHeader);
        }
        const bool is_tombstone = (entry.flags & entry_flags::kTombstone) != 0u;
        if (is_tombstone) {
          if (entry.size != 0u) {
            return fail(Status::InvalidBounds);
          }
        } else if (entry.size > 0u) {
          const uint64_t end = static_cast<uint64_t>(entry.offset) + static_cast<uint64_t>(entry.size);
          if (entry.offset < hdr.payload_offset || end > hdr.total_size) {
            return fail(Status::InvalidBounds);
          }
        } else if (entry.offset != 0u && (entry.offset < hdr.payload_offset || entry.offset > hdr.total_size)) {
          return fail(Status::InvalidBounds);
        }
      }

      View view;
      view.data_ = data.subspan(0, static_cast<std::size_t>(hdr.total_size));
      view.header_ = hdr;
      view.valid_ = true;
      if (out_status != nullptr) {
        *out_status = Status::Ok;
      }
      return view;
    }

    std::span<const uint8_t> data_{};
    Header header_{};
    bool valid_{false};
  };

}  // namespace fpak
