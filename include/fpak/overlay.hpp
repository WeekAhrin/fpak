#pragma once

/// @file overlay.hpp
/// @brief Zero-allocation layered `.fpak` mount stack with top-layer override and tombstone shadowing.

#include <fpak/fpak.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace fpak {

  /// @brief Fixed-capacity, zero-allocation stack of mounted `View` layers.
  /// Layer 0 is the base layer; higher indices override lower layers.
  /// An entry flagged with `entry_flags::kTombstone` shadows lower layers and resolves to `Status::Tombstoned`.
  template <std::size_t MaxLayers = 8>
  class OverlayStack {
   public:
    static constexpr std::size_t kMaxLayers = MaxLayers;

    struct LookupResult {
      Entry entry{};
      std::size_t layer_index{0u};
      const View* view{nullptr};
    };

    constexpr OverlayStack() noexcept = default;

    /// @brief Pushes a valid mounted `View` onto the top of the stack.
    [[nodiscard]] bool push(View layer) noexcept {
      if (!layer.isValid() || count_ >= MaxLayers) {
        return false;
      }
      layers_[count_++] = layer;
      return true;
    }

    /// @brief Removes the top-most layer if the stack is non-empty.
    void pop() noexcept {
      if (count_ > 0u) {
        --count_;
        layers_[count_] = View{};
      }
    }

    /// @brief Clears all mounted layers.
    void clear() noexcept {
      for (std::size_t i = 0u; i < count_; ++i) {
        layers_[i] = View{};
      }
      count_ = 0u;
    }

    [[nodiscard]] constexpr std::size_t layerCount() const noexcept {
      return count_;
    }

    [[nodiscard]] constexpr bool empty() const noexcept {
      return count_ == 0u;
    }

    [[nodiscard]] constexpr const View* layerAt(std::size_t index) const noexcept {
      if (index >= count_) {
        return nullptr;
      }
      return &layers_[index];
    }

    /// @brief Searches from top layer down for `id`. Stops on the first match, including tombstones.
    [[nodiscard]] std::optional<LookupResult> findEntry(uint64_t id, Status* out_status = nullptr) const noexcept {
      for (std::size_t i = count_; i > 0u; --i) {
        const std::size_t idx = i - 1u;
        const auto entry = layers_[idx].findEntry(id);
        if (!entry.has_value()) {
          continue;
        }
        if ((entry->flags & entry_flags::kTombstone) != 0u) {
          if (out_status != nullptr) {
            *out_status = Status::Tombstoned;
          }
          return std::nullopt;
        }
        if (out_status != nullptr) {
          *out_status = Status::Ok;
        }
        return LookupResult{*entry, idx, &layers_[idx]};
      }
      if (out_status != nullptr) {
        *out_status = Status::NotFound;
      }
      return std::nullopt;
    }

    /// @brief Searches from top layer down for `fnv1a64(name)`. Stops on the first match, including tombstones.
    [[nodiscard]] std::optional<LookupResult> findEntry(std::string_view name,
                                                        Status* out_status = nullptr) const noexcept {
      return findEntry(fnv1a64(name), out_status);
    }

    /// @brief Resolves `id` from top layer down, honoring tombstones and verifying entry CRC-32.
    [[nodiscard]] std::optional<std::span<const uint8_t>> findPayload(uint64_t id,
                                                                      Status* out_status = nullptr) const noexcept {
      Status status = Status::NotFound;
      const auto hit = findEntry(id, &status);
      if (!hit.has_value()) {
        if (out_status != nullptr) {
          *out_status = status;
        }
        return std::nullopt;
      }
      const auto payload = hit->view->payloadFor(hit->entry);
      if (!payload.has_value()) {
        if (out_status != nullptr) {
          *out_status = Status::InvalidBounds;
        }
        return std::nullopt;
      }
      if (crc32(*payload) != hit->entry.crc32) {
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

    /// @brief Resolves `fnv1a64(name)` from top layer down, honoring tombstones and verifying entry CRC-32.
    [[nodiscard]] std::optional<std::span<const uint8_t>> findPayload(std::string_view name,
                                                                      Status* out_status = nullptr) const noexcept {
      return findPayload(fnv1a64(name), out_status);
    }

    /// @brief Returns true if `id` resolves to a live (non-tombstoned) entry in the stack.
    [[nodiscard]] bool contains(uint64_t id) const noexcept {
      return findEntry(id).has_value();
    }

    /// @brief Returns true if `fnv1a64(name)` resolves to a live (non-tombstoned) entry in the stack.
    [[nodiscard]] bool contains(std::string_view name) const noexcept {
      return contains(fnv1a64(name));
    }

   private:
    std::array<View, MaxLayers> layers_{};
    std::size_t count_{0u};
  };

}  // namespace fpak
