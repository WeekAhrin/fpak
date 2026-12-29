#include "fpak_test_helpers.hpp"

#include <fpak/builder.hpp>
#include <fpak/fpak.hpp>
#include <fpak/hash.hpp>
#include <fpak/overlay.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <vector>

namespace {

  using fpak_test::asBytes;
  using fpak_test::asString;

  // Compile-time checks.
  constexpr std::array<uint8_t, 9> kCrcSample = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
  static_assert(fpak::crc32(kCrcSample) == 0xCBF43926u);
  static_assert(fpak::fnv1a64("") == fpak::kFnv1a64OffsetBasis);
  static_assert(fpak::fnv1a64("alpha") != fpak::fnv1a64("beta"));
  static_assert(sizeof(fpak::Header) == 64);
  static_assert(sizeof(fpak::Entry) == 24);
  static_assert(sizeof(fpak::EncodedHeader) == 16);
  static_assert(fpak::Sha256::kDigestSize == 32);

  TEST(FpakArchive, BuilderAndViewRoundTrip) {
    fpak::Builder builder;
    builder.add("beta.txt", asBytes("old-beta"), 2u);
    builder.add("alpha.bin", asBytes("hello"), 1u);
    builder.add("beta.txt", asBytes("new-beta"), 3u);  // Deduplication: last-write-wins.
    builder.add("empty.dat", {}, 4u);
    builder.addTombstone("removed.txt", 5u);
    EXPECT_EQ(builder.size(), 4u);

    const auto pack = builder.build(fpak::flags::kHasSha256 | fpak::flags::kStaticRoData);
    ASSERT_FALSE(pack.empty());

    // Mount from an intentionally unaligned copy to verify memcpy safety.
    std::vector<uint8_t> unaligned(pack.size() + 3u, 0xCCu);
    std::memcpy(unaligned.data() + 3u, pack.data(), pack.size());
    const std::span<const uint8_t> unaligned_view(unaligned.data() + 3u, pack.size());

    fpak::Status status = fpak::Status::InvalidHeader;
    const auto view = fpak::View::mount(unaligned_view, {}, &status);
    ASSERT_TRUE(view.has_value());
    EXPECT_EQ(status, fpak::Status::Ok);
    EXPECT_TRUE(view->isValid());
    EXPECT_TRUE(view->isImmutableRoData());
    EXPECT_EQ(view->entryCount(), 4u);
    EXPECT_EQ(view->header().payload_offset % 16u, 0u);

    // Ensure TOC is strictly sorted by ID.
    uint64_t prev_id = 0u;
    for (uint32_t i = 0u; i < view->entryCount(); ++i) {
      const auto e = view->entryAt(i);
      ASSERT_TRUE(e.has_value());
      if (i > 0u) {
        EXPECT_GT(e->id, prev_id);
      }
      prev_id = e->id;
      EXPECT_TRUE(view->verifyEntryCrc(*e));
    }

    const auto alpha_entry = view->findEntry("alpha.bin");
    ASSERT_TRUE(alpha_entry.has_value());
    EXPECT_EQ(alpha_entry->kind, 1u);
    const auto alpha = view->findPayload("alpha.bin", &status);
    ASSERT_TRUE(alpha.has_value());
    EXPECT_EQ(status, fpak::Status::Ok);
    EXPECT_EQ(asString(*alpha), "hello");

    const auto beta_entry = view->findEntry("beta.txt");
    ASSERT_TRUE(beta_entry.has_value());
    EXPECT_EQ(beta_entry->kind, 3u);
    const auto beta = view->findPayload("beta.txt", &status);
    ASSERT_TRUE(beta.has_value());
    EXPECT_EQ(status, fpak::Status::Ok);
    EXPECT_EQ(asString(*beta), "new-beta");

    const auto empty_payload = view->findPayload("empty.dat", &status);
    ASSERT_TRUE(empty_payload.has_value());
    EXPECT_TRUE(empty_payload->empty());
    EXPECT_EQ(status, fpak::Status::Ok);

    const auto removed = view->findPayload("removed.txt", &status);
    EXPECT_FALSE(removed.has_value());
    EXPECT_EQ(status, fpak::Status::Tombstoned);

    const auto missing = view->findPayload("does-not-exist", &status);
    EXPECT_FALSE(missing.has_value());
    EXPECT_EQ(status, fpak::Status::NotFound);

    EXPECT_FALSE(view->entryAt(99u).has_value());
  }

  TEST(FpakArchive, OverlayStack) {
    fpak::Builder base_b;
    base_b.add("a", asBytes("base-a"));
    base_b.add("b", asBytes("base-b"));
    base_b.add("c", asBytes("base-c"));
    const auto base_buf = base_b.build();

    fpak::Builder top_b;
    top_b.add("b", asBytes("top-b"));
    top_b.addTombstone("c");
    top_b.add("d", asBytes("top-d"));
    const auto top_buf = top_b.build();

    const auto base_view = fpak::View::mount(base_buf);
    const auto top_view = fpak::View::mount(top_buf);
    ASSERT_TRUE(base_view.has_value());
    ASSERT_TRUE(top_view.has_value());

    fpak::OverlayStack<2> stack;
    EXPECT_TRUE(stack.empty());
    EXPECT_FALSE(stack.push(fpak::View{}));
    EXPECT_TRUE(stack.push(*base_view));
    EXPECT_TRUE(stack.push(*top_view));
    EXPECT_EQ(stack.layerCount(), 2u);
    EXPECT_FALSE(stack.push(*base_view));  // Stack full.

    fpak::Status status = fpak::Status::Ok;
    const auto a = stack.findPayload("a", &status);
    ASSERT_TRUE(a.has_value());
    EXPECT_EQ(asString(*a), "base-a");
    EXPECT_EQ(status, fpak::Status::Ok);

    const auto b = stack.findPayload("b", &status);
    ASSERT_TRUE(b.has_value());
    EXPECT_EQ(asString(*b), "top-b");
    EXPECT_EQ(status, fpak::Status::Ok);

    const auto c = stack.findPayload("c", &status);
    EXPECT_FALSE(c.has_value());
    EXPECT_EQ(status, fpak::Status::Tombstoned);
    EXPECT_FALSE(stack.contains("c"));

    const auto d = stack.findPayload("d", &status);
    ASSERT_TRUE(d.has_value());
    EXPECT_EQ(asString(*d), "top-d");
    EXPECT_EQ(status, fpak::Status::Ok);
    EXPECT_TRUE(stack.contains("d"));

    const auto missing = stack.findPayload("z", &status);
    EXPECT_FALSE(missing.has_value());
    EXPECT_EQ(status, fpak::Status::NotFound);

    const auto b_entry = stack.findEntry("b", &status);
    ASSERT_TRUE(b_entry.has_value());
    EXPECT_EQ(b_entry->layer_index, 1u);

    // Popping top layer restores base entries.
    stack.pop();
    EXPECT_EQ(stack.layerCount(), 1u);
    const auto c_restored = stack.findPayload("c", &status);
    ASSERT_TRUE(c_restored.has_value());
    EXPECT_EQ(asString(*c_restored), "base-c");
    EXPECT_EQ(status, fpak::Status::Ok);
    EXPECT_FALSE(stack.contains("d"));

    stack.clear();
    EXPECT_TRUE(stack.empty());
  }

}  // namespace
