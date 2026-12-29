#include "fpak_test_helpers.hpp"

#include <fpak/builder.hpp>
#include <fpak/ed25519.hpp>
#include <fpak/fpak.hpp>

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdio>
#include <optional>
#include <vector>

namespace {

  using fpak_test::hexToBytes;
  using fpak_test::makePseudoRandomBytes;

  TEST(FpakPatch, DeltaCodecsAndAutoEncoded) {
    // 256 KB high-entropy asset with 128-byte mutation -> >90% delta reduction for both Zstd & LZMA.
    constexpr std::size_t kAssetSize = 256u * 1024u;
    const auto base_asset = makePseudoRandomBytes(kAssetSize, 0x123456789ABCDEF0ull);
    auto new_asset = base_asset;
    for (std::size_t i = 0; i < 128u; ++i) {
      new_asset[100000u + i] ^= static_cast<uint8_t>(0x5Au + i);
    }

    const auto seed = hexToBytes<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    const auto pub = fpak::ed25519::derivePublicKey(seed);

    fpak::Builder delta_builder;
#if FPAK_ENABLE_ZSTD
    ASSERT_TRUE(delta_builder.addDelta("patch.zstd", base_asset, new_asset, fpak::DeltaCodec::Zstd, 2u));
#else
    EXPECT_FALSE(delta_builder.addDelta("patch.zstd", base_asset, new_asset, fpak::DeltaCodec::Zstd, 2u));
#endif
#if FPAK_ENABLE_LZMA
    ASSERT_TRUE(delta_builder.addDelta("patch.lzma", base_asset, new_asset, fpak::DeltaCodec::Lzma, 2u));
#else
    EXPECT_FALSE(delta_builder.addDelta("patch.lzma", base_asset, new_asset, fpak::DeltaCodec::Lzma, 2u));
#endif
    const auto signed_delta_pack = delta_builder.buildEd25519(seed);
    ASSERT_FALSE(signed_delta_pack.empty());

    fpak::Status status = fpak::Status::InvalidHeader;
    const auto delta_view = fpak::View::mountEd25519(signed_delta_pack, pub, &status);
    ASSERT_TRUE(delta_view.has_value());
    EXPECT_EQ(status, fpak::Status::Ok);

    std::vector<uint8_t> decoded;
#if FPAK_ENABLE_ZSTD
    const auto dz_entry = delta_view->findEntry("patch.zstd");
    ASSERT_TRUE(dz_entry.has_value());
    EXPECT_NE(dz_entry->flags & fpak::entry_flags::kDeltaZstd, 0u);
    const double zstd_reduction = 100.0 * (1.0 - static_cast<double>(dz_entry->size) / static_cast<double>(kAssetSize));
    std::printf("256KB delta (128B diff): zstd=%u B (%.2f%% smaller)\n", dz_entry->size, zstd_reduction);
    EXPECT_LT(dz_entry->size, kAssetSize / 10u);
    EXPECT_EQ(delta_view->decodeEntry("patch.zstd", base_asset, decoded), fpak::Status::Ok);
    EXPECT_EQ(decoded, new_asset);
#endif

#if FPAK_ENABLE_LZMA
    const auto dl_entry = delta_view->findEntry("patch.lzma");
    ASSERT_TRUE(dl_entry.has_value());
    EXPECT_NE(dl_entry->flags & fpak::entry_flags::kDeltaLzma, 0u);
    const double lzma_reduction = 100.0 * (1.0 - static_cast<double>(dl_entry->size) / static_cast<double>(kAssetSize));
    std::printf("256KB delta (128B diff): lzma=%u B (%.2f%% smaller)\n", dl_entry->size, lzma_reduction);
    EXPECT_LT(dl_entry->size, kAssetSize / 10u);
    EXPECT_EQ(delta_view->decodeEntry("patch.lzma", base_asset, decoded), fpak::Status::Ok);
    EXPECT_EQ(decoded, new_asset);
#endif

    // addAutoEncoded chooses delta when beneficial and falls back to raw for random incompressible data.
    const auto random_blob = makePseudoRandomBytes(8192u, 0xCAFEBABE11223344ull);
    fpak::Builder auto_builder;
    auto_builder.addAutoEncoded("auto.delta", new_asset, base_asset);
    auto_builder.addAutoEncoded("auto.raw", random_blob);
    const auto auto_pack = auto_builder.build();
    const auto auto_view = fpak::View::mount(auto_pack);
    ASSERT_TRUE(auto_view.has_value());
    const auto auto_delta = auto_view->findEntry("auto.delta");
    const auto auto_raw = auto_view->findEntry("auto.raw");
    ASSERT_TRUE(auto_delta.has_value());
    ASSERT_TRUE(auto_raw.has_value());
#if FPAK_ENABLE_ZSTD || FPAK_ENABLE_LZMA
    EXPECT_NE(auto_delta->flags & fpak::entry_flags::kCodecMask, 0u);
    EXPECT_LT(auto_delta->size, kAssetSize / 10u);
#endif
    EXPECT_EQ(auto_view->decodeEntry("auto.delta", base_asset, decoded), fpak::Status::Ok);
    EXPECT_EQ(decoded, new_asset);
    EXPECT_EQ(auto_raw->flags & fpak::entry_flags::kCodecMask, 0u);
    EXPECT_EQ(auto_raw->size, random_blob.size());
    EXPECT_EQ(auto_view->decodeEntry("auto.raw", std::nullopt, decoded), fpak::Status::Ok);
    EXPECT_EQ(decoded, random_blob);

    // Tamper and safety rejections.
    auto wrong_base = base_asset;
    wrong_base[0] ^= 0xFFu;
#if FPAK_ENABLE_ZSTD
    EXPECT_NE(delta_view->decodeEntry("patch.zstd", wrong_base, decoded), fpak::Status::Ok);
    EXPECT_NE(delta_view->decodeEntry("patch.zstd", std::nullopt, decoded), fpak::Status::Ok);
#endif
#if FPAK_ENABLE_LZMA
    EXPECT_NE(delta_view->decodeEntry("patch.lzma", wrong_base, decoded), fpak::Status::Ok);
#endif
  }

}  // namespace
