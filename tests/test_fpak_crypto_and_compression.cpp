#include "fpak_test_helpers.hpp"

#include <fpak/builder.hpp>
#include <fpak/ed25519.hpp>
#include <fpak/fpak.hpp>
#include <fpak/hash.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace {

  using fpak_test::asBytes;
  using fpak_test::asString;
  using fpak_test::hexToBytes;
  using fpak_test::hexToDigest;

  TEST(FpakCrypto, Hashes) {
    EXPECT_EQ(fpak::crc32(asBytes("")), 0x00000000u);
    EXPECT_EQ(fpak::crc32(asBytes("123456789")), 0xCBF43926u);

    // NIST FIPS 180-4 SHA-256 vectors.
    const auto empty_expected = hexToDigest("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    EXPECT_TRUE(fpak::Sha256::constantTimeEquals(fpak::Sha256::hash(asBytes("")), empty_expected));

    const auto abc_expected = hexToDigest("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    EXPECT_TRUE(fpak::Sha256::constantTimeEquals(fpak::Sha256::hash(asBytes("abc")), abc_expected));

    const auto multi_expected = hexToDigest("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    EXPECT_TRUE(fpak::Sha256::constantTimeEquals(
        fpak::Sha256::hash(asBytes("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")), multi_expected));

    // Streaming update equivalence.
    fpak::Sha256 stream;
    stream.update(asBytes("ab"));
    stream.update(asBytes("c"));
    EXPECT_TRUE(fpak::Sha256::constantTimeEquals(stream.finalize(), abc_expected));

    // RFC 4231 Test Case 1: HMAC-SHA256.
    std::array<uint8_t, 20> key1{};
    key1.fill(0x0Bu);
    const auto hmac1_expected = hexToDigest("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    EXPECT_TRUE(fpak::Sha256::constantTimeEquals(fpak::Sha256::hmac(key1, asBytes("Hi There")), hmac1_expected));

    // RFC 4231 Test Case 2: HMAC-SHA256.
    const auto hmac2_expected = hexToDigest("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    EXPECT_TRUE(fpak::Sha256::constantTimeEquals(
        fpak::Sha256::hmac(asBytes("Jefe"), asBytes("what do ya want for nothing?")), hmac2_expected));

    // RFC 4231 Test Case 6: key larger than SHA-256 block size (131 bytes).
    std::array<uint8_t, 131> key6{};
    key6.fill(0xAAu);
    const auto hmac6_expected = hexToDigest("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    EXPECT_TRUE(fpak::Sha256::constantTimeEquals(
        fpak::Sha256::hmac(key6, asBytes("Test Using Larger Than Block-Size Key - Hash Key First")), hmac6_expected));

    // constantTimeEquals rejects mismatched lengths and contents.
    EXPECT_FALSE(fpak::Sha256::constantTimeEquals(asBytes("abc"), asBytes("abd")));
    EXPECT_FALSE(fpak::Sha256::constantTimeEquals(asBytes("abc"), asBytes("abcd")));
  }

  TEST(FpakCrypto, HmacAndTamperRejection) {
    fpak::Builder builder;
    builder.add("secret.bin", asBytes("top-secret-payload"), 7u);

    // Missing signing key on build fails cleanly.
    EXPECT_TRUE(builder.build(fpak::flags::kHasHmacSha256).empty());

    const auto key = asBytes("super-secret-signing-key");
    const auto wrong_key = asBytes("wrong-signing-key-value!");
    const auto signed_pack = builder.build(fpak::flags::kHasHmacSha256, key);
    ASSERT_FALSE(signed_pack.empty());

    fpak::Status status = fpak::Status::Ok;
    EXPECT_FALSE(fpak::View::mount(signed_pack, {}, &status).has_value());
    EXPECT_EQ(status, fpak::Status::MissingKey);

    EXPECT_FALSE(fpak::View::mount(signed_pack, wrong_key, &status).has_value());
    EXPECT_EQ(status, fpak::Status::InvalidDigest);

    const auto ok_view = fpak::View::mount(signed_pack, key, &status);
    ASSERT_TRUE(ok_view.has_value());
    EXPECT_EQ(status, fpak::Status::Ok);

    // Tamper a payload byte in signed pack -> InvalidDigest.
    auto tampered_signed = signed_pack;
    tampered_signed.back() ^= 0x01u;
    EXPECT_FALSE(fpak::View::mount(tampered_signed, key, &status).has_value());
    EXPECT_EQ(status, fpak::Status::InvalidDigest);

    // Truncated buffer -> InvalidHeader.
    EXPECT_FALSE(fpak::View::mount(std::span<const uint8_t>(signed_pack.data(), 12u), {}, &status).has_value());
    EXPECT_EQ(status, fpak::Status::InvalidHeader);

    // Bad magic -> InvalidHeader.
    auto bad_magic = signed_pack;
    bad_magic[0] ^= 0xFFu;
    EXPECT_FALSE(fpak::View::mount(bad_magic, key, &status).has_value());
    EXPECT_EQ(status, fpak::Status::InvalidHeader);

    // Bad bounds -> InvalidBounds.
    auto bad_bounds = builder.build(fpak::flags::kNone);
    fpak::Header hdr{};
    std::memcpy(&hdr, bad_bounds.data(), sizeof(hdr));
    hdr.total_size = bad_bounds.size() + 16u;
    std::memcpy(bad_bounds.data(), &hdr, sizeof(hdr));
    EXPECT_FALSE(fpak::View::mount(bad_bounds, {}, &status).has_value());
    EXPECT_EQ(status, fpak::Status::InvalidBounds);

    // Contradictory flags -> InvalidHeader.
    auto both_flags = builder.build(fpak::flags::kNone);
    std::memcpy(&hdr, both_flags.data(), sizeof(hdr));
    hdr.flags = static_cast<uint16_t>(fpak::flags::kHasSha256 | fpak::flags::kHasHmacSha256);
    std::memcpy(both_flags.data(), &hdr, sizeof(hdr));
    EXPECT_FALSE(fpak::View::mount(both_flags, key, &status).has_value());
    EXPECT_EQ(status, fpak::Status::InvalidHeader);

    // Unsigned pack: payload tamper caught by findPayload CRC check.
    auto unsigned_pack = builder.build(fpak::flags::kNone);
    const auto uview_before = fpak::View::mount(unsigned_pack, {}, &status);
    ASSERT_TRUE(uview_before.has_value());
    EXPECT_EQ(status, fpak::Status::Ok);
    const auto entry = uview_before->findEntry("secret.bin");
    ASSERT_TRUE(entry.has_value());
    unsigned_pack[entry->offset] ^= 0x01u;
    const auto uview_after = fpak::View::mount(unsigned_pack, {}, &status);
    ASSERT_TRUE(uview_after.has_value());
    const auto payload = uview_after->findPayload("secret.bin", &status);
    EXPECT_FALSE(payload.has_value());
    EXPECT_EQ(status, fpak::Status::CrcMismatch);

    // Unsorted TOC rejected at mount time.
    fpak::Builder two_builder;
    two_builder.add(10u, asBytes("ten"));
    two_builder.add(20u, asBytes("twenty"));
    auto unsorted = two_builder.build(fpak::flags::kNone);
    fpak::Entry e0{};
    fpak::Entry e1{};
    std::memcpy(&e0, unsorted.data() + 64u, sizeof(e0));
    std::memcpy(&e1, unsorted.data() + 64u + sizeof(e0), sizeof(e1));
    std::memcpy(unsorted.data() + 64u, &e1, sizeof(e1));
    std::memcpy(unsorted.data() + 64u + sizeof(e0), &e0, sizeof(e0));
    EXPECT_FALSE(fpak::View::mount(unsorted, {}, &status).has_value());
    EXPECT_EQ(status, fpak::Status::InvalidBounds);

    // Tombstone with non-zero size rejected.
    fpak::Builder tomb_builder;
    tomb_builder.addTombstone(42u);
    auto bad_tomb = tomb_builder.build(fpak::flags::kNone);
    fpak::Entry te{};
    std::memcpy(&te, bad_tomb.data() + 64u, sizeof(te));
    te.size = 4u;
    std::memcpy(bad_tomb.data() + 64u, &te, sizeof(te));
    EXPECT_FALSE(fpak::View::mount(bad_tomb, {}, &status).has_value());
    EXPECT_EQ(status, fpak::Status::InvalidBounds);
  }

  TEST(FpakCrypto, Ed25519Rfc8032Vectors) {
    // RFC 8032 Section 7.1 TEST 1: empty message.
    const auto seed1 = hexToBytes<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    const auto pub1_expected = hexToBytes<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    const auto sig1_expected = hexToBytes<64>(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    const auto pub1 = fpak::ed25519::derivePublicKey(seed1);
    const auto sig1 = fpak::ed25519::sign(seed1, {});
    EXPECT_TRUE(fpak::Sha256::constantTimeEquals(pub1, pub1_expected));
    EXPECT_TRUE(fpak::Sha256::constantTimeEquals(sig1, sig1_expected));
    EXPECT_TRUE(fpak::ed25519::verify(pub1, {}, sig1));

    // RFC 8032 Section 7.1 TEST 2: 1-byte message 0x72.
    const auto seed2 = hexToBytes<32>("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    const auto pub2_expected = hexToBytes<32>("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    const std::array<uint8_t, 1> msg2 = {0x72u};
    const auto sig2_expected = hexToBytes<64>(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    const auto pub2 = fpak::ed25519::derivePublicKey(seed2);
    const auto sig2 = fpak::ed25519::sign(seed2, msg2);
    EXPECT_TRUE(fpak::Sha256::constantTimeEquals(pub2, pub2_expected));
    EXPECT_TRUE(fpak::Sha256::constantTimeEquals(sig2, sig2_expected));
    EXPECT_TRUE(fpak::ed25519::verify(pub2, msg2, sig2));

    // RFC 8032 Section 7.1 TEST 3: 2-byte message 0xaf82.
    const auto seed3 = hexToBytes<32>("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
    const auto pub3_expected = hexToBytes<32>("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    const std::array<uint8_t, 2> msg3 = {0xafu, 0x82u};
    const auto sig3_expected = hexToBytes<64>(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
    const auto pub3 = fpak::ed25519::derivePublicKey(seed3);
    const auto sig3 = fpak::ed25519::sign(seed3, msg3);
    EXPECT_TRUE(fpak::Sha256::constantTimeEquals(pub3, pub3_expected));
    EXPECT_TRUE(fpak::Sha256::constantTimeEquals(sig3, sig3_expected));
    EXPECT_TRUE(fpak::ed25519::verify(pub3, msg3, sig3));

    // Tampered message / signature / public key must fail.
    auto bad_msg = msg3;
    bad_msg[0] ^= 0x01u;
    EXPECT_FALSE(fpak::ed25519::verify(pub3, bad_msg, sig3));

    auto bad_sig = sig3;
    bad_sig[10] ^= 0x01u;
    EXPECT_FALSE(fpak::ed25519::verify(pub3, msg3, bad_sig));

    auto bad_pub = pub3;
    bad_pub[0] ^= 0x01u;
    EXPECT_FALSE(fpak::ed25519::verify(bad_pub, msg3, sig3));

    // Non-canonical S == L must be rejected (RFC 8032 order L).
    constexpr std::array<uint8_t, 32> kOrderL = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
                                                 0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                                 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10};
    auto non_canonical_sig = sig1;
    std::memcpy(non_canonical_sig.data() + 32u, kOrderL.data(), 32u);
    EXPECT_FALSE(fpak::ed25519::verify(pub1, {}, non_canonical_sig));
  }

  TEST(FpakCrypto, Ed25519BundleRoundTripAndRejections) {
    const auto seed = hexToBytes<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    const auto wrong_seed = hexToBytes<32>("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    const auto pub = fpak::ed25519::derivePublicKey(seed);
    const auto wrong_pub = fpak::ed25519::derivePublicKey(wrong_seed);

    fpak::Builder builder;
    builder.add("config.bin", asBytes("verified-ed25519-payload"), 1u);
    builder.addTombstone("legacy.bin", 2u);

    // Calling build() with kHasEd25519 (no seed) must fail cleanly.
    EXPECT_TRUE(builder.build(fpak::flags::kHasEd25519).empty());
    // Calling buildEd25519() with kHasHmacSha256 must fail cleanly.
    EXPECT_TRUE(builder.buildEd25519(seed, fpak::flags::kHasHmacSha256).empty());

    const auto pack = builder.buildEd25519(seed, fpak::flags::kStaticRoData);
    ASSERT_FALSE(pack.empty());

    // Valid Ed25519 mount succeeds.
    fpak::Status status = fpak::Status::InvalidHeader;
    const auto view = fpak::View::mountEd25519(pack, pub, &status);
    ASSERT_TRUE(view.has_value());
    EXPECT_EQ(status, fpak::Status::Ok);
    EXPECT_TRUE(view->isImmutableRoData());
    EXPECT_NE(view->header().flags & fpak::flags::kHasEd25519, 0u);
    EXPECT_NE(view->header().flags & fpak::flags::kHasSha256, 0u);
    EXPECT_EQ(pack.size(), view->header().total_size + fpak::ed25519::kSignatureSize);
    const auto cfg = view->findPayload("config.bin", &status);
    ASSERT_TRUE(cfg.has_value());
    EXPECT_EQ(asString(*cfg), "verified-ed25519-payload");
    EXPECT_EQ(status, fpak::Status::Ok);

    // Unsigned mount() must refuse Ed25519 packs with MissingKey.
    EXPECT_FALSE(fpak::View::mount(pack, {}, &status).has_value());
    EXPECT_EQ(status, fpak::Status::MissingKey);

    // Wrong public key -> InvalidDigest.
    EXPECT_FALSE(fpak::View::mountEd25519(pack, wrong_pub, &status).has_value());
    EXPECT_EQ(status, fpak::Status::InvalidDigest);

    // Tampered payload byte -> InvalidDigest.
    auto tampered_payload = pack;
    tampered_payload[static_cast<std::size_t>(view->header().payload_offset)] ^= 0x01u;
    EXPECT_FALSE(fpak::View::mountEd25519(tampered_payload, pub, &status).has_value());
    EXPECT_EQ(status, fpak::Status::InvalidDigest);

    // Tampered trailer signature byte -> InvalidDigest.
    auto tampered_sig = pack;
    tampered_sig.back() ^= 0x01u;
    EXPECT_FALSE(fpak::View::mountEd25519(tampered_sig, pub, &status).has_value());
    EXPECT_EQ(status, fpak::Status::InvalidDigest);

    // Truncated trailer -> InvalidBounds.
    EXPECT_FALSE(
        fpak::View::mountEd25519(std::span<const uint8_t>(pack.data(), pack.size() - 1u), pub, &status).has_value());
    EXPECT_EQ(status, fpak::Status::InvalidBounds);
  }

  TEST(FpakCompression, StandaloneZstdAndLzmaRoundTripAndRejections) {
    std::vector<uint8_t> text_blob;
    const std::string_view phrase = "fpak-compressible-asset-record-0123456789abcdef\n";
    for (int i = 0; i < 1024; ++i) {
      text_blob.insert(text_blob.end(), phrase.begin(), phrase.end());
    }

    fpak::Builder comp_builder;
    ASSERT_TRUE(comp_builder.addCompressed("asset.zst", text_blob, fpak::CompressionCodec::Zstd, 1u));
    ASSERT_TRUE(comp_builder.addCompressed("asset.xz", text_blob, fpak::CompressionCodec::Lzma, 1u));
    const auto comp_pack = comp_builder.build();
    ASSERT_FALSE(comp_pack.empty());

    fpak::Status status = fpak::Status::InvalidHeader;
    const auto comp_view = fpak::View::mount(comp_pack, {}, &status);
    ASSERT_TRUE(comp_view.has_value());
    EXPECT_EQ(status, fpak::Status::Ok);

    std::vector<uint8_t> decoded;
    EXPECT_EQ(comp_view->decodeEntry("asset.zst", std::nullopt, decoded), fpak::Status::Ok);
    EXPECT_EQ(decoded, text_blob);
    const auto zst_entry = comp_view->findEntry("asset.zst");
    ASSERT_TRUE(zst_entry.has_value());
    EXPECT_NE(zst_entry->flags & fpak::entry_flags::kCompressedZstd, 0u);
    EXPECT_LT(zst_entry->size, text_blob.size() / 10u);

    EXPECT_EQ(comp_view->decodeEntry("asset.xz", std::nullopt, decoded), fpak::Status::Ok);
    EXPECT_EQ(decoded, text_blob);
    const auto xz_entry = comp_view->findEntry("asset.xz");
    ASSERT_TRUE(xz_entry.has_value());
    EXPECT_NE(xz_entry->flags & fpak::entry_flags::kCompressedLzma, 0u);
    EXPECT_LT(xz_entry->size, text_blob.size() / 10u);

    // Max decoded size bomb guard.
    EXPECT_NE(comp_view->decodeEntry("asset.zst", std::nullopt, decoded, 64u), fpak::Status::Ok);
    EXPECT_NE(comp_view->decodeEntry("asset.xz", std::nullopt, decoded, 64u), fpak::Status::Ok);

    // Flipped byte inside compressed stream.
    const auto raw_zst = fpak::codec::encodeCompressed(text_blob, fpak::CompressionCodec::Zstd);
    ASSERT_GT(raw_zst.size(), fpak::EncodedHeader::kSize + 2u);
    auto bad_zst_stream = raw_zst;
    bad_zst_stream[fpak::EncodedHeader::kSize + 2u] ^= 0xFFu;
    EXPECT_FALSE(fpak::codec::decode(fpak::entry_flags::kCompressedZstd, bad_zst_stream, {}, false, decoded));

    // Corrupted original_crc32 inside EncodedHeader.
    auto bad_zst_crc = raw_zst;
    bad_zst_crc[4u] ^= 0x01u;
    EXPECT_FALSE(fpak::codec::decode(fpak::entry_flags::kCompressedZstd, bad_zst_crc, {}, false, decoded));

    // Multiple codec bits set rejected at mount time (unsigned pack so TOC edit reaches codec check).
    fpak::Builder bad_flags_builder;
    bad_flags_builder.add("asset.raw", asBytes("payload"));
    auto bad_flags_pack = bad_flags_builder.build(fpak::flags::kNone);
    fpak::Entry e0{};
    std::memcpy(&e0, bad_flags_pack.data() + 64u, sizeof(e0));
    e0.flags = static_cast<uint8_t>(fpak::entry_flags::kCompressedZstd | fpak::entry_flags::kCompressedLzma);
    std::memcpy(bad_flags_pack.data() + 64u, &e0, sizeof(e0));
    EXPECT_FALSE(fpak::View::mount(bad_flags_pack, {}, &status).has_value());
    EXPECT_EQ(status, fpak::Status::InvalidHeader);
  }

}  // namespace
