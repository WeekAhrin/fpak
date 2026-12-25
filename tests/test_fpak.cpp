#include <fpak/builder.hpp>
#include <fpak/ed25519.hpp>
#include <fpak/fpak.hpp>
#include <fpak/hash.hpp>
#include <fpak/overlay.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string_view>
#include <vector>

namespace {

  int g_failures = 0;

  void check(bool cond, const char* expr, int line) {
    if (!cond) {
      std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
      ++g_failures;
    }
  }

#define CHECK(expr) check((expr), #expr, __LINE__)

  std::span<const uint8_t> asBytes(std::string_view sv) noexcept {
    return {reinterpret_cast<const uint8_t*>(sv.data()), sv.size()};
  }

  std::string_view asString(std::span<const uint8_t> bytes) noexcept {
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
  }

  template <std::size_t N>
  std::array<uint8_t, N> hexToBytes(std::string_view hex) {
    auto nibble = [](char c) -> uint8_t {
      if (c >= '0' && c <= '9') {
        return static_cast<uint8_t>(c - '0');
      }
      if (c >= 'a' && c <= 'f') {
        return static_cast<uint8_t>(10 + (c - 'a'));
      }
      return static_cast<uint8_t>(10 + (c - 'A'));
    };
    std::array<uint8_t, N> out{};
    for (std::size_t i = 0; i < N; ++i) {
      out[i] = static_cast<uint8_t>((nibble(hex[i * 2]) << 4u) | nibble(hex[i * 2 + 1]));
    }
    return out;
  }

  std::array<uint8_t, 32> hexToDigest(std::string_view hex) {
    return hexToBytes<32>(hex);
  }

  // Compile-time checks.
  constexpr std::array<uint8_t, 9> kCrcSample = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
  static_assert(fpak::crc32(kCrcSample) == 0xCBF43926u);
  static_assert(fpak::fnv1a64("") == fpak::kFnv1a64OffsetBasis);
  static_assert(fpak::fnv1a64("alpha") != fpak::fnv1a64("beta"));
  static_assert(sizeof(fpak::Header) == 64);
  static_assert(sizeof(fpak::Entry) == 24);
  static_assert(sizeof(fpak::EncodedHeader) == 16);
  static_assert(fpak::Sha256::kDigestSize == 32);

  void testHashes() {
    CHECK(fpak::crc32(asBytes("")) == 0x00000000u);
    CHECK(fpak::crc32(asBytes("123456789")) == 0xCBF43926u);

    // NIST FIPS 180-4 SHA-256 vectors.
    const auto empty_expected = hexToDigest("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(fpak::Sha256::constantTimeEquals(fpak::Sha256::hash(asBytes("")), empty_expected));

    const auto abc_expected = hexToDigest("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(fpak::Sha256::constantTimeEquals(fpak::Sha256::hash(asBytes("abc")), abc_expected));

    const auto multi_expected = hexToDigest("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    CHECK(fpak::Sha256::constantTimeEquals(
        fpak::Sha256::hash(asBytes("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")), multi_expected));

    // Streaming update equivalence.
    fpak::Sha256 stream;
    stream.update(asBytes("ab"));
    stream.update(asBytes("c"));
    CHECK(fpak::Sha256::constantTimeEquals(stream.finalize(), abc_expected));

    // RFC 4231 Test Case 1: HMAC-SHA256.
    std::array<uint8_t, 20> key1{};
    key1.fill(0x0Bu);
    const auto hmac1_expected = hexToDigest("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    CHECK(fpak::Sha256::constantTimeEquals(fpak::Sha256::hmac(key1, asBytes("Hi There")), hmac1_expected));

    // RFC 4231 Test Case 2: HMAC-SHA256.
    const auto hmac2_expected = hexToDigest("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    CHECK(fpak::Sha256::constantTimeEquals(fpak::Sha256::hmac(asBytes("Jefe"), asBytes("what do ya want for nothing?")),
                                           hmac2_expected));

    // RFC 4231 Test Case 6: key larger than SHA-256 block size (131 bytes).
    std::array<uint8_t, 131> key6{};
    key6.fill(0xAAu);
    const auto hmac6_expected = hexToDigest("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    CHECK(fpak::Sha256::constantTimeEquals(
        fpak::Sha256::hmac(key6, asBytes("Test Using Larger Than Block-Size Key - Hash Key First")), hmac6_expected));

    // constantTimeEquals rejects mismatched lengths and contents.
    CHECK(!fpak::Sha256::constantTimeEquals(asBytes("abc"), asBytes("abd")));
    CHECK(!fpak::Sha256::constantTimeEquals(asBytes("abc"), asBytes("abcd")));
  }

  void testBuilderAndViewRoundTrip() {
    fpak::Builder builder;
    builder.add("beta.txt", asBytes("old-beta"), 2u);
    builder.add("alpha.bin", asBytes("hello"), 1u);
    builder.add("beta.txt", asBytes("new-beta"), 3u);  // Deduplication: last-write-wins.
    builder.add("empty.dat", {}, 4u);
    builder.addTombstone("removed.txt", 5u);
    CHECK(builder.size() == 4u);

    const auto pack = builder.build(fpak::flags::kHasSha256 | fpak::flags::kStaticRoData);
    CHECK(!pack.empty());

    // Mount from an intentionally unaligned copy to verify memcpy safety.
    std::vector<uint8_t> unaligned(pack.size() + 3u, 0xCCu);
    std::memcpy(unaligned.data() + 3u, pack.data(), pack.size());
    const std::span<const uint8_t> unaligned_view(unaligned.data() + 3u, pack.size());

    fpak::Status status = fpak::Status::InvalidHeader;
    const auto view = fpak::View::mount(unaligned_view, {}, &status);
    CHECK(view.has_value());
    CHECK(status == fpak::Status::Ok);
    CHECK(view->isValid());
    CHECK(view->isImmutableRoData());
    CHECK(view->entryCount() == 4u);
    CHECK((view->header().payload_offset % 16u) == 0u);

    // Ensure TOC is strictly sorted by ID.
    uint64_t prev_id = 0u;
    for (uint32_t i = 0u; i < view->entryCount(); ++i) {
      const auto e = view->entryAt(i);
      CHECK(e.has_value());
      if (i > 0u) {
        CHECK(e->id > prev_id);
      }
      prev_id = e->id;
      CHECK(view->verifyEntryCrc(*e));
    }

    const auto alpha_entry = view->findEntry("alpha.bin");
    CHECK(alpha_entry.has_value() && alpha_entry->kind == 1u);
    const auto alpha = view->findPayload("alpha.bin", &status);
    CHECK(alpha.has_value() && status == fpak::Status::Ok);
    CHECK(asString(*alpha) == "hello");

    const auto beta_entry = view->findEntry("beta.txt");
    CHECK(beta_entry.has_value() && beta_entry->kind == 3u);
    const auto beta = view->findPayload("beta.txt", &status);
    CHECK(beta.has_value() && status == fpak::Status::Ok);
    CHECK(asString(*beta) == "new-beta");

    const auto empty_payload = view->findPayload("empty.dat", &status);
    CHECK(empty_payload.has_value() && empty_payload->empty() && status == fpak::Status::Ok);

    const auto removed = view->findPayload("removed.txt", &status);
    CHECK(!removed.has_value() && status == fpak::Status::Tombstoned);

    const auto missing = view->findPayload("does-not-exist", &status);
    CHECK(!missing.has_value() && status == fpak::Status::NotFound);

    CHECK(!view->entryAt(99u).has_value());
  }

  void testHmacAndTamperRejection() {
    fpak::Builder builder;
    builder.add("secret.bin", asBytes("top-secret-payload"), 7u);

    // Missing signing key on build fails cleanly.
    CHECK(builder.build(fpak::flags::kHasHmacSha256).empty());

    const auto key = asBytes("super-secret-signing-key");
    const auto wrong_key = asBytes("wrong-signing-key-value!");
    const auto signed_pack = builder.build(fpak::flags::kHasHmacSha256, key);
    CHECK(!signed_pack.empty());

    fpak::Status status = fpak::Status::Ok;
    CHECK(!fpak::View::mount(signed_pack, {}, &status).has_value());
    CHECK(status == fpak::Status::MissingKey);

    CHECK(!fpak::View::mount(signed_pack, wrong_key, &status).has_value());
    CHECK(status == fpak::Status::InvalidDigest);

    const auto ok_view = fpak::View::mount(signed_pack, key, &status);
    CHECK(ok_view.has_value() && status == fpak::Status::Ok);

    // Tamper a payload byte in signed pack -> InvalidDigest.
    auto tampered_signed = signed_pack;
    tampered_signed.back() ^= 0x01u;
    CHECK(!fpak::View::mount(tampered_signed, key, &status).has_value());
    CHECK(status == fpak::Status::InvalidDigest);

    // Truncated buffer -> InvalidHeader.
    CHECK(!fpak::View::mount(std::span<const uint8_t>(signed_pack.data(), 12u), {}, &status).has_value());
    CHECK(status == fpak::Status::InvalidHeader);

    // Bad magic -> InvalidHeader.
    auto bad_magic = signed_pack;
    bad_magic[0] ^= 0xFFu;
    CHECK(!fpak::View::mount(bad_magic, key, &status).has_value());
    CHECK(status == fpak::Status::InvalidHeader);

    // Bad bounds -> InvalidBounds.
    auto bad_bounds = builder.build(fpak::flags::kNone);
    fpak::Header hdr{};
    std::memcpy(&hdr, bad_bounds.data(), sizeof(hdr));
    hdr.total_size = bad_bounds.size() + 16u;
    std::memcpy(bad_bounds.data(), &hdr, sizeof(hdr));
    CHECK(!fpak::View::mount(bad_bounds, {}, &status).has_value());
    CHECK(status == fpak::Status::InvalidBounds);

    // Contradictory flags -> InvalidHeader.
    auto both_flags = builder.build(fpak::flags::kNone);
    std::memcpy(&hdr, both_flags.data(), sizeof(hdr));
    hdr.flags = static_cast<uint16_t>(fpak::flags::kHasSha256 | fpak::flags::kHasHmacSha256);
    std::memcpy(both_flags.data(), &hdr, sizeof(hdr));
    CHECK(!fpak::View::mount(both_flags, key, &status).has_value());
    CHECK(status == fpak::Status::InvalidHeader);

    // Unsigned pack: payload tamper caught by findPayload CRC check.
    auto unsigned_pack = builder.build(fpak::flags::kNone);
    const auto uview_before = fpak::View::mount(unsigned_pack, {}, &status);
    CHECK(uview_before.has_value() && status == fpak::Status::Ok);
    const auto entry = uview_before->findEntry("secret.bin");
    CHECK(entry.has_value());
    unsigned_pack[entry->offset] ^= 0x01u;
    const auto uview_after = fpak::View::mount(unsigned_pack, {}, &status);
    CHECK(uview_after.has_value());
    const auto payload = uview_after->findPayload("secret.bin", &status);
    CHECK(!payload.has_value() && status == fpak::Status::CrcMismatch);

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
    CHECK(!fpak::View::mount(unsorted, {}, &status).has_value());
    CHECK(status == fpak::Status::InvalidBounds);

    // Tombstone with non-zero size rejected.
    fpak::Builder tomb_builder;
    tomb_builder.addTombstone(42u);
    auto bad_tomb = tomb_builder.build(fpak::flags::kNone);
    fpak::Entry te{};
    std::memcpy(&te, bad_tomb.data() + 64u, sizeof(te));
    te.size = 4u;
    std::memcpy(bad_tomb.data() + 64u, &te, sizeof(te));
    CHECK(!fpak::View::mount(bad_tomb, {}, &status).has_value());
    CHECK(status == fpak::Status::InvalidBounds);
  }

  void testEd25519Rfc8032Vectors() {
    // RFC 8032 Section 7.1 TEST 1: empty message.
    const auto seed1 = hexToBytes<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    const auto pub1_expected = hexToBytes<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    const auto sig1_expected = hexToBytes<64>(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    const auto pub1 = fpak::ed25519::derivePublicKey(seed1);
    const auto sig1 = fpak::ed25519::sign(seed1, {});
    CHECK(fpak::Sha256::constantTimeEquals(pub1, pub1_expected));
    CHECK(fpak::Sha256::constantTimeEquals(sig1, sig1_expected));
    CHECK(fpak::ed25519::verify(pub1, {}, sig1));

    // RFC 8032 Section 7.1 TEST 2: 1-byte message 0x72.
    const auto seed2 = hexToBytes<32>("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    const auto pub2_expected = hexToBytes<32>("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    const std::array<uint8_t, 1> msg2 = {0x72u};
    const auto sig2_expected = hexToBytes<64>(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    const auto pub2 = fpak::ed25519::derivePublicKey(seed2);
    const auto sig2 = fpak::ed25519::sign(seed2, msg2);
    CHECK(fpak::Sha256::constantTimeEquals(pub2, pub2_expected));
    CHECK(fpak::Sha256::constantTimeEquals(sig2, sig2_expected));
    CHECK(fpak::ed25519::verify(pub2, msg2, sig2));

    // RFC 8032 Section 7.1 TEST 3: 2-byte message 0xaf82.
    const auto seed3 = hexToBytes<32>("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
    const auto pub3_expected = hexToBytes<32>("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    const std::array<uint8_t, 2> msg3 = {0xafu, 0x82u};
    const auto sig3_expected = hexToBytes<64>(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
    const auto pub3 = fpak::ed25519::derivePublicKey(seed3);
    const auto sig3 = fpak::ed25519::sign(seed3, msg3);
    CHECK(fpak::Sha256::constantTimeEquals(pub3, pub3_expected));
    CHECK(fpak::Sha256::constantTimeEquals(sig3, sig3_expected));
    CHECK(fpak::ed25519::verify(pub3, msg3, sig3));

    // Tampered message / signature / public key must fail.
    auto bad_msg = msg3;
    bad_msg[0] ^= 0x01u;
    CHECK(!fpak::ed25519::verify(pub3, bad_msg, sig3));

    auto bad_sig = sig3;
    bad_sig[10] ^= 0x01u;
    CHECK(!fpak::ed25519::verify(pub3, msg3, bad_sig));

    auto bad_pub = pub3;
    bad_pub[0] ^= 0x01u;
    CHECK(!fpak::ed25519::verify(bad_pub, msg3, sig3));

    // Non-canonical S == L must be rejected (RFC 8032 order L).
    constexpr std::array<uint8_t, 32> kOrderL = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
                                                 0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                                 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10};
    auto non_canonical_sig = sig1;
    std::memcpy(non_canonical_sig.data() + 32u, kOrderL.data(), 32u);
    CHECK(!fpak::ed25519::verify(pub1, {}, non_canonical_sig));
  }

  void testEd25519BundleRoundTripAndRejections() {
    const auto seed = hexToBytes<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    const auto wrong_seed = hexToBytes<32>("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    const auto pub = fpak::ed25519::derivePublicKey(seed);
    const auto wrong_pub = fpak::ed25519::derivePublicKey(wrong_seed);

    fpak::Builder builder;
    builder.add("config.bin", asBytes("verified-ed25519-payload"), 1u);
    builder.addTombstone("legacy.bin", 2u);

    // Calling build() with kHasEd25519 (no seed) must fail cleanly.
    CHECK(builder.build(fpak::flags::kHasEd25519).empty());
    // Calling buildEd25519() with kHasHmacSha256 must fail cleanly.
    CHECK(builder.buildEd25519(seed, fpak::flags::kHasHmacSha256).empty());

    const auto pack = builder.buildEd25519(seed, fpak::flags::kStaticRoData);
    CHECK(!pack.empty());

    // Valid Ed25519 mount succeeds.
    fpak::Status status = fpak::Status::InvalidHeader;
    const auto view = fpak::View::mountEd25519(pack, pub, &status);
    CHECK(view.has_value());
    CHECK(status == fpak::Status::Ok);
    CHECK(view->isImmutableRoData());
    CHECK((view->header().flags & fpak::flags::kHasEd25519) != 0u);
    CHECK((view->header().flags & fpak::flags::kHasSha256) != 0u);
    CHECK(pack.size() == view->header().total_size + fpak::ed25519::kSignatureSize);
    const auto cfg = view->findPayload("config.bin", &status);
    CHECK(cfg.has_value() && asString(*cfg) == "verified-ed25519-payload" && status == fpak::Status::Ok);

    // Unsigned mount() must refuse Ed25519 packs with MissingKey.
    CHECK(!fpak::View::mount(pack, {}, &status).has_value());
    CHECK(status == fpak::Status::MissingKey);

    // Wrong public key -> InvalidDigest.
    CHECK(!fpak::View::mountEd25519(pack, wrong_pub, &status).has_value());
    CHECK(status == fpak::Status::InvalidDigest);

    // Tampered payload byte -> InvalidDigest.
    auto tampered_payload = pack;
    tampered_payload[static_cast<std::size_t>(view->header().payload_offset)] ^= 0x01u;
    CHECK(!fpak::View::mountEd25519(tampered_payload, pub, &status).has_value());
    CHECK(status == fpak::Status::InvalidDigest);

    // Tampered trailer signature byte -> InvalidDigest.
    auto tampered_sig = pack;
    tampered_sig.back() ^= 0x01u;
    CHECK(!fpak::View::mountEd25519(tampered_sig, pub, &status).has_value());
    CHECK(status == fpak::Status::InvalidDigest);

    // Truncated trailer -> InvalidBounds.
    CHECK(!fpak::View::mountEd25519(std::span<const uint8_t>(pack.data(), pack.size() - 1u), pub, &status).has_value());
    CHECK(status == fpak::Status::InvalidBounds);
  }

  std::vector<uint8_t> makePseudoRandomBytes(std::size_t size, uint64_t seed) {
    std::vector<uint8_t> out(size);
    uint64_t state = seed;
    for (std::size_t i = 0; i < size; ++i) {
      // SplitMix64 stream for deterministic high-entropy test data (non-cryptographic).
      state += 0x9e3779b97f4a7c15ull;
      uint64_t z = state;
      z = (z ^ (z >> 30u)) * 0xbf58476d1ce4e5b9ull;
      z = (z ^ (z >> 27u)) * 0x94d049bb133111ebull;
      z = z ^ (z >> 31u);
      out[i] = static_cast<uint8_t>(z & 0xFFu);
    }
    return out;
  }

  void testCompressionAndDeltaCodecs() {
    // 1. Standalone Zstd & LZMA round-trip on compressible asset.
    std::vector<uint8_t> text_blob;
    const std::string_view phrase = "fpak-compressible-asset-record-0123456789abcdef\n";
    for (int i = 0; i < 1024; ++i) {
      text_blob.insert(text_blob.end(), phrase.begin(), phrase.end());
    }

    fpak::Builder comp_builder;
    CHECK(comp_builder.addCompressed("asset.zst", text_blob, fpak::CompressionCodec::Zstd, 1u));
    CHECK(comp_builder.addCompressed("asset.xz", text_blob, fpak::CompressionCodec::Lzma, 1u));
    const auto comp_pack = comp_builder.build();
    CHECK(!comp_pack.empty());

    fpak::Status status = fpak::Status::InvalidHeader;
    const auto comp_view = fpak::View::mount(comp_pack, {}, &status);
    CHECK(comp_view.has_value() && status == fpak::Status::Ok);

    std::vector<uint8_t> decoded;
    CHECK(comp_view->decodeEntry("asset.zst", std::nullopt, decoded) == fpak::Status::Ok);
    CHECK(decoded == text_blob);
    const auto zst_entry = comp_view->findEntry("asset.zst");
    CHECK(zst_entry.has_value() && (zst_entry->flags & fpak::entry_flags::kCompressedZstd) != 0u);
    CHECK(zst_entry->size < text_blob.size() / 10u);

    CHECK(comp_view->decodeEntry("asset.xz", std::nullopt, decoded) == fpak::Status::Ok);
    CHECK(decoded == text_blob);
    const auto xz_entry = comp_view->findEntry("asset.xz");
    CHECK(xz_entry.has_value() && (xz_entry->flags & fpak::entry_flags::kCompressedLzma) != 0u);
    CHECK(xz_entry->size < text_blob.size() / 10u);

    // 2. 256 KB high-entropy asset with 128-byte mutation -> >90% delta reduction for both Zstd & LZMA.
    constexpr std::size_t kAssetSize = 256u * 1024u;
    const auto base_asset = makePseudoRandomBytes(kAssetSize, 0x123456789ABCDEF0ull);
    auto new_asset = base_asset;
    for (std::size_t i = 0; i < 128u; ++i) {
      new_asset[100000u + i] ^= static_cast<uint8_t>(0x5Au + i);
    }

    const auto seed = hexToBytes<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    const auto pub = fpak::ed25519::derivePublicKey(seed);

    fpak::Builder delta_builder;
    CHECK(delta_builder.addDelta("patch.zstd", base_asset, new_asset, fpak::DeltaCodec::Zstd, 2u));
    CHECK(delta_builder.addDelta("patch.lzma", base_asset, new_asset, fpak::DeltaCodec::Lzma, 2u));
    const auto signed_delta_pack = delta_builder.buildEd25519(seed);
    CHECK(!signed_delta_pack.empty());

    const auto delta_view = fpak::View::mountEd25519(signed_delta_pack, pub, &status);
    CHECK(delta_view.has_value() && status == fpak::Status::Ok);

    const auto dz_entry = delta_view->findEntry("patch.zstd");
    const auto dl_entry = delta_view->findEntry("patch.lzma");
    CHECK(dz_entry.has_value() && (dz_entry->flags & fpak::entry_flags::kDeltaZstd) != 0u);
    CHECK(dl_entry.has_value() && (dl_entry->flags & fpak::entry_flags::kDeltaLzma) != 0u);

    const double zstd_reduction = 100.0 * (1.0 - static_cast<double>(dz_entry->size) / static_cast<double>(kAssetSize));
    const double lzma_reduction = 100.0 * (1.0 - static_cast<double>(dl_entry->size) / static_cast<double>(kAssetSize));
    std::printf("256KB delta (128B diff): zstd=%u B (%.2f%% smaller), lzma=%u B (%.2f%% smaller)\n", dz_entry->size,
                zstd_reduction, dl_entry->size, lzma_reduction);
    CHECK(dz_entry->size < kAssetSize / 10u);
    CHECK(dl_entry->size < kAssetSize / 10u);

    CHECK(delta_view->decodeEntry("patch.zstd", base_asset, decoded) == fpak::Status::Ok);
    CHECK(decoded == new_asset);
    CHECK(delta_view->decodeEntry("patch.lzma", base_asset, decoded) == fpak::Status::Ok);
    CHECK(decoded == new_asset);

    // 3. addAutoEncoded chooses delta when beneficial and falls back to raw for random incompressible data.
    const auto random_blob = makePseudoRandomBytes(8192u, 0xCAFEBABE11223344ull);
    fpak::Builder auto_builder;
    auto_builder.addAutoEncoded("auto.delta", new_asset, base_asset);
    auto_builder.addAutoEncoded("auto.raw", random_blob);
    const auto auto_pack = auto_builder.build();
    const auto auto_view = fpak::View::mount(auto_pack);
    CHECK(auto_view.has_value());
    const auto auto_delta = auto_view->findEntry("auto.delta");
    const auto auto_raw = auto_view->findEntry("auto.raw");
    CHECK(auto_delta.has_value() && (auto_delta->flags & fpak::entry_flags::kCodecMask) != 0u);
    CHECK(auto_delta->size < kAssetSize / 10u);
    CHECK(auto_view->decodeEntry("auto.delta", base_asset, decoded) == fpak::Status::Ok);
    CHECK(decoded == new_asset);
    CHECK(auto_raw.has_value() && (auto_raw->flags & fpak::entry_flags::kCodecMask) == 0u);
    CHECK(auto_raw->size == random_blob.size());
    CHECK(auto_view->decodeEntry("auto.raw", std::nullopt, decoded) == fpak::Status::Ok);
    CHECK(decoded == random_blob);

    // 4. Tamper and safety rejections.
    auto wrong_base = base_asset;
    wrong_base[0] ^= 0xFFu;
    CHECK(delta_view->decodeEntry("patch.zstd", wrong_base, decoded) != fpak::Status::Ok);
    CHECK(delta_view->decodeEntry("patch.lzma", wrong_base, decoded) != fpak::Status::Ok);
    CHECK(delta_view->decodeEntry("patch.zstd", std::nullopt, decoded) != fpak::Status::Ok);

    // Max decoded size bomb guard.
    CHECK(comp_view->decodeEntry("asset.zst", std::nullopt, decoded, 64u) != fpak::Status::Ok);
    CHECK(comp_view->decodeEntry("asset.xz", std::nullopt, decoded, 64u) != fpak::Status::Ok);

    // Flipped byte inside compressed stream (re-pack unsigned so outer CRC matches payload? No, test both!).
    const auto raw_zst = fpak::codec::encodeCompressed(text_blob, fpak::CompressionCodec::Zstd);
    CHECK(raw_zst.size() > fpak::EncodedHeader::kSize + 2u);
    auto bad_zst_stream = raw_zst;
    bad_zst_stream[fpak::EncodedHeader::kSize + 2u] ^= 0xFFu;
    CHECK(!fpak::codec::decode(fpak::entry_flags::kCompressedZstd, bad_zst_stream, {}, false, decoded));

    // Corrupted original_crc32 inside EncodedHeader.
    auto bad_zst_crc = raw_zst;
    bad_zst_crc[4u] ^= 0x01u;
    CHECK(!fpak::codec::decode(fpak::entry_flags::kCompressedZstd, bad_zst_crc, {}, false, decoded));

    // Multiple codec bits set rejected at mount time (unsigned pack so TOC edit reaches codec check).
    fpak::Builder bad_flags_builder;
    bad_flags_builder.add("asset.raw", asBytes("payload"));
    auto bad_flags_pack = bad_flags_builder.build(fpak::flags::kNone);
    fpak::Entry e0{};
    std::memcpy(&e0, bad_flags_pack.data() + 64u, sizeof(e0));
    e0.flags = static_cast<uint8_t>(fpak::entry_flags::kCompressedZstd | fpak::entry_flags::kCompressedLzma);
    std::memcpy(bad_flags_pack.data() + 64u, &e0, sizeof(e0));
    CHECK(!fpak::View::mount(bad_flags_pack, {}, &status).has_value());
    CHECK(status == fpak::Status::InvalidHeader);
  }

  void testOverlayStack() {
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
    CHECK(base_view.has_value() && top_view.has_value());

    fpak::OverlayStack<2> stack;
    CHECK(stack.empty());
    CHECK(!stack.push(fpak::View{}));
    CHECK(stack.push(*base_view));
    CHECK(stack.push(*top_view));
    CHECK(stack.layerCount() == 2u);
    CHECK(!stack.push(*base_view));  // Stack full.

    fpak::Status status = fpak::Status::Ok;
    const auto a = stack.findPayload("a", &status);
    CHECK(a.has_value() && asString(*a) == "base-a" && status == fpak::Status::Ok);

    const auto b = stack.findPayload("b", &status);
    CHECK(b.has_value() && asString(*b) == "top-b" && status == fpak::Status::Ok);

    const auto c = stack.findPayload("c", &status);
    CHECK(!c.has_value() && status == fpak::Status::Tombstoned);
    CHECK(!stack.contains("c"));

    const auto d = stack.findPayload("d", &status);
    CHECK(d.has_value() && asString(*d) == "top-d" && status == fpak::Status::Ok);
    CHECK(stack.contains("d"));

    const auto missing = stack.findPayload("z", &status);
    CHECK(!missing.has_value() && status == fpak::Status::NotFound);

    const auto b_entry = stack.findEntry("b", &status);
    CHECK(b_entry.has_value() && b_entry->layer_index == 1u);

    // Popping top layer restores base entries.
    stack.pop();
    CHECK(stack.layerCount() == 1u);
    const auto c_restored = stack.findPayload("c", &status);
    CHECK(c_restored.has_value() && asString(*c_restored) == "base-c" && status == fpak::Status::Ok);
    CHECK(!stack.contains("d"));

    stack.clear();
    CHECK(stack.empty());
  }

}  // namespace

int main() {
  testHashes();
  testBuilderAndViewRoundTrip();
  testHmacAndTamperRejection();
  testEd25519Rfc8032Vectors();
  testEd25519BundleRoundTripAndRejections();
  testCompressionAndDeltaCodecs();
  testOverlayStack();

  if (g_failures != 0) {
    std::fprintf(stderr, "fpak tests FAILED (%d failures)\n", g_failures);
    return 1;
  }
  std::printf("fpak tests PASSED\n");
  return 0;
}
