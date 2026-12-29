# fpak

[![CI](https://github.com/reflet-cpp/fpak/actions/workflows/ci.yml/badge.svg)](https://github.com/reflet-cpp/fpak/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/reflet-cpp/fpak/badge)](https://scorecard.dev/viewer/?uri=github.com/reflet-cpp/fpak) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Header-only C++20/23/26 library for reading, writing, verifying, compressing, and layering `.fpak` v1 binary archives. Supports IEEE 802.3 CRC-32, FIPS 180-4 SHA-256, HMAC-SHA256, RFC 8032 Ed25519 signatures, layered overlays with tombstone shadowing, built-in LZ4 block codecs, and optional Zstd/LZMA compression and delta coding.

## Quick start

```bash
cmake -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

## Headers

- `<fpak/hash.hpp>` — `constexpr` FNV-1a 64-bit, IEEE 802.3 CRC-32, and `Sha256` (`hash`, `hmac`, `constantTimeEquals`).
- `<fpak/ed25519.hpp>` — RFC 8032 Ed25519 key derivation, signing, and strict canonical verification.
- `<fpak/lz4_block.hpp>` — Standalone raw LZ4 block encoder (fast and HC) and bounds-checked decoder.
- `<fpak/codec.hpp>` — Entry compression and binary delta codecs backed by built-in LZ4 and optional `libzstd` / `liblzma` (`FPAK_ENABLE_ZSTD`, `FPAK_ENABLE_LZMA`).
- `<fpak/fpak.hpp>` — `Header` (64 B), `Entry` (24 B), `Status`, and zero-allocation `View` (`mount`, `mountEd25519`).
- `<fpak/builder.hpp>` — `Builder` with deduplication, sorted table of contents, 16-byte-aligned payloads, SHA-256/HMAC, and `buildEd25519`.
- `<fpak/overlay.hpp>` — Fixed-capacity `OverlayStack<MaxLayers>` with top-layer override and `entry_flags::kTombstone` shadowing.

## Binary format

1. `Header` (64 bytes, little-endian): magic `"FPAK"` (`0x4B415046`), version `1`, flags, entry count, TOC offset (`64`), 16-byte-aligned payload offset, total size, 32-byte digest over `[toc_offset .. total_size)`.
2. `Entry[entry_count]` (24 bytes each, sorted by 64-bit `id`): `id`, `offset`, `size`, opaque `kind`, `flags`, `reserved`, `crc32`.
3. Aligned payload bytes.
4. Optional 64-byte Ed25519 signature trailer over the serialized `Header` when `flags::kHasEd25519` is set.

Archive packing, inspection, and patching are also exposed by `reflet-buildtools` (`reflet` / `refletc`).

## License

Apache License 2.0. See [LICENSE](LICENSE).
