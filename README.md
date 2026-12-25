# fpak

[![CI](https://github.com/reflet-cpp/fpak/actions/workflows/ci.yml/badge.svg)](https://github.com/reflet-cpp/fpak/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/reflet-cpp/fpak/badge)](https://scorecard.dev/viewer/?uri=github.com/reflet-cpp/fpak) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Pure, engine-agnostic, standalone header-only C++20/23/26 library for reading, writing, and layering `.fpak` v1 binary archives.

- Zero heap allocations and zero exceptions in the reader (`View`), hashing primitives (`hash.hpp`), and overlay stack (`OverlayStack`).
- Compiles cleanly with `-fno-exceptions -fno-rtti` and `-Wall -Wextra -Wpedantic -Werror`.
- Alignment-safe unaligned reads via `std::memcpy` and portable little-endian wire layout.
- Integrity verification with IEEE 802.3 CRC-32 per entry, FIPS 180-4 SHA-256, and RFC 2104 HMAC-SHA256.

## Headers

- `<fpak/hash.hpp>` — `constexpr` FNV-1a 64-bit, IEEE 802.3 CRC-32, `Sha256` (`hash`, `hmac`, `constantTimeEquals`).
- `<fpak/fpak.hpp>` — `Header` (64B), `Entry` (24B), `Status`, and zero-allocation `View`.
- `<fpak/builder.hpp>` — Cold-path `Builder` with deduplication (last-write-wins), sorted TOC, 16-byte aligned payloads, and digest generation.
- `<fpak/overlay.hpp>` — Fixed-capacity `OverlayStack<MaxLayers>` with top-layer override and `entry_flags::kTombstone` shadowing.

## Binary Format (v1, little-endian)

1. `Header` (64 bytes): magic `"FPAK"` (`0x4B415046`), version `1`, flags, entry count, TOC offset (`64`), 16-byte-aligned payload offset, total size, 32-byte digest over `[toc_offset .. total_size)`.
2. `Entry[entry_count]` (24 bytes each, strictly sorted by 64-bit `id`): `id`, `offset`, `size`, opaque `kind`, `flags` (bit 0 = tombstone), `reserved`, `crc32`.
3. Aligned payload bytes.

## Build & Test

```bash
cmake -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
