# Changelog

All notable changes to `csfl-sync` are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
During `0.x` releases, minor versions may break the API.

## [0.2.0] - 2026-12-30

### Breaking

This release replaces the 0.1.x crate entirely with the full fleet sync engine
(5 modules -> 20 modules, ~1.7k -> ~16.8k lines). If you use 0.1.x:
`lattice` -> `store`, `math` -> split into `hash` + `crc` + `rng`,
`hal::RadioTransport` unchanged, `fountain` extended (`DecoderPool`, `Ingest`,
`PoolEvent`), `wire` grows to six frame kinds (+ `Recipe`) with optional
sealed/authenticated frames. There is no compatibility shim: `lattice` and
`math` no longer exist as modules.

### Added

- `node`: full protocol engine - beacon/index/want/record/droplet gossip, three
  presets (`NodeSmall` 7 KiB for MCU-class parts, `NodeMedium`, `NodeLarge`),
  TTL relaying, index sweeps, want-driven repair.
- `store`: lattice cells (LWW / Max / Or) + content-addressed object store,
  stale-write rejection, bounded capacity with explicit `store_full` errors.
- `persist`: crash-safe store snapshots - magic/versioned format, CRC-guarded,
  a rejected restore provably leaves a running node unchanged.
- `schedule`: duty-cycled transmit/listen windows with drift tolerance.
- `recipe`: generator priors (`SeqPrior`) that carry whole objects without
  droplets; recipe-share budgets per link.
- `auth`: fleet-key sealed frames (key-id + MAC); the opt-in `signing` feature
  adds dependency-free Ed25519 (RFC 8032) + SHA-512 for frame signatures.
- `energy`, `diag`, `peers`: airtime duty budgeting, per-node diagnostics JSON,
  bounded peer table.
- `link`: eight measured profiles (BLE legacy/ext/coded S8, GATT-LR, LoRa
  EU868 DR0/3/5, US915 DR2) with per-link SDU budget + airtime model.
- `fountain`: systematic LT code - `Encoder`/`Decoder`/`DecoderPool`,
  integer-only Soliton sampler, tag-verified reassembly.

### Changed

- Object-size errors are now exact. The wire limit is **65,535 bytes** (the
  `u16` length field - one byte less than 64 KiB, which is why the old
  "64 KiB" wording was wrong), and an over-limit message reports the per-link
  effective ceiling `min(65,535, 1024 x block_size)` with a chunking hint.
  `FountainError::TooManyBlocks` now names the remedy as well as the number.
- The test suite runs on default thread stacks (no `RUST_MIN_STACK` needed).

### Fixed

- Stack overflow in the fountain test suite on default stacks: the ~400 KiB
  test decoder is heap-allocated.
- Crate docs: the module table lists all 20 modules, and a broken doc line in
  `lib.rs` no longer merges two bullets on docs.rs.

### Limits that remain (by design, see `docs/PROTOCOL.md`)

- One object holds at most 65,535 bytes (the `u16` wire field), and no more
  than 1024 blocks - so a link's real ceiling is `min(65,535, 1024 x
  block_size)` bytes: 8,192 B on `lora-eu868-dr0`, 65,535 B on any link with
  64-byte blocks or larger. Chunk larger payloads into manifest-listed objects;
  `csfl encode --split` and `csfl decode --reassemble` do this in the
  companion CLI since 0.2.0 (wire format unchanged).
- Zero dependencies, `no_std`, never allocates - unchanged.

## [0.1.3] - 2026-12-30 (published by the 0.1.x lineage)

- Small pre-fleet crate: `fountain`, `hal`, `lattice`, `math`, `wire` (5 modules).

## [0.1.0] - 2026-12-30

- Initial publication of the 0.1.x line.
