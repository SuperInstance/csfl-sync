# Changelog

All notable changes to `csfl-sync` are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
During `0.x` releases, minor versions may break the API.

## 0.3.2 — 2027-01-01

Prose hygiene patch. No code change. Present-tense unpublished claims
are corrected to publication truth: `csfl-sync` 0.3.1 is live on crates.io.
Historical build-session measurements and dated HTTP 404 records stay.
`src/` and `tests/` are unchanged.

## [0.3.1] - 2027-01-01

Packaging patch. Protocol behavior is unchanged.

- Ships `LICENSE-MIT` and `LICENSE-APACHE`.
- Restores `rust-version`. The honest floor of this source is 1.87:
  `usize::is_multiple_of` is always compiled, and 1.86 does not build.
  Versions 0.1.0 through 0.1.3 had declared 1.73; 0.2.0 and 0.3.0 dropped
  the field.
- Repairs rustfmt and clippy 1.101 drift. Adds `Encoder::is_empty` and
  `Decoder::is_empty`. HLC KAT 45/45 and the frozen golden frames stayed
  byte-identical.

## [0.3.0] - 2026-12-30

Semver note: **additive** — no 0.2.0 API was removed or changed in meaning.
Additions: `clock::{WIRE_LEN, Hlc::to_wire, Hlc::from_wire,
Hlc::parse_display}`; `link::{Phy::CanFd, CAN_FD_500K_2M, canfd_airtime_us}`
and the `canfd` feature (all opt-in — `link::PROFILES` keeps its
`[LinkProfile; 8]` type, and `Phy::CanFd` only exists with the feature on,
so exhaustive downstream matches on `Phy` are unaffected by default); the
`csfl hlc` CLI subcommand; two new test files.

### Added — HLC consolidation (the account's reference clock)

- `clock` module docs now carry the **normative wire-format spec**: the
  canonical 12-byte little-endian stamp (`wall:u64 = physical_ms << 16 |
  logical`, then `node:u32`), how it maps onto `Record`/`Beacon`/`Index`
  frames, and the human-readable `<phys>.<logical:5>@<node>` form.
- Frozen KAT fixture `tests/kat/hlc-kat-v1.json`, schema **`csfl-hlc-kat/v1`**,
  **45 vectors** (`from_parts`, `now`, `now_seq`, `observe`, `compare`,
  `display`, `parse_display`, `wire`), verified by `tests/hlc_kat.rs` with a
  zero-dependency JSON reader; regenerable only via its `#[ignore]`d
  generator test.
- Comparison notes in the `clock` docs vs the account's other two HLC
  implementations — `bare-lattice`'s `HlcWord` (packed u32, 28-bit ms +
  4-bit counter, no node tie-break) and `plato-room-core`'s `hlc::Hlc`
  (u64 ms + saturating u16 counter, no node tie-break) — cited, not
  depended upon. Per `parallel-lineage-convergence.md` §61 this clock is now
  the consolidation reference (KAT set frozen across implementations).
- New API: `Hlc::to_wire`, `Hlc::from_wire`, `Hlc::parse_display`,
  `clock::WIRE_LEN`.
- `csfl hlc` CLI subcommand (`now`, `stamp`, `seq`, `compare`, `wire`) —
  stamp-generation and comparison helpers for other crates' authors.

### Added — CAN FD link profile (feature `canfd`, off by default)

- `link::CAN_FD_500K_2M`: 64-byte SDU matching
  [`bare-lattice`](https://github.com/SuperInstance/bare-lattice)'s 64-byte
  CAN frames (prior art: `grok-l3-crdt-edge-attestation.md` §5 item 2),
  resolved by `profile_by_name("canfd-500k-2m")`; droplets ride it with
  32-byte blocks.
- `link::canfd_airtime_us`: deterministic worst-case-bit-stuffing airtime
  model per the ISO 11898-1:2015 frame format, frozen by KAT vectors
  (64 B at 500k/2M = 406 µs; 8 B at 1M/2M = 90 µs; 0 B = 50 µs).
- `csfl links` lists the CAN FD profile (the CLI builds with `canfd`).

### Added — no_std hardening for real targets

- `docs/NOSTD.md`: per-module no_std matrix (all 20+1 modules are
  `core`-only; `csfl-sim`/`csfl-cli`/`examples` need `std` and never ship),
  measured `thumbv7em-none-eabihf` release builds — **all four feature
  combinations pass with zero warnings** (rustc 1.100.1) — memory posture,
  and the remaining STM32U585-via-Bridge-RPC work items (`csfl-020-plan.md`
  §5: the UNO Q takes the host-side witness role).

### Added — quest 420 regression lock

- `tests/limits.rs`: golden wire-frame vectors from quest 420 r2-t1
  (`cli_surface.txt`) — exact beacon/record/want bytes frozen so the frame
  encoding cannot drift silently.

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
