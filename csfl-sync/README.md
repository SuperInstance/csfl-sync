# csfl-sync

**Causal Semantic Fountain & Lattice Sync** - radio-agnostic state convergence
for fleets of nodes on extreme-range, low-bandwidth, lossy links (BLE Coded
PHY, LoRa, or a raw 2.4 GHz GFSK radio).

`no_std`, **zero dependencies**, and it never allocates.

## The model

Each node keeps a *store* of small **cells** (lattice values merged by an
order-independent rule: LWW / Max / Or) and larger content-addressed
**objects**. Nodes never request-and-wait. They gossip six kinds of
connectionless frames - `Beacon`, `Index`, `Want`, `Record`, `Droplet`,
`Recipe` - and any frame may be lost, duplicated or reordered: the merge rules
and the systematic fountain code make the outcome independent of all three.

```rust
use csfl_sync::{NodeMedium, Tag};

let mut a = NodeMedium::new(1, 0);
let mut b = NodeMedium::new(2, 0);
// exchange a.frames() with b.tick(...) and the stores converge by hash.
let _ = a.node_id();
let _ = Tag::of(b"payload");
```

## Presets

| Preset | Static footprint | Target |
|---|---:|---|
| `NodeSmall`  | 7 KiB   | nRF52810-class MCU |
| `NodeMedium` | 29 KiB  | nRF52840-class MCU |
| `NodeLarge`  | 168 KiB | Linux / edge box |

## Object size limits

One object is bounded by two limits, and the crate's error messages state both:

- the `u16` length field on the wire caps a body at **65,535 bytes** - that is
  one byte *less* than 64 KiB, so "64 KiB" is not the limit;
- an object spans at most 1024 blocks, so a link's real ceiling is
  `min(65_535, 1024 x block_size)` bytes: 8,192 B on `lora-eu868-dr0`, 65,535 B
  on any link with 64-byte blocks or larger.

Larger payloads are chunked by the application into manifest-listed objects.
The companion `csfl` CLI does this for you with `encode --split` /
`decode --reassemble`, which verify every chunk tag and the SHA-256 of the
reassembled file without changing the wire format.

## Features

| Feature | Effect |
|---|---|
| `default` | core only, `no_std` |
| `std`     | conveniences for host code |
| `signing` | dependency-free Ed25519 (RFC 8032) + SHA-512 frame signatures |
| `canfd`   | CAN FD link profile (64-byte SDU, ISO 11898-1 airtime model) — the bridge to `bare-lattice`'s 64-byte CAN frames |

## The HLC reference

`clock::Hlc` is the SuperInstance account's **reference hybrid logical
clock** (consolidating three independent implementations — see the module
docs for the comparison against `bare-lattice`'s `HlcWord` and
`plato-room-core`'s `hlc::Hlc`). The module docs are normative for the wire
format: a stamp is 12 little-endian bytes (`wall:u64 = physical_ms << 16 |
logical`, then `node:u32`), the human form is `<phys>.<logical:5>@<node>`,
and the frozen KAT fixture `tests/kat/hlc-kat-v1.json` (schema
`csfl-hlc-kat/v1`, 45 vectors) pins every operation. The companion `csfl`
CLI ships `hlc now | stamp | seq | compare | wire` helpers so other crates'
authors can produce and check compatible stamps.

## Migrating from crates.io 0.1.x

0.2.0 replaced the 0.1.x crate (`fountain`, `hal`, `lattice`, `math`, `wire`)
with this engine. It is a hard break: `lattice` is now the `store` module, and
`math` is split across `hash`, `crc` and `rng`. `hal::RadioTransport` is
unchanged, so an existing radio driver still drops in. Cargo's semver keeps a
pinned `csfl-sync = "0.1"` dependency on the old line.

## Documentation

Protocol, persistence, scheduling, auth, signing, radio, `no_std`/embedded
status (`NOSTD.md`, with measured `thumbv7em-none-eabihf` results) and
simulation notes live in
[`docs/`](https://github.com/SuperInstance/csfl-sync/tree/main/docs) in
the repository; the API docs are at
<https://docs.rs/csfl-sync>. Change history: [`CHANGELOG.md`](CHANGELOG.md).

## License

MIT OR Apache-2.0.
