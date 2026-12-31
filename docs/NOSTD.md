# no_std status and embedded targets

*Recorded for 0.3.0, measured on Jetson Thor (rustc 1.100.1, aarch64 host),
2026-12-30. This is the STM32U585-via-Bridge-RPC groundwork from
`csfl-020-plan.md` §5: the UNO Q itself runs Linux and takes a **host-side**
witness/mule role; the genuine `no_std` target is the companion STM32U585
(Cortex-M33, 786 KB SRAM).*

## Cross-target verification (thumbv7em-none-eabihf)

`cargo build -p csfl-sync --release --target thumbv7em-none-eabihf` passes
with **zero warnings** in all four feature combinations:

| features | result |
|---|---|
| *(default — none)* | `Finished release profile [optimized]` |
| `signing` | `Finished release profile [optimized]` |
| `canfd` | `Finished release profile [optimized]` |
| `signing,canfd` | `Finished release profile [optimized]` |

thumbv7em (Cortex-M4F) is the conservative gate: code that builds there also
builds for thumbv8m.main-none-eabihf (the STM32U585's Cortex-M33), which uses
a superset ISA. No `std`, no `alloc`, no libc, no compiler builtins beyond
`core` are required in any combination.

## Module matrix — what is no_std-clean

The `csfl-sync` library crate is `#![no_std]` at the crate root with **zero
dependencies** and never allocates. Every module is therefore no_std-clean,
including the feature-gated ones:

| module | no_std | feature gate | notes |
|---|---|---|---|
| `auth`, `bytes`, `clock`, `crc`, `diag`, `energy`, `fountain`, `hal`, `hash`, `link`, `node`, `peers`, `persist`, `recipe`, `rng`, `schedule`, `sha512`, `store`, `wire` | yes | none | `core`-only; fixed-size buffers passed in by the caller |
| `ed25519` | yes | `signing` | RFC 8032, `core`-only; ~1.3 KiB deepest stack path measured on thumbv7em (see `auth` module docs) |
| `link::Phy::CanFd` / `CAN_FD_500K_2M` | yes | `canfd` | const data + a `const fn` airtime model; no I/O |

The `std` feature currently enables no additional code (it exists as the
stable place for future host conveniences); the crate compiles identically
with or without it.

## What needs std (and never ships to crates.io)

| crate | why std | published |
|---|---|---|
| `csfl-sim` | `Vec`, file reports, host RNG | no (`publish = false`) |
| `csfl-cli` | `std::io`, `std::fs`, `SystemTime` for `csfl hlc now` | no (`publish = false`) |
| `examples` | host demos | no (`publish = false`) |

Integration tests (`tests/*.rs`) run under `std` on the host by design; they
exercise the same `no_std` library.

## Memory posture for MCU targets

- `NodeSmall` = `Node<32, 32, 2, 1024, 16>` ≈ **7 KiB** of static state —
  nRF52810-class parts, and trivially inside the STM32U585's 786 KB SRAM.
- The library never allocates; all buffers (frame scratch, object bodies,
  snapshot images) are caller-provided slices.
- Stack: the deepest measured paths are the `auth` MAC chain (~1.3 KiB) and
  ed25519 signing/verification; `fountain::Decoder` instances are large
  *static* structures (e.g. `Decoder<1024, 16, 256>` ≈ 396 KiB) and belong in
  `.bss`, never on a task stack.

## Remaining STM32U585 work (not in 0.3.0)

1. `hal::RadioTransport` implementation over the UNO Q → STM32 Bridge RPC.
2. An allocator-free millisecond time source (e.g. SysTick) feeding
   `clock::Hlc::now(phys_ms)` — the HLC contract needs only a monotonic ms
   counter, not a wall-clock epoch (see the `clock` module docs).
3. thumbv8m.main-none-eabihf in CI once target builds are wired
   (`csfl-020-plan.md` §2 deliberately deferred CI).
