# RESULTS — csfl-sync 0.3.1

Date: 2027-01-01. Scope: packaging, restored `rust-version`, and
behavior-preserving fmt/clippy repair. PRE-REGISTRATION sha256
`214cdcbf5e7caaaa538bd976e55e06f99202ce807189580b8ad873421f67a5f6`.
No new kills. Nothing published in that packaging session. Subsequently published on crates.io (max 0.3.1 at this prose correction).

## What changed

- Added `LICENSE-MIT` and `LICENSE-APACHE`.
- Version 0.3.0 -> 0.3.1.
- Restored `rust-version`. Published 0.1.0 through 0.1.3 declared 1.73.
  Published 0.2.0 and 0.3.0 dropped the field. 1.73 is not the honest floor
  of the 0.3.0 source.
- `cargo fmt` repaired published rustfmt drift.
- clippy 1.101 `-D warnings` drift was repaired without changing protocol
  behavior. Goldens and the HLC KAT stayed frozen.

## Honest MSRV [measured]

Zero composed dependencies. Published 0.3.0 source was probed before the
declaration was written into 0.3.1:

| toolchain | lock | result |
|---|---|---|
| 1.73.0 | moved aside; cargo 1.73 cannot read lockfile version 4; restored byte-identical | compile failed: inline-const, `is_none_or`, `is_multiple_of` |
| 1.79.0 | `--locked` | compile failed: `is_none_or`, `is_multiple_of`, const mut refs |
| 1.82.0 | `--locked` | compile failed: `is_multiple_of`, const mut refs |
| 1.85.0 | `--locked` | compile failed: `is_multiple_of` |
| 1.86.0 | `--locked` | compile failed: `is_multiple_of` |
| 1.87.0 | `--locked` | default suite passed |
| 1.88.0 | `--locked` | default suite passed |

Declared `rust-version = "1.87"`. The candidate MSRV leg on 1.87 passed.

Lock sha256 before and after every move-aside:
`8f5789914cfcc359cbcf17dcdf380ec412a18344f4e8be8148c95996e71b0f63`
on the published tree. The candidate lock differs only in the crate's own
version field.

## Published baseline [measured]

Default `cargo test --locked` on stable 1.99.1:

- lib 214 passed, 1 ignored (`sweep_params`)
- hlc_kat 1 passed, 1 ignored (`regenerate_fixture`)
- limits 7 passed
- doctests 5 passed, 1 ignored
- total 227 passed, 3 ignored

`--all-features` extra measurement: lib 223 passed, 1 ignored; doctests 5
passed, 2 ignored. Not a substitute for the default gate.

Published `cargo fmt --check` failed (628 diff hunks). Published
`cargo +1.101.0 clippy --all-targets -- -D warnings` failed.

## Candidate gates [measured]

| gate | result |
|---|---|
| `cargo test --locked` stable | 227 passed, 3 ignored; same split as published default |
| `cargo +1.87.0 test --locked` | 227 passed, 3 ignored |
| `cargo test --locked --all-features` | 236 passed; extra, not the gate of record |
| `cargo +1.101.0 clippy --all-targets -- -D warnings` | clean |
| `cargo fmt --check` | clean |

HLC KAT: `csfl-hlc-kat/v1: 45 vectors verified`. Fixture sha256 stayed
`58c012fba87fafc5675c38c7685475d7dea29c88bdbed6566cadf05b88cc60de`.
`golden_frames_from_quest_420_are_frozen` passed.

## fmt and clippy repair

`cargo fmt` rewrote published sources and tests. Then clippy 1.101 repairs:

- machine-applicable `cargo clippy --fix` passes
- remaining mechanical rewrites: hex grouping, `int_plus_one`,
  `needless_range_loop`, `drop_non_drop`, `vec!` initialization,
  `repeat_n`, `contains`, `div_ceil`, needless casts and borrows,
  redundant slice, identity `| 0`
- `const { assert!(65_536 > WIRE_MAX) }` for a constant assertion
- `Encoder::is_empty` and `Decoder::is_empty`, each `self.len() == 0`
- `#[allow(clippy::too_many_arguments)]` on `lora_airtime_us`,
  `build_cell_frame`, `Store::merge`, and the test helper `converge`,
  matching the existing allow on `build_droplet`

`chunks_exact` was left in place. Clippy's `as_chunks` suggestion is tied
to rust-version 1.88; the declared floor is 1.87.

## Disclosures

- `src/lib.rs` uses `#![forbid(unsafe_op_in_unsafe_fn)]`, not
  `#![forbid(unsafe_code)]`. `DmaRing` keeps its published unsafe impls.
  Changing that is not packaging. Stays [design].
- README rust fence is not included by `lib.rs`. Module doctests in
  persist, recipe, and diag compile. README-as-doctest stays [design].
- Some tests use `f64`. Published behavior; not changed.
- crates.io reverse dependencies: 0/0 at the freeze fetch. Consumers pinned
  to `csfl-sync = "0.1.0"` do not select 0.3.1.
