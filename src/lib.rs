//! # csfl-sync — Causal Semantic Fountain & Lattice Sync
//!
//! A radio-agnostic state-convergence engine for fleets of nodes linked by
//! extreme-range, low-bandwidth, lossy radios (BLE Coded PHY, LoRa, or a raw
//! 2.4 GHz GFSK link).
//!
//! The crate is `no_std`, has **zero dependencies**, and never allocates.
//!
//! ## The model in one paragraph
//!
//! Each node keeps a *store* of small **cells** (lattice values merged by a
//! deterministic, order-independent rule) and larger content-addressed
//! **objects**. Nodes never request-and-wait. They gossip six kinds of
//! connectionless frames: [`wire::Kind::Beacon`] ("here is a 64-bit hash of
//! my whole store"), [`wire::Kind::Index`] ("here are key/version pairs I
//! hold"), [`wire::Kind::Want`] ("I'm missing these"), [`wire::Kind::Record`]
//! ("here is a cell value") and [`wire::Kind::Droplet`] (fountain-encoded
//! slices of an object). Any frame may be lost, duplicated or reordered; the
//! merge rules and the fountain code make the outcome independent of all
//! three.
//!
//! ## Module map
//!
//! | Module | Role |
//! |---|---|
//! | [`bytes`] | Little-endian wire primitives (no struct casting, ever) |
//! | [`rng`] | SplitMix64 / Xoshiro128++ - integer-only, wire-stable |
//! | [`hash`] | SHA-256 and content tags |
//! | [`sha512`] | SHA-512, used by the `signing` feature |
//! | [`crc`] | CRC-16/CCITT-FALSE frame trailer |
//! | [`clock`] | Hybrid logical clocks with node-id tiebreak — the account's HLC reference (wire spec + KAT) |
//! | [`fountain`] | Systematic LT code: encoder, pivoted decoder, decoder pool |
//! | [`wire`] | The frame kinds: beacon, record, droplet, index, want, recipe |
//! | [`link`] | Eight measured link profiles (SDU budget + airtime model), plus CAN FD via the `canfd` feature |
//! | [`store`] | Lattice cells (LWW / Max / Or) and content-addressed object store |
//! | [`node`] | The protocol engine: apply frames, decide what to send next |
//! | [`persist`] | Crash-safe, CRC-guarded store snapshots |
//! | [`schedule`] | Duty-cycled transmit/listen windows with drift tolerance |
//! | [`recipe`] | Generator priors that carry whole objects without droplets |
//! | [`auth`] | Fleet-key sealed frames (key-id + MAC) |
//! | [`ed25519`] | Dependency-free Ed25519 (RFC 8032), behind `feature = "signing"` |
//! | [`energy`] | Airtime duty-cycle budget and energy meter |
//! | [`diag`] | Per-node diagnostics as JSON |
//! | [`peers`] | Bounded peer table |
//! | [`hal`] | `RadioTransport` trait and a lock-free SPSC ring |
//!
//! ## Migrating from crates.io 0.1.x
//!
//! 0.2.0 replaces the 0.1.x crate (five modules: `fountain`, `hal`,
//! `lattice`, `math`, `wire`) with this engine, and the API is a clean break:
//! `lattice` becomes [`store`], and `math` is split across [`hash`], [`crc`]
//! and [`rng`]. [`fountain`] keeps its role and gains [`DecoderPool`],
//! [`Ingest`] and [`PoolEvent`]; [`wire`] grows to six frame kinds plus
//! `Recipe`, with optional sealed and authenticated frames. There is no
//! `lattice` or `math` module to import any more.
//!
//! ## What this crate deliberately does not do
//!
//! * **Authentication is opt-in** (`Node::auth`): without a key anyone in range
//!   can inject cells or objects; with one, only frames sealed under a fleet
//!   key are applied (`auth` module, `docs/AUTH.md`).
//! * **No model weights.** At 20–45 kbit/s effective, the right thing to
//!   sync is discrete state — tiles, receipts, flags, counters, plans — not
//!   tensors.
//! * **No radio driver.** Bring your own via [`hal::RadioTransport`].

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod auth;
pub mod bytes;
pub mod clock;
pub mod crc;
pub mod diag;
#[cfg(feature = "signing")]
pub mod ed25519;
pub mod energy;
pub mod fountain;
pub mod hal;
pub mod hash;
pub mod link;
pub mod node;
pub mod peers;
pub mod persist;
pub mod recipe;
pub mod rng;
pub mod schedule;
pub mod sha512;
pub mod store;
pub mod wire;

pub use clock::Hlc;
pub use fountain::{Decoder, DecoderPool, Encoder, Ingest, PoolEvent};
pub use hash::Tag;
pub use node::{Node, NodeLarge, NodeMedium, NodeSmall};
