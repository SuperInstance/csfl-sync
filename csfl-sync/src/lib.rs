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
//! | [`rng`] | SplitMix64 / Xoshiro128++ — integer-only, wire-stable |
//! | [`hash`] | SHA-256 and content tags |
//! | [`crc`] | CRC-16/CCITT-FALSE frame trailer |
//! | [`clock`] | Hybrid logical clocks with node-id tiebreak |
//! | [`fountain`] | Systematic LT code: encoder, pivoted decoder, decoder pool |
//! | [`wire`] | The six frame types |
//! | [`link`] | Link profiles (SDU budget + airtime model) for BLE and LoRa |
//! | [`store`] | Lattice cells (LWW / Max / Or) and object store |
//! | [`node`] | The protocol engine: apply frames, decide what to send next |
//! | [`energy`] | Airtime duty-cycle budget and energy meter |
//! | [`hal`] | `RadioTransport` trait and a lock-free SPSC ring |
//!
//! ## What this crate deliberately does not do
//!
//! * **Authentication is opt-in** (`Node::auth`): without a key anyone in range
//!   can inject cells or objects; with one, only frames sealed under a fleet
//!   key are applied (`auth` module, `docs/AUTH.md`).//! * **No model weights.** At 20–45 kbit/s effective, the right thing to
//!   sync is discrete state — tiles, receipts, flags, counters, plans — not
//!   tensors.
//! * **No radio driver.** Bring your own via [`hal::RadioTransport`].

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod auth;
pub mod bytes;
#[cfg(feature = "signing")]
pub mod ed25519;
pub mod clock;
pub mod crc;
pub mod fountain;
pub mod energy;
pub mod hal;
pub mod hash;
pub mod link;
pub mod node;
pub mod diag;
pub mod peers;
pub mod persist;
pub mod recipe;
pub mod rng;
pub mod sha512;
pub mod schedule;
pub mod store;
pub mod wire;

pub use clock::Hlc;
pub use fountain::{Decoder, DecoderPool, Encoder, Ingest, PoolEvent};
pub use hash::Tag;
pub use node::{Node, NodeLarge, NodeMedium, NodeSmall};
