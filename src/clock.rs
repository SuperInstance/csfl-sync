//! Hybrid logical clocks.
//!
//! Every lattice write carries an [`Hlc`]. Two fields:
//!
//! * `wall` — the high 48 bits are physical milliseconds, the low 16 bits a
//!   logical counter, so a node that is cut off for hours still orders its own
//!   events, and a node that hears a clock far in the future jumps ahead
//!   instead of ever going backwards.
//! * `node` — the writer's node id. It exists purely to break ties: two nodes
//!   that write in the same millisecond *must* have a total order or
//!   last-writer-wins stops converging. (Grok's draft omitted this; two nodes
//!   that heard different same-tick writes first diverged forever.)
//!
//! `Hlc` orders lexicographically by `(wall, node)`.
//!
//! ## Wire format (normative)
//!
//! The canonical encoding of one stamp is **12 bytes, little-endian**
//! ([`Hlc::to_wire`] / [`Hlc::from_wire`]):
//!
//! ```text
//! 0       8       wall:u64  = (physical_ms & 0x7FFF_FFFF_FFFF) << 16 | logical
//! 8       4       node:u32
//! ```
//!
//! On the air the two fields travel separately, inside the standard frame
//! header/body ([`crate::wire`]): a `Record` carries the stamp's `wall` as its
//! version field and the stamp's `node` as the immutable `origin` header word;
//! a `Beacon` carries the sender's current `wall` as `epoch`; an `Index`
//! carries `(key, wall)` pairs (`ver == 0` marks content-addressed objects).
//! All integers are little-endian, per [`crate::bytes`].
//!
//! The human-readable form ([`core::fmt::Display`] and [`Hlc::parse_display`])
//! is `"<physical_ms>.<logical zero-padded to 5>@<node>"`, e.g.
//! `1700000000000.00042@7`. It is a UI/interop convenience, not the wire
//! form.
//!
//! ## Known-answer tests
//!
//! The frozen fixture `tests/kat/hlc-kat-v1.json` (schema **`csfl-hlc-kat/v1`**)
//! pins every operation — `from_parts`, `now`, `observe`, ordering, `Display`,
//! `parse_display` and the 12-byte encoding — so any implementation that
//! claims compatibility with this clock can be checked value-for-value. The
//! fixture is regenerated only by the `#[ignore]`d generator test in
//! `tests/hlc_kat.rs`, never by hand.
//!
//! ## Relation to the account's other HLCs (why this one is the reference)
//!
//! Three independent hybrid logical clocks exist across the SuperInstance
//! estate; per `parallel-lineage-convergence.md` they are being consolidated
//! around this implementation as the account's HLC reference. Comparison
//! (cited, not depended upon — this crate stays zero-dependency):
//!
//! | | `csfl_sync::clock::Hlc` (this) | [`bare-lattice` `HlcWord`](https://github.com/SuperInstance/bare-lattice) | [`plato-room-core` `hlc::Hlc`](https://github.com/SuperInstance/plato-room-core) |
//! |---|---|---|---|
//! | storage | `wall:u64` (47-bit ms \| 16-bit logical) + `node:u32` | packed `u32` (28-bit ms \| 4-bit counter) | separate `ms:u64` + `counter:u16` (10-byte canonical encoding) |
//! | time range | ~4,470 years of milliseconds | ~3.1 days (2^28 ms) | unbounded `u64` ms |
//! | same-tick capacity | 65,536 events/ms, then rolls into the next ms (never duplicates) | 16 events/ms, `tick()` rolls ms modulo 2^28 | 65,536 events/ms, then `counter` **saturates** — later same-ms stamps collide |
//! | node tie-break | yes — `(wall, node)` is a total order, which is what makes LWW converge | no (single packed word) | no |
//! | remote observation | [`Hlc::observe`] jumps strictly ahead of any remote stamp | lattice `join` on the raw word | none (host-driven clock) |
//!
//! `bare-lattice`'s `HlcWord` optimises for one CAN-sized word on a
//! single-writer bus; `plato-room-core`'s clock is a deterministic replay aid
//! for a hosted room. Neither is wrong for its lane, but only this clock
//! provides the two properties a *fleet* needs: a total order across nodes
//! (the `node` tie-break) and strict monotonicity under unbounded same-ms
//! bursts (logical roll-over into the next millisecond instead of
//! saturation). Both are pinned by the KAT vectors above.
//!
//! ## Clock drift caveat (stated honestly)
//!
//! Nodes never synchronize their physical clocks in this protocol. If node A's
//! clock runs a day ahead of node B's, A's writes win every LWW conflict for
//! the next day even if B's are more recent in wall time. That is a property
//! of *every* timestamp-based LWW scheme, not of this implementation. Where it
//! matters, run NTP/PPS on the fleet, or use [`MergeOp::Max`]/[`MergeOp::Or`]
//! cells, whose values are order-independent and only the *version* comes from
//! the clock.
//!
//! [`MergeOp::Max`]: crate::store::MergeOp::Max
//! [`MergeOp::Or`]: crate::store::MergeOp::Or

/// A hybrid logical clock stamp.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hlc {
    /// `(physical_ms << 16) | logical`. Ordering by this field first means a
    /// later millisecond always beats a higher logical counter.
    pub wall: u64,
    /// Node that produced this stamp.
    pub node: u32,
}

/// Bits of the logical counter in [`Hlc::wall`].
pub const LOGICAL_BITS: u32 = 16;
/// Largest logical counter value.
pub const MAX_LOGICAL: u64 = (1 << LOGICAL_BITS) - 1;
/// Largest physical timestamp in milliseconds (about 4,470 years).
pub const MAX_PHYSICAL_MS: u64 = (1u64 << 47) - 1;
/// Length of the canonical wire encoding of an [`Hlc`], in bytes.
pub const WIRE_LEN: usize = 12;

impl Hlc {
    /// The smallest possible stamp.
    pub const ZERO: Hlc = Hlc { wall: 0, node: 0 };

    /// A clock for `node` starting at zero.
    pub const fn new(node: u32) -> Self {
        Self { wall: 0, node }
    }

    /// Build from parts. `logical` is truncated to 16 bits, `ms` to 47 bits.
    pub const fn from_parts(ms: u64, logical: u16, node: u32) -> Self {
        Self {
            wall: ((ms & MAX_PHYSICAL_MS) << LOGICAL_BITS) | logical as u64,
            node,
        }
    }

    /// Physical milliseconds part.
    pub const fn physical_ms(self) -> u64 {
        self.wall >> 16
    }

    /// Logical counter part.
    pub const fn logical(self) -> u16 {
        (self.wall & MAX_LOGICAL) as u16
    }

    /// Stamp a new local event at physical time `phys_ms` (milliseconds from
    /// any epoch; must be monotonic on this node). The stamp is strictly
    /// greater than every stamp this clock has produced or observed.
    pub fn now(&mut self, phys_ms: u64) -> Hlc {
        let phys = (phys_ms & MAX_PHYSICAL_MS) << LOGICAL_BITS;
        let next = self.wall.wrapping_add(1);
        self.wall = if phys > next { phys } else { next };
        Hlc {
            wall: self.wall,
            node: self.node,
        }
    }

    /// Update after observing a remote stamp. Guarantees the next [`Hlc::now`]
    /// is strictly greater than `remote`.
    pub fn observe(&mut self, remote: Hlc) {
        if remote.wall >= self.wall {
            self.wall = remote.wall.wrapping_add(1);
        }
    }

    /// True if `self` represents a strictly newer write than `other`.
    pub const fn is_newer_than(self, other: Hlc) -> bool {
        self.wall > other.wall || (self.wall == other.wall && self.node > other.node)
    }

    /// The canonical wire encoding: `wall` (u64 LE) followed by `node`
    /// (u32 LE), [`WIRE_LEN`] = 12 bytes total.
    pub const fn to_wire(self) -> [u8; WIRE_LEN] {
        let w = self.wall.to_le_bytes();
        let n = self.node.to_le_bytes();
        [
            w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], n[0], n[1], n[2], n[3],
        ]
    }

    /// Decode the canonical wire encoding produced by [`Hlc::to_wire`].
    /// Every 12-byte string is a valid stamp; no bits are reserved.
    pub const fn from_wire(bytes: [u8; WIRE_LEN]) -> Self {
        Self {
            wall: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            node: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        }
    }

    /// Parse the [`Display`](core::fmt::Display) form
    /// `"<physical_ms>.<logical>@<node>"`. The logical part must be exactly
    /// five ASCII digits (as printed), `physical_ms` must fit in 47 bits and
    /// `node` in `u32`; anything else — including stray signs, spaces or
    /// extra separators — is `None`.
    pub fn parse_display(s: &str) -> Option<Hlc> {
        let (ms, rest) = s.split_once('.')?;
        let (logical, node) = rest.split_once('@')?;
        if logical.len() != 5 || !logical.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if ms.is_empty() || node.is_empty() {
            return None;
        }
        if !ms.bytes().all(|b| b.is_ascii_digit()) || !node.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let ms: u64 = ms.parse().ok()?;
        if ms > MAX_PHYSICAL_MS {
            return None;
        }
        let logical: u16 = logical.parse().ok()?;
        let node: u32 = node.parse().ok()?;
        Some(Hlc::from_parts(ms, logical, node))
    }
}

impl core::fmt::Display for Hlc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{}.{:05}@{}",
            self.physical_ms(),
            self.logical(),
            self.node
        )
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_ms_events_are_strictly_increasing() {
        let mut c = Hlc::new(1);
        let a = c.now(1000);
        let b = c.now(1000);
        let c2 = c.now(1000);
        assert!(a < b && b < c2);
        assert_eq!((a.physical_ms(), a.logical()), (1000, 0));
        assert_eq!((b.physical_ms(), b.logical()), (1000, 1));
        assert_eq!((c2.physical_ms(), c2.logical()), (1000, 2));
    }

    #[test]
    fn clock_never_goes_backwards() {
        let mut c = Hlc::new(1);
        let a = c.now(5000);
        let b = c.now(4000); // wall clock went backwards (NTP step)
        assert!(b > a);
        assert_eq!(b.physical_ms(), 5000, "stays at the high-water mark");
        assert_eq!(b.logical(), 1);
    }

    #[test]
    fn observe_jumps_ahead_of_remote() {
        let mut a = Hlc::new(1);
        let mut b = Hlc::new(2);
        let far = b.now(1_000_000);
        let before = a.now(10);
        assert!(before < far);
        a.observe(far);
        let after = a.now(10);
        assert!(after > far);
        // And a stale observation does not drag us back.
        a.observe(Hlc::from_parts(3, 0, 9));
        let still = a.now(10);
        assert!(still > after);
    }

    #[test]
    fn node_id_breaks_ties() {
        let x = Hlc::from_parts(100, 0, 7);
        let y = Hlc::from_parts(100, 0, 9);
        assert!(x < y);
        let mut seen = [x, y, Hlc::from_parts(100, 1, 1), Hlc::from_parts(101, 0, 0)];
        seen.sort();
        assert_eq!(seen[0], x);
        assert_eq!(seen[1], y);
        assert_eq!(seen[2], Hlc::from_parts(100, 1, 1));
        assert_eq!(seen[3], Hlc::from_parts(101, 0, 0));
    }

    #[test]
    fn wire_encoding_is_wall_then_node_little_endian() {
        let h = Hlc::from_parts(1000, 0, 7);
        assert_eq!(
            h.to_wire(),
            [0x00, 0x00, 0xE8, 0x03, 0, 0, 0, 0, 0x07, 0, 0, 0]
        );
        assert_eq!(Hlc::from_wire(h.to_wire()), h);
        assert_eq!(Hlc::from_wire([0xff; WIRE_LEN]).to_wire(), [0xff; WIRE_LEN]);
        for h in [
            Hlc::ZERO,
            Hlc::from_parts(MAX_PHYSICAL_MS, u16::MAX, u32::MAX),
        ] {
            assert_eq!(Hlc::from_wire(h.to_wire()), h);
        }
    }

    #[test]
    fn display_form_round_trips_through_parse_display() {
        for h in [
            Hlc::ZERO,
            Hlc::from_parts(1000, 0, 7),
            Hlc::from_parts(1000, 65535, u32::MAX),
            Hlc::from_parts(MAX_PHYSICAL_MS, 42, 1),
        ] {
            let s = std::format!("{h}");
            assert_eq!(Hlc::parse_display(&s), Some(h), "{s}");
        }
    }

    #[test]
    fn parse_display_rejects_malformed_input() {
        for bad in [
            "",
            "1000@7",
            "1000.0@7",
            "1000.000000@7",
            "1000.000a0@7",
            "-1.00000@7",
            "1000.00000@",
            ".00000@7",
            "1000.00000@-7",
            "1000.00000@4294967296",
            "140737488355328.00000@1",
            "1000.00000@7@8",
            " 1000.00000@7",
            "1000 .00000@7",
            "+1000.00000@7",
        ] {
            assert_eq!(Hlc::parse_display(bad), None, "should reject {bad:?}");
        }
        // The 47-bit ceiling parses; one past it does not.
        assert!(Hlc::parse_display("140737488355327.00000@1").is_some());
    }

    #[test]
    fn logical_counter_saturates_into_next_ms_instead_of_wrapping() {
        let mut c = Hlc::new(1);
        c.wall = (500u64 << 16) | MAX_LOGICAL;
        let n = c.now(500);
        assert_eq!(n.physical_ms(), 501);
        assert_eq!(n.logical(), 0);
    }
}
