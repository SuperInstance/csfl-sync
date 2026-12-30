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
        Hlc { wall: self.wall, node: self.node }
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
    fn logical_counter_saturates_into_next_ms_instead_of_wrapping() {
        let mut c = Hlc::new(1);
        c.wall = (500u64 << 16) | MAX_LOGICAL;
        let n = c.now(500);
        assert_eq!(n.physical_ms(), 501);
        assert_eq!(n.logical(), 0);
    }
}
