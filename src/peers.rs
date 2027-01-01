//! Peers: a fixed-capacity table of recently heard fleet members.
//!
//! Gossip in this crate is **feedback-driven**. A cell or object stops being
//! re-broadcast as soon as enough peers are *known* to hold it, instead of a
//! fixed number of times. The evidence is already on the wire: a peer's Index
//! frame lists `(key, version)` for its cells and `(tag, 0)` for its objects,
//! and — because of the *one stamp, one value* rule (see [`crate::store`]) — a
//! peer showing a key at a version at least as high as ours holds our value.
//!
//! Every peer the node has heard from gets a **slot** in a [`PeerTable`].
//! Holders are then recorded as a bit per slot, an [`AckMask`], next to each
//! cell ([`crate::store::LatticeStore`]) and each object
//! ([`crate::store::ObjectStore`]). When a slot is recycled or its peer
//! expires, the node clears that bit everywhere, so an acknowledgement can
//! never be inherited by a different peer.
//!
//! The table is deliberately small and dumb. It tracks presence and nothing
//! else: no link quality, no addresses. [`PEER_TTL_MS`] bounds how long a
//! silent peer stays "known", which is how a node that left and came back
//! (possibly with an empty store) is eventually treated as a stranger again
//! and re-taught everything.

/// Maximum number of peers a node tracks. Also the width of an [`AckMask`].
pub const MAX_PEERS: usize = 32;

/// Bitmask over peer slots: bit `i` is set when the peer in slot `i` is known
/// to hold the item the mask belongs to.
pub type AckMask = u32;

const _: () = assert!(MAX_PEERS <= AckMask::BITS as usize);

/// The bit of peer slot `slot` in an [`AckMask`].
pub const fn ack_bit(slot: usize) -> AckMask {
    1 << slot
}

/// A peer that has sent nothing for this long is forgotten and its slot freed.
/// Three Index heartbeats: a peer that is alive but lossy is heard at least
/// that often, while a node that left and returned starts with a clean slate.
pub const PEER_TTL_MS: u64 = 360_000;

/// Fixed-capacity table of recently heard peers.
#[derive(Clone, Copy, Debug)]
pub struct PeerTable {
    ids: [u32; MAX_PEERS],
    /// `phys_ms` at which the peer was last heard.
    last_heard: [u64; MAX_PEERS],
    /// Which slots are in use.
    used: AckMask,
    len: u8,
}

impl PeerTable {
    /// An empty table.
    pub const fn new() -> Self {
        Self {
            ids: [0; MAX_PEERS],
            last_heard: [0; MAX_PEERS],
            used: 0,
            len: 0,
        }
    }

    /// Number of tracked peers.
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// True if no peer is tracked.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Slot of peer `id`, if tracked.
    pub const fn slot(&self, id: u32) -> Option<usize> {
        let mut i = 0;
        while i < MAX_PEERS {
            if self.used & (1 << i) != 0 && self.ids[i] == id {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Id of the peer in `slot`, if the slot is in use.
    pub const fn id(&self, slot: usize) -> Option<u32> {
        if slot < MAX_PEERS && self.used & (1 << slot) != 0 {
            Some(self.ids[slot])
        } else {
            None
        }
    }

    /// `phys_ms` at which the peer in `slot` was last heard.
    pub const fn last_heard(&self, slot: usize) -> Option<u64> {
        if slot < MAX_PEERS && self.used & (1 << slot) != 0 {
            Some(self.last_heard[slot])
        } else {
            None
        }
    }

    /// Note a frame from `id` at `now_ms`. Returns the peer's slot, and
    /// whether that slot was assigned by this call. When it was, any ack
    /// recorded in the slot belongs to a previous occupant (or to nobody) and
    /// the caller must clear it.
    pub fn hear(&mut self, id: u32, now_ms: u64) -> (usize, bool) {
        if let Some(i) = self.slot(id) {
            self.last_heard[i] = now_ms;
            return (i, false);
        }
        let zero = (!self.used).trailing_zeros() as usize;
        let i = if zero < MAX_PEERS {
            self.len += 1;
            zero
        } else {
            // Full: recycle the peer heard longest ago.
            let mut victim = 0;
            let mut oldest = u64::MAX;
            for (i, &heard) in self.last_heard.iter().enumerate().take(MAX_PEERS) {
                if heard < oldest {
                    oldest = heard;
                    victim = i;
                }
            }
            victim
        };
        self.ids[i] = id;
        self.last_heard[i] = now_ms;
        self.used |= 1 << i;
        (i, true)
    }

    /// Forget every peer silent for at least `ttl_ms`, calling `freed` with
    /// each departed peer's id and slot so the caller can withdraw the acks
    /// recorded in that slot. Returns how many peers were forgotten.
    pub fn expire(&mut self, now_ms: u64, ttl_ms: u64, mut freed: impl FnMut(u32, usize)) -> usize {
        let mut n = 0;
        for i in 0..MAX_PEERS {
            let bit = 1 << i;
            if self.used & bit != 0 && now_ms.saturating_sub(self.last_heard[i]) >= ttl_ms {
                self.used &= !bit;
                self.len -= 1;
                n += 1;
                freed(self.ids[i], i);
            }
        }
        n
    }
}

impl Default for PeerTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hear_assigns_stable_slots_and_refreshes_time() {
        let mut t = PeerTable::new();
        assert!(t.is_empty());
        let (a, fresh) = t.hear(7, 10);
        assert!(fresh);
        let (b, fresh) = t.hear(9, 20);
        assert!(fresh);
        assert_ne!(a, b);
        assert_eq!(t.len(), 2);
        // Hearing the same peer again keeps its slot and is not "fresh".
        let (a2, fresh) = t.hear(7, 30);
        assert_eq!(a2, a);
        assert!(!fresh);
        assert_eq!(t.slot(7), Some(a));
        assert_eq!(t.slot(9), Some(b));
        assert_eq!(t.slot(8), None);
        assert_eq!(t.id(a), Some(7));
        assert_eq!(t.last_heard(a), Some(30));
        assert_eq!(t.id(MAX_PEERS), None);
        assert_eq!(ack_bit(b), 1 << b);
    }

    #[test]
    fn silent_peers_expire_and_report_their_slots() {
        let mut t = PeerTable::new();
        let (a, _) = t.hear(1, 100);
        let (b, _) = t.hear(2, 200);
        let mut gone: std::vec::Vec<(u32, usize)> = std::vec::Vec::new();
        assert_eq!(
            t.expire(1_000, 360_000, |id, slot| gone.push((id, slot))),
            0,
            "nothing expires early"
        );
        assert!(gone.is_empty());
        // Peer 1 was last heard at 100; peer 2 at 200.
        assert_eq!(
            t.expire(100 + 360_000, 360_000, |id, slot| gone.push((id, slot))),
            1
        );
        assert_eq!(gone, std::vec![(1, a)]);
        assert_eq!(t.len(), 1);
        assert_eq!(t.slot(1), None);
        assert_eq!(t.slot(2), Some(b));
        assert_eq!(
            t.expire(200 + 360_000 - 1, 360_000, |_, _| {}),
            0,
            "not yet"
        );
        assert_eq!(
            t.expire(200 + 360_000, 360_000, |id, slot| gone.push((id, slot))),
            1
        );
        assert_eq!(gone, std::vec![(1, a), (2, b)]);
        assert!(t.is_empty());
        // A freed slot is reused and reported as fresh.
        let (c, fresh) = t.hear(3, 400_000);
        assert!(fresh);
        assert_eq!(c, a, "lowest free slot is reused first");
    }

    #[test]
    fn a_full_table_recycles_the_stalest_peer() {
        let mut t = PeerTable::new();
        for i in 0..MAX_PEERS {
            let (_, fresh) = t.hear(i as u32 + 1, i as u64);
            assert!(fresh);
        }
        assert_eq!(t.len(), MAX_PEERS);
        // Keep everyone but peer 1 (heard at t=0) recent.
        for i in 1..MAX_PEERS {
            t.hear(i as u32 + 1, 10_000);
        }
        let (s, fresh) = t.hear(0xFFFF, 20_000);
        assert!(
            fresh,
            "a recycled slot must be reported so its acks are cleared"
        );
        assert_eq!(s, 0);
        assert_eq!(t.slot(1), None, "the stalest peer was evicted");
        assert_eq!(t.id(s), Some(0xFFFF));
        assert_eq!(t.len(), MAX_PEERS);
    }
}
