//! The store: lattice cells and content-addressed objects.
//!
//! # Cells
//!
//! A cell is a small value (≤ `B` bytes) identified by a 64-bit key. Its merge
//! rule is chosen by the *writer* and carried in the frame, so every receiver
//! merges identically regardless of arrival order:
//!
//! | [`MergeOp`] | Value is…                         | Merge rule                                  |
//! |-------------|-----------------------------------|---------------------------------------------|
//! | `LastWriterWins` | any bytes                   | keep the write with the higher `Hlc`        |
//! | `Max`       | a big-endian unsigned number      | keep the larger value                       |
//! | `Or`        | a bit set                         | bitwise OR                                  |
//! | `Counter`   | `(node, count)` pairs             | per-node maximum (a grow-only counter)      |
//!
//! All four form a join-semilattice: commutative, associative and idempotent,
//! which is exactly what a link that duplicates and reorders frames needs.
//!
//! # Counters
//!
//! A [`MergeOp::Counter`] cell is a **G-counter**: a grow-only counter that
//! never loses an increment and needs no timestamp. Its value is a list of
//! `(node: u32, count: u32)` pairs, each little-endian in 8 bytes, listing
//! what every contributing node has counted so far. The list is canonical —
//! unique nodes in strictly increasing order, no zero counts — and the
//! counter reads as the sum of the counts ([`counter_total`]).
//!
//! Two counters merge by taking each node's **maximum** count
//! ([`counter_get`], [`counter_increment`]). A node only ever raises its own
//! count, so the maximum is exactly "the latest word from each node": merging
//! is idempotent (a frame heard twice counts once), order-independent, and
//! cannot lose an increment. Adding the two lists instead would double-count
//! a retransmission, which is why sums are not the rule.
//!
//! The cell is fixed-size, so it holds at most `B / 8` contributors
//! ([`counter_capacity`]): 8 in a 64-byte cell. A node that is not in a full
//! list cannot increment it — [`LatticeStore::increment`] reports
//! [`StoreErrorKind::CounterOverflow`] rather than dropping anyone — and a
//! merge whose union does not fit is refused like a malformed value, leaving
//! both sides unchanged. Larger fleets spread a counter over several keys or
//! over an object. An empty list is the zero counter; since cells are never
//! empty, a counter nobody has incremented is simply an absent key.
//!
//! ## The restamp rule
//!
//! `Max`, `Or` and `Counter` can change a value *without* advancing its
//! version (two nodes may hold different subsets at the same version). A peer
//! comparing index entries would then wrongly conclude "same version, nothing
//! to fetch". So whenever a merge changes the value but not the version, the
//! merging node **restamps** the cell with its own clock. Versions only ever
//! rise, so the fleet still converges — now to the full join under the highest
//! stamp.
//!
//! # Cells whose value is an object
//!
//! A cell may hold a 64-bit object [`Tag`] instead of inline bytes. The object
//! travels as fountain droplets and is linked to the cell when it arrives.
//! Record and object can arrive in either order.
//!
//! # Store hash
//!
//! Each store computes an order-independent 64-bit hash over its full content
//! — for a cell its key, version, merge rule and value — so a 25-byte Beacon
//! can tell peers whether they hold identical state. The hash is recomputed on
//! demand rather than maintained incrementally: there is no cached value that
//! a mutation could forget to update.
//!
//! # One stamp, one value
//!
//! A cell's version is a promise: every node holding version `v` of a key holds
//! the same value for it. A node therefore adopts an incoming record's stamp
//! only when its resulting value equals that record's value. Whenever a merge
//! produces a value the sender did not hold — an `Or` with local bits the
//! sender lacked, a `Max` with a larger local value, a `Counter` joining
//! contributors the sender had not heard, or a join of two disjoint writes —
//! the result is restamped strictly above both stamps and gossipped again.
//! Without this rule two nodes could hold the same version with different
//! values, and neither the Beacon hash nor the `(key, version)` Index exchange
//! could see it.
//!
//! # Acknowledgements
//!
//! Each cell and each object carries an *acked-by* bitmask over peer slots
//! (see [`crate::peers`]). A peer's Index frame showing the cell at a version
//! at least as high as ours — or listing the object's tag — sets its bit,
//! and the scheduler stops re-broadcasting the item once enough peers have
//! done so ([`LatticeStore::next_due`]). The bits are a promise about one
//! exact `(version, value)` pair, so they are cleared whenever that pair
//! changes: by a local write, by a merge, and whenever an object is inserted
//! into a slot. They are also cleared for a peer that asked for the item (it
//! cannot hold it), and for a peer that expired or lost its table slot.
//! An acknowledgement is only ever a reason to stop *early*; the redundancy
//! cap ([`REDUNDANCY`], [`MAX_SWEEPS`]) and the Index/Want anti-entropy path
//! are unchanged, so a wrong or missing ack costs airtime or latency, never
//! correctness.
//!
//! Acknowledgements also pace Index advertisements ([`LatticeStore::ad_due`]):
//! an entry every heard peer has acknowledged is re-advertised only when a
//! peer that already credited it advertises it again ([`LatticeStore::answer`]).

use crate::clock::Hlc;
use crate::hash::Tag;
use crate::peers::{ack_bit, AckMask};
use crate::rng::mix64;

/// Merge rule for a cell (carried in the low 3 bits of a Record's flags).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MergeOp {
    /// Keep the write with the higher [`Hlc`]; ties break on value bytes.
    LastWriterWins = 0,
    /// Keep the larger value (compare bytes; store numbers big-endian).
    Max = 1,
    /// Bitwise OR the values together (grow-only flags).
    Or = 2,
    /// Grow-only counter: the value is a list of `(node, count)` pairs and
    /// two values merge by taking each node's maximum count. See the
    /// *Counters* section of the module docs and [`counter_increment`].
    Counter = 3,
}

impl MergeOp {
    /// Decode a merge op from its wire value.
    pub const fn from_u8(v: u8) -> Option<MergeOp> {
        Some(match v {
            0 => MergeOp::LastWriterWins,
            1 => MergeOp::Max,
            2 => MergeOp::Or,
            3 => MergeOp::Counter,
            _ => return None,
        })
    }
}

/// Bytes per `(node, count)` pair in a [`MergeOp::Counter`] value.
pub const COUNTER_PAIR_LEN: usize = 8;

/// Number of contributors a [`MergeOp::Counter`] cell of `width` bytes can
/// list: one 8-byte pair each. A 64-byte cell holds 8.
pub const fn counter_capacity(width: usize) -> usize {
    width / COUNTER_PAIR_LEN
}

/// The `(node, count)` pairs of a counter value, in stored order. Trailing
/// bytes that do not make a whole pair are not iterated; use
/// [`counter_is_valid`] to tell whether there were any.
fn counter_pairs(value: &[u8]) -> impl Iterator<Item = (u32, u32)> + '_ {
    value.chunks_exact(COUNTER_PAIR_LEN).map(|p| {
        let node = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
        let count = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
        (node, count)
    })
}

/// Is `value` a well-formed [`MergeOp::Counter`] encoding? It must be a
/// sequence of whole 8-byte pairs whose nodes are unique and strictly
/// increasing and whose counts are all non-zero. An empty value is the zero
/// counter and is well-formed.
///
/// The store refuses anything else: a merge receiving it returns
/// [`Merge::Stale`] and changes nothing, and a local write of one fails with
/// [`StoreErrorKind::Malformed`]. The canonical form is what lets the merge
/// compare values byte for byte when it decides whose stamp the result may
/// carry.
pub fn counter_is_valid(value: &[u8]) -> bool {
    if !value.len().is_multiple_of(COUNTER_PAIR_LEN) {
        return false;
    }
    let mut prev: Option<u32> = None;
    for (node, count) in counter_pairs(value) {
        if count == 0 || prev.is_some_and(|p| p >= node) {
            return false;
        }
        prev = Some(node);
    }
    true
}

/// Encode `pairs` — already in canonical order (strictly increasing nodes,
/// non-zero counts) — into `out` as little-endian `(node, count)` pairs.
/// Returns the number of bytes written, or 0 — writing nothing — when the
/// list is not canonical or does not fit in `out`.
pub fn counter_encode(pairs: &[(u32, u32)], out: &mut [u8]) -> usize {
    let len = pairs.len() * COUNTER_PAIR_LEN;
    if len > out.len() {
        return 0;
    }
    let mut prev: Option<u32> = None;
    for &(node, count) in pairs {
        if count == 0 || prev.is_some_and(|p| p >= node) {
            return 0;
        }
        prev = Some(node);
    }
    for (i, &(node, count)) in pairs.iter().enumerate() {
        let at = i * COUNTER_PAIR_LEN;
        out[at..at + 4].copy_from_slice(&node.to_le_bytes());
        out[at + 4..at + 8].copy_from_slice(&count.to_le_bytes());
    }
    len
}

/// The value of a counter: the sum of every contributor's count. Zero for
/// an empty value — and for one that is not well-formed, which has no value
/// to report.
pub fn counter_total(value: &[u8]) -> u64 {
    if !counter_is_valid(value) {
        return 0;
    }
    counter_pairs(value).map(|(_, count)| count as u64).sum()
}

/// The count contributed by `node`, or `None` when it is not a contributor
/// (or the value is not well-formed).
pub fn counter_get(value: &[u8], node: u32) -> Option<u32> {
    if !counter_is_valid(value) {
        return None;
    }
    counter_pairs(value)
        .find(|(n, _)| *n == node)
        .map(|(_, count)| count)
}

/// Add `by` to `node`'s contribution, writing the new counter value to the
/// start of `out` and returning true. `node`'s pair is updated in place when
/// the list already has it and inserted in sorted position otherwise.
///
/// Returns false — writing nothing — when `by` is zero (a pair with a zero
/// count is not well-formed), when `value` is not well-formed, when `node`'s
/// count would pass `u32::MAX`, or when a new pair would not fit in `out`.
pub fn counter_increment(value: &[u8], node: u32, by: u32, out: &mut [u8]) -> bool {
    if by == 0 || !counter_is_valid(value) {
        return false;
    }
    // Where `node`'s pair lives, or where it would be inserted.
    let mut at = value.len();
    let mut count: Option<u32> = None;
    for (i, (n, c)) in counter_pairs(value).enumerate() {
        if n >= node {
            at = i * COUNTER_PAIR_LEN;
            if n == node {
                count = Some(c);
            }
            break;
        }
    }
    let bumped = count.is_some();
    let len = if bumped {
        value.len()
    } else {
        value.len() + COUNTER_PAIR_LEN
    };
    if len > out.len() {
        return false;
    }
    let count = match count {
        Some(c) => match c.checked_add(by) {
            Some(sum) => sum,
            None => return false,
        },
        None => by,
    };
    out[..at].copy_from_slice(&value[..at]);
    out[at..at + 4].copy_from_slice(&node.to_le_bytes());
    out[at + 4..at + 8].copy_from_slice(&count.to_le_bytes());
    // The pairs after `node`'s follow unchanged; a new pair shifts them right.
    let after = if bumped { at + COUNTER_PAIR_LEN } else { at };
    out[at + COUNTER_PAIR_LEN..len].copy_from_slice(&value[after..]);
    true
}

/// The join of two counter values under [`MergeOp::Counter`]: every node
/// that either side lists, at its higher count, written to the start of
/// `out`. Returns the length written, or `None` when either value is not
/// well-formed or the union does not fit — there is no encoding of "both" in
/// that case, so the caller must refuse the merge rather than drop a
/// contributor.
fn counter_join(a: &[u8], b: &[u8], out: &mut [u8]) -> Option<usize> {
    if !counter_is_valid(a) || !counter_is_valid(b) {
        return None;
    }
    let mut len = 0;
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        if len + COUNTER_PAIR_LEN > out.len() {
            return None;
        }
        // A side that is exhausted never has the smaller node.
        let (an, ac) = counter_pairs(&a[i..]).next().unwrap_or((u32::MAX, 0));
        let (bn, bc) = counter_pairs(&b[j..]).next().unwrap_or((u32::MAX, 0));
        let take_a = i < a.len() && an <= bn;
        let take_b = j < b.len() && bn <= an;
        let count = if take_a && take_b {
            ac.max(bc)
        } else if take_a {
            ac
        } else {
            bc
        };
        let node = if take_a { an } else { bn };
        out[len..len + 4].copy_from_slice(&node.to_le_bytes());
        out[len + 4..len + 8].copy_from_slice(&count.to_le_bytes());
        len += COUNTER_PAIR_LEN;
        if take_a {
            i += COUNTER_PAIR_LEN;
        }
        if take_b {
            j += COUNTER_PAIR_LEN;
        }
    }
    Some(len)
}

/// Outcome of merging a remote write into a cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Merge {
    /// Remote write is not newer and changed nothing.
    Stale,
    /// Remote write replaced or changed the value.
    Applied,
    /// Value changed but the version did not; the cell was restamped with the
    /// local clock so peers will fetch the merged value.
    Restamped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Error from a store operation.
pub struct StoreError {
    kind: StoreErrorKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Why a store operation failed.
pub enum StoreErrorKind {
    /// No free slot.
    Full,
    /// Value does not fit the slot width.
    TooLarge {
        /// Value length.
        got: usize,
        /// Slot width.
        max: usize,
    },
    /// Value was empty.
    Empty,
    /// Key is reserved for protocol use.
    KeyReserved,
    /// The value is not well-formed for its merge rule. A
    /// [`MergeOp::Counter`] value must be a canonical `(node, count)` list
    /// ([`counter_is_valid`]): a local write or increment that produces one,
    /// or that finds one already in the cell, fails rather than store it. (A
    /// remote record carrying one is simply ignored: [`Merge::Stale`].)
    Malformed,
    /// A [`MergeOp::Counter`] increment does not fit: the cell already lists
    /// as many contributors as its width holds and the node is not among
    /// them, or its count would pass `u32::MAX`. Nothing was written.
    CounterOverflow,
}

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.kind {
            StoreErrorKind::Full => f.write_str("store is full"),
            StoreErrorKind::TooLarge { got, max } => {
                write!(f, "value of {got} bytes exceeds {max}")
            }
            StoreErrorKind::Empty => f.write_str("value is empty"),
            StoreErrorKind::KeyReserved => f.write_str("key is reserved"),
            StoreErrorKind::Malformed => {
                f.write_str("value is not a well-formed encoding for its merge rule")
            }
            StoreErrorKind::CounterOverflow => {
                f.write_str("counter does not fit: contributor list full or count exceeds u32::MAX")
            }
        }
    }
}

/// Transmission sweeps an object gets before it is considered fully gossiped
/// and may be evicted.
pub const MAX_SWEEPS: u8 = 4;

/// Broadcasts a locally written cell gets before it is considered fully
/// gossiped. Cells merged from peers get one fewer, since the peer that sent
/// it is already gossiping it too.
///
/// This is a **cap**, not a target: a cell stops being re-broadcast as soon
/// as enough peers are known to hold it (see [`LatticeStore::next_due`] and
/// [`crate::peers`]), and only runs to the cap while delivery stays
/// unconfirmed — for instance on a link lossy enough that Index frames are
/// lost too.
pub const REDUNDANCY: u8 = 3;

/// One lattice cell.
#[derive(Clone, Copy, Debug)]
pub struct Cell<const B: usize> {
    /// Cell key.
    pub key: u64,
    /// Version stamp.
    pub hlc: Hlc,
    /// Merge rule this cell was last written with.
    pub op: MergeOp,
    /// Value bytes in use (`8` when [`indirect`](Self::indirect) is set).
    pub len: u8,
    /// When set, `value[..8]` is an object tag rather than inline bytes.
    pub indirect: bool,
    /// Value bytes (`len` of them are meaningful).
    pub value: [u8; B],
    /// Broadcasts since the last change (saturating).
    pub tx: u8,
}

impl<const B: usize> Cell<B> {
    /// The meaningful value bytes.
    pub fn value_bytes(&self) -> &[u8] {
        &self.value[..self.len as usize]
    }

    /// Object tag, if this cell's value is an object reference.
    pub fn tag(&self) -> Option<u64> {
        if self.indirect && self.len == 8 {
            Some(u64::from_le_bytes(self.value[..8].try_into().unwrap()))
        } else {
            None
        }
    }

    /// Hash of everything the cell holds: key, version, merge rule and value.
    /// Two cells with equal hashes are equal (up to a 64-bit collision).
    pub fn entry_hash(&self) -> u64 {
        let head = self.key
            ^ mix64(
                self.hlc.wall
                    ^ ((self.hlc.node as u64) << 32)
                    ^ ((self.op as u64) << 8)
                    ^ (u64::from(self.indirect) << 9)
                    ^ self.len as u64,
            );
        fold_bytes(head, &self.value[..self.len as usize])
    }
}

/// A stamp from `clock` that is strictly greater than `prev`, and that the
/// clock itself is advanced past so later local events stay ordered.
pub fn restamp_above(prev: Hlc, clock: &mut Hlc, phys_ms: u64) -> Hlc {
    let now = clock.now(phys_ms);
    let bumped = Hlc {
        wall: prev.wall.wrapping_add(1),
        node: clock.node,
    };
    let stamp = if bumped > now { bumped } else { now };
    clock.observe(stamp);
    stamp
}

/// Fold `bytes` into `seed`, eight bytes at a time (little-endian), then the
/// tail. The caller binds the length into `seed`, so no padding marker is
/// needed.
fn fold_bytes(mut seed: u64, bytes: &[u8]) -> u64 {
    let mut chunks = bytes.chunks_exact(8);
    for c in &mut chunks {
        seed = mix64(seed ^ u64::from_le_bytes(c.try_into().unwrap()));
    }
    let tail = chunks.remainder();
    if !tail.is_empty() {
        let mut last = [0u8; 8];
        last[..tail.len()].copy_from_slice(tail);
        seed = mix64(seed ^ u64::from_le_bytes(last) ^ 0x8000_0000_0000_0000);
    }
    seed
}

/// Has `every` generations passed since an entry was last advertised in
/// generation `last`? Entries never advertised (0) are always due.
fn gen_due(last: u8, gen: u8, every: u8) -> bool {
    last == 0 || every <= 1 || gen.wrapping_sub(last) >= every
}

/// Fixed-capacity table of lattice cells.
pub struct LatticeStore<const SLOTS: usize, const B: usize> {
    cells: [Cell<B>; SLOTS],
    used: [bool; SLOTS],
    /// Per slot, the peers known to hold that cell at its current version
    /// (bitmask over [`crate::peers::PeerTable`] slots). Kept beside the
    /// cells so `Cell` stays a plain value that can be copied around.
    acked: [AckMask; SLOTS],
    /// Per slot, the Index sweep generation in which the cell was last
    /// advertised by a change-triggered sweep (0 = not yet).
    ad_gen: [u8; SLOTS],
    count: usize,
    /// Round-robin cursor for the scheduler.
    cursor: usize,
}

impl<const SLOTS: usize, const B: usize> LatticeStore<SLOTS, B> {
    /// An empty store.
    pub fn new() -> Self {
        Self {
            cells: [const {
                Cell {
                    key: 0,
                    hlc: Hlc::ZERO,
                    op: MergeOp::LastWriterWins,
                    len: 0,
                    indirect: false,
                    value: [0; B],
                    tx: 0,
                }
            }; SLOTS],
            used: [false; SLOTS],
            acked: [0; SLOTS],
            ad_gen: [0; SLOTS],
            count: 0,
            cursor: 0,
        }
    }

    /// Number of cells.
    pub fn len(&self) -> usize {
        self.count
    }

    /// True if no cells.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Maximum number of cells.
    pub const fn capacity() -> usize {
        SLOTS
    }

    /// Mutable access to a cell's broadcast state (`tx`).
    pub fn get_mut(&mut self, key: u64) -> Option<&mut Cell<B>> {
        self.find(key).map(move |i| &mut self.cells[i])
    }

    /// The cell in slot `i`, if the slot is in use.
    pub fn at(&self, i: usize) -> Option<&Cell<B>> {
        (i < SLOTS && self.used[i]).then(|| &self.cells[i])
    }

    /// Does the store hold `key`?
    pub fn contains(&self, key: u64) -> bool {
        self.find(key).is_some()
    }

    /// Peers known to hold `key` at its current version, as a bitmask over
    /// peer slots. Zero for a key the store does not hold.
    pub fn acked(&self, key: u64) -> AckMask {
        self.find(key).map_or(0, |i| self.acked[i])
    }

    /// How many peers are known to hold `key` at its current version.
    pub fn acked_count(&self, key: u64) -> u32 {
        self.acked(key).count_ones()
    }

    /// Record that the peer in `slot` holds `key` at its current version.
    /// Returns true if that was new information.
    pub fn ack(&mut self, key: u64, slot: usize) -> bool {
        let Some(i) = self.find(key) else {
            return false;
        };
        let bit = ack_bit(slot);
        let fresh = self.acked[i] & bit == 0;
        self.acked[i] |= bit;
        fresh
    }

    /// Withdraw the acknowledgement of the peer in `slot` for `key`: the peer
    /// asked for the key, so it cannot hold the version we have.
    pub fn unack(&mut self, key: u64, slot: usize) {
        if let Some(i) = self.find(key) {
            self.acked[i] &= !ack_bit(slot);
        }
    }

    /// Forget every acknowledgement held by the peers in `slots` — peers
    /// that expired or whose slots were recycled.
    pub fn clear_acks(&mut self, slots: AckMask) {
        for a in &mut self.acked {
            *a &= !slots;
        }
    }

    /// Order-independent hash of every cell's full content. Two stores hash
    /// equal only if they hold the same keys at the same versions with the
    /// same values and merge rules.
    pub fn store_hash(&self) -> u64 {
        let mut sum = 0u64;
        for i in 0..SLOTS {
            if self.used[i] {
                sum = sum.wrapping_add(self.cells[i].entry_hash());
            }
        }
        mix64(sum ^ mix64(self.count as u64 ^ 0x5EED_0000_C5F1_0001))
    }

    /// Look up a cell.
    pub fn get(&self, key: u64) -> Option<&Cell<B>> {
        self.find(key).map(|i| &self.cells[i])
    }

    fn find(&self, key: u64) -> Option<usize> {
        (0..SLOTS).find(|&i| self.used[i] && self.cells[i].key == key)
    }

    fn free(&self) -> Option<usize> {
        (0..SLOTS).position(|i| !self.used[i])
    }

    /// Local write: stamps the value with this node's clock and merges it
    /// under `op` exactly as a remote write would be merged, so the writer's
    /// own view agrees with its peers' (an `Or` write joins the bits already
    /// held instead of discarding them).
    ///
    /// A [`MergeOp::Counter`] value must be a well-formed `(node, count)` list
    /// and must join with what the cell holds; otherwise the write fails with
    /// [`StoreErrorKind::Malformed`] or [`StoreErrorKind::CounterOverflow`]
    /// instead of being silently refused by the merge path.
    pub fn write(
        &mut self,
        key: u64,
        op: MergeOp,
        value: &[u8],
        clock: &mut Hlc,
        phys_ms: u64,
    ) -> Result<Hlc, StoreError> {
        if value.is_empty() {
            return Err(StoreError {
                kind: StoreErrorKind::Empty,
            });
        }
        if value.len() > B {
            return Err(StoreError {
                kind: StoreErrorKind::TooLarge {
                    got: value.len(),
                    max: B,
                },
            });
        }
        if op == MergeOp::Counter {
            self.check_counter(key, value)?;
        }
        let hlc = clock.now(phys_ms);
        if self.find(key).is_none() {
            self.put_new(key, hlc, op, value, false).ok_or(StoreError {
                kind: StoreErrorKind::Full,
            })?;
        } else {
            self.merge(key, hlc, op, value, false, clock, phys_ms);
        }
        // A local write is always worth gossiping in full.
        if let Some(i) = self.find(key) {
            self.cells[i].tx = 0;
        }
        Ok(hlc)
    }

    /// Local write of a cell whose value is an object reference.
    pub fn write_indirect(
        &mut self,
        key: u64,
        tag: Tag,
        clock: &mut Hlc,
        phys_ms: u64,
    ) -> Result<Hlc, StoreError> {
        let hlc = clock.now(phys_ms);
        self.put(key, hlc, MergeOp::LastWriterWins, &tag.to_bytes(), true)?;
        Ok(hlc)
    }

    /// Check that a local [`MergeOp::Counter`] write of `value` into `key` can
    /// actually be stored: `value` is well-formed, and so is the cell's
    /// current value when it is an inline one, and their join fits the cell.
    /// Runs before the clock is touched, so a refused write leaves no trace.
    fn check_counter(&self, key: u64, value: &[u8]) -> Result<(), StoreError> {
        let malformed = || StoreError {
            kind: StoreErrorKind::Malformed,
        };
        if !counter_is_valid(value) {
            return Err(malformed());
        }
        if let Some(c) = self.get(key) {
            if !c.indirect {
                let cur = c.value_bytes();
                if !counter_is_valid(cur) {
                    return Err(malformed());
                }
                let mut joined = [0u8; B];
                if counter_join(cur, value, &mut joined).is_none() {
                    return Err(StoreError {
                        kind: StoreErrorKind::CounterOverflow,
                    });
                }
            }
        }
        Ok(())
    }

    /// Add `by` to `node`'s contribution to the grow-only counter in `key`
    /// (a [`MergeOp::Counter`] cell) and return the counter's new value, the
    /// sum of every contributor's count.
    ///
    /// The node's own count is raised — or its pair inserted — in the list
    /// the cell already holds, and the result goes through the same merge
    /// path as every other write: counts contributed by other nodes are kept,
    /// and the stamp, restamp and acknowledgement rules apply unchanged. The
    /// counter needs no timestamp to converge, only that each node increments
    /// under its own id (normally `clock.node`); two nodes sharing one id
    /// would take each other's maximum and lose increments.
    ///
    /// Nothing is written, and the clock does not advance, when the increment
    /// is refused: [`StoreErrorKind::Empty`] for `by == 0`;
    /// [`StoreErrorKind::Malformed`] when the cell holds an object tag or a
    /// value that is not a well-formed counter; [`StoreErrorKind::CounterOverflow`]
    /// when the cell already lists [`counter_capacity`]`(B)` contributors and
    /// `node` is not one of them, or when the count would pass `u32::MAX`.
    /// A new key needs a free slot ([`StoreErrorKind::Full`]).
    pub fn increment(
        &mut self,
        key: u64,
        node: u32,
        by: u32,
        clock: &mut Hlc,
        phys_ms: u64,
    ) -> Result<u64, StoreError> {
        if by == 0 {
            return Err(StoreError {
                kind: StoreErrorKind::Empty,
            });
        }
        let mut value = [0u8; B];
        // The length of the new list: a new contributor adds one pair.
        let len = match self.get(key) {
            None => counter_increment(&[], node, by, &mut value).then_some(COUNTER_PAIR_LEN),
            Some(c) => {
                if c.indirect || !counter_is_valid(c.value_bytes()) {
                    return Err(StoreError {
                        kind: StoreErrorKind::Malformed,
                    });
                }
                let known = counter_get(c.value_bytes(), node).is_some();
                let grown = c.len as usize + if known { 0 } else { COUNTER_PAIR_LEN };
                counter_increment(c.value_bytes(), node, by, &mut value).then_some(grown)
            }
        };
        let Some(len) = len else {
            return Err(StoreError {
                kind: StoreErrorKind::CounterOverflow,
            });
        };
        let hlc = clock.now(phys_ms);
        if self.find(key).is_none() {
            self.put_new(key, hlc, MergeOp::Counter, &value[..len], false)
                .ok_or(StoreError {
                    kind: StoreErrorKind::Full,
                })?;
        } else {
            self.merge(
                key,
                hlc,
                MergeOp::Counter,
                &value[..len],
                false,
                clock,
                phys_ms,
            );
        }
        // A local write is always worth gossiping in full.
        if let Some(i) = self.find(key) {
            self.cells[i].tx = 0;
        }
        Ok(self.get(key).map_or(0, |c| counter_total(c.value_bytes())))
    }

    fn put(
        &mut self,
        key: u64,
        hlc: Hlc,
        op: MergeOp,
        value: &[u8],
        indirect: bool,
    ) -> Result<(), StoreError> {
        match self.find(key) {
            Some(i) => {
                let c = &mut self.cells[i];
                c.hlc = hlc;
                c.op = op;
                c.len = value.len() as u8;
                c.indirect = indirect;
                c.value = [0; B];
                c.value[..value.len()].copy_from_slice(value);
                c.tx = 0;
                // A new (version, value) pair: nobody has acknowledged it,
                // and it has not been advertised yet.
                self.acked[i] = 0;
                self.ad_gen[i] = 0;
            }
            None => {
                let Some(i) = self.free() else {
                    return Err(StoreError {
                        kind: StoreErrorKind::Full,
                    });
                };
                let c = &mut self.cells[i];
                c.key = key;
                c.hlc = hlc;
                c.op = op;
                c.len = value.len() as u8;
                c.indirect = indirect;
                c.value = [0; B];
                c.value[..value.len()].copy_from_slice(value);
                c.tx = 0;
                self.acked[i] = 0;
                self.ad_gen[i] = 0;
                self.used[i] = true;
                self.count += 1;
            }
        }
        Ok(())
    }

    /// Merge a remote write. `clock`/`phys_ms` are used only when a restamp is
    /// needed.
    ///
    /// A [`MergeOp::Counter`] record whose value is not a well-formed
    /// `(node, count)` list is refused like any other malformed frame:
    /// [`Merge::Stale`], with nothing changed. The same holds when the cell's
    /// own value is not well-formed or the two lists have more contributors
    /// between them than the cell can hold — a merge must never drop a count
    /// to make the result fit.
    #[allow(clippy::too_many_arguments)]
    pub fn merge(
        &mut self,
        key: u64,
        incoming: Hlc,
        op: MergeOp,
        value: &[u8],
        indirect: bool,
        clock: &mut Hlc,
        phys_ms: u64,
    ) -> Merge {
        if value.is_empty() || value.len() > B || (indirect && value.len() != 8) {
            return Merge::Stale;
        }
        if !indirect && op == MergeOp::Counter && !counter_is_valid(value) {
            return Merge::Stale;
        }
        let Some(i) = self.find(key) else {
            if self.put_new(key, incoming, op, value, indirect).is_some() {
                return Merge::Applied;
            }
            return Merge::Stale;
        };
        let cur_hlc = self.cells[i].hlc;
        let cur_val = self.cells[i].value;
        let cur_len = self.cells[i].len as usize;
        let cur_indirect = self.cells[i].indirect;
        // Compute the joined value.
        let (new_val, new_len, changed) = if indirect || cur_indirect {
            // Indirect cells are always last-writer-wins on the whole value.
            if incoming > cur_hlc || (incoming == cur_hlc && value > &cur_val[..cur_len]) {
                let mut v = [0u8; B];
                v[..value.len()].copy_from_slice(value);
                (v, value.len(), true)
            } else {
                (cur_val, cur_len, false)
            }
        } else {
            match op {
                MergeOp::LastWriterWins => {
                    if incoming > cur_hlc || (incoming == cur_hlc && value > &cur_val[..cur_len]) {
                        let mut v = [0u8; B];
                        v[..value.len()].copy_from_slice(value);
                        (v, value.len(), true)
                    } else {
                        (cur_val, cur_len, false)
                    }
                }
                MergeOp::Max => {
                    let cur = &cur_val[..cur_len];
                    let take = value > cur;
                    let (v, l) = if take {
                        (value, value.len())
                    } else {
                        (cur, cur_len)
                    };
                    let mut nv = [0u8; B];
                    nv[..l].copy_from_slice(v);
                    (nv, l, take)
                }
                MergeOp::Or => {
                    let l = cur_len.max(value.len());
                    let mut nv = [0u8; B];
                    nv[..l].copy_from_slice(&cur_val[..l]);
                    let mut changed = false;
                    for (d, s) in nv[..value.len()].iter_mut().zip(value) {
                        let before = *d;
                        *d |= s;
                        changed |= *d != before;
                    }
                    (nv, l, changed)
                }
                // Per-node maximum. The join is canonical like its inputs, so
                // "equals the sender's value" below is a byte comparison. A
                // list that is not well-formed, or a union that does not fit,
                // cannot be joined: refuse before anything is written.
                MergeOp::Counter => {
                    let mut nv = [0u8; B];
                    let Some(l) = counter_join(&cur_val[..cur_len], value, &mut nv) else {
                        return Merge::Stale;
                    };
                    (nv, l, l != cur_len || nv[..l] != cur_val[..cur_len])
                }
            }
        };
        // A stamp denotes exactly one value. Adopt the incoming stamp only if
        // that is precisely what we now hold; if our value differs from the
        // sender's, it is new to the world and needs a stamp of its own,
        // strictly above both stamps — even if the local clock is behind — so
        // no older duplicate can later look "newer" and undo the merge.
        let equals_incoming = new_len == value.len() && new_val[..new_len] == *value;
        let (final_hlc, outcome) = if incoming > cur_hlc {
            if equals_incoming {
                (
                    incoming,
                    if changed {
                        Merge::Applied
                    } else {
                        Merge::Stale
                    },
                )
            } else {
                (restamp_above(incoming, clock, phys_ms), Merge::Restamped)
            }
        } else if changed {
            (restamp_above(cur_hlc, clock, phys_ms), Merge::Restamped)
        } else {
            return Merge::Stale;
        };
        // A stamp denotes exactly one value: whenever it moves, the peer bits
        // recorded for the previous pair say nothing about the new one.
        if final_hlc != cur_hlc {
            self.acked[i] = 0;
            self.ad_gen[i] = 0;
        }
        let c = &mut self.cells[i];
        c.hlc = final_hlc;
        if !matches!(outcome, Merge::Stale) {
            c.op = if indirect {
                MergeOp::LastWriterWins
            } else {
                op
            };
            c.value = new_val;
            c.len = new_len as u8;
            c.indirect = indirect;
            // Relayed state gets one pass; Index/Want anti-entropy covers the rest.
            c.tx = REDUNDANCY - 1;
        }
        outcome
    }

    fn put_new(
        &mut self,
        key: u64,
        hlc: Hlc,
        op: MergeOp,
        value: &[u8],
        indirect: bool,
    ) -> Option<Hlc> {
        let i = self.free()?;
        let c = &mut self.cells[i];
        c.key = key;
        c.hlc = hlc;
        c.op = if indirect {
            MergeOp::LastWriterWins
        } else {
            op
        };
        c.len = value.len() as u8;
        c.indirect = indirect;
        c.value = [0; B];
        c.value[..value.len()].copy_from_slice(value);
        c.tx = REDUNDANCY - 1;
        self.acked[i] = 0;
        self.ad_gen[i] = 0;
        self.used[i] = true;
        self.count += 1;
        Some(hlc)
    }

    /// Iterate cells.
    pub fn iter(&self) -> impl Iterator<Item = &Cell<B>> {
        self.cells
            .iter()
            .zip(self.used.iter())
            .filter_map(|(c, &u)| u.then_some(c))
    }

    /// Should `key` be advertised in the current change-triggered Index
    /// sweep?
    ///
    /// Yes when it has never been advertised (a newly held cell must be
    /// announced once whatever its acknowledgements: that a peer holds it
    /// does not mean the peer knows *we* do). Otherwise yes while fewer than
    /// `goal` peers are known to hold it, but at most once every `every`
    /// sweeps — an advertisement whose acknowledgements are still in flight
    /// only repeats itself. Marks it advertised in generation `gen` when it
    /// answers yes.
    pub fn ad_due(&mut self, key: u64, goal: u32, gen: u8, every: u8) -> bool {
        let Some(i) = self.find(key) else {
            return false;
        };
        let last = self.ad_gen[i];
        let due = last == 0 || (self.acked[i].count_ones() < goal && gen_due(last, gen, every));
        if due {
            self.ad_gen[i] = gen;
        }
        due
    }

    /// Answer a repeat advertisement of `key` from a peer already credited
    /// with holding it: that peer is still waiting for holders to come
    /// forward, and may never have heard ours. Schedules `key` for the next
    /// sweep — unless we advertised it within the last `every - 1` sweeps, so
    /// two holders that keep hearing each other cannot keep each other
    /// talking. Returns true when an answer was scheduled.
    pub fn answer(&mut self, key: u64, gen: u8, every: u8) -> bool {
        let Some(i) = self.find(key) else {
            return false;
        };
        if self.ad_gen[i] == 0 || !gen_due(self.ad_gen[i], gen, every) {
            return false;
        }
        self.ad_gen[i] = 0;
        true
    }

    /// Advertise every cell in the next change-triggered sweep, whatever its
    /// acknowledgements (a peer we had not heard from knows nothing yet).
    pub fn readvertise_all(&mut self) {
        self.ad_gen = [0; SLOTS];
    }

    /// Hold `key` instead of re-broadcasting it: it counts as fully gossiped
    /// and is served only on request. Used for a cell whose writer is still
    /// in range and pushing it.
    pub fn hold(&mut self, key: u64) {
        if let Some(i) = self.find(key) {
            self.cells[i].tx = REDUNDANCY;
        }
    }

    /// Give every cell written by `writer` one more broadcast pass, up to the
    /// cap. Called when `writer` has gone silent: nobody else is pushing them.
    pub fn rearm_writer(&mut self, writer: u32) {
        for i in 0..SLOTS {
            if self.used[i] && self.cells[i].hlc.node == writer && self.cells[i].tx >= REDUNDANCY {
                self.cells[i].tx = REDUNDANCY - 1;
            }
        }
    }

    /// Reset the broadcast counters of the cells this node wrote itself (the
    /// feedback-mode counterpart of [`Self::mark_all_dirty`]: cells received
    /// from peers are pushed by their writers).
    pub fn mark_own_dirty(&mut self, writer: u32) {
        for i in 0..SLOTS {
            if self.used[i] && self.cells[i].hlc.node == writer {
                self.cells[i].tx = 0;
            }
        }
    }

    /// Is the cell `key` still worth broadcasting? A cell is due while it has
    /// been sent fewer than [`REDUNDANCY`] times since it last changed **and**
    /// fewer than `ack_goal` peers are known to hold it. `ack_goal` of
    /// `u32::MAX` is never reached, which leaves pure fixed redundancy.
    pub fn is_due(&self, key: u64, ack_goal: u32) -> bool {
        match self.find(key) {
            Some(i) => self.cells[i].tx < REDUNDANCY && self.acked[i].count_ones() < ack_goal,
            None => false,
        }
    }

    /// Next cell due for broadcast (fewest broadcasts since its last change,
    /// starting from the round-robin cursor). Marks it as broadcast.
    ///
    /// A cell is due while it has been sent fewer than [`REDUNDANCY`] times
    /// since it last changed **and** fewer than `ack_goal` peers are known to
    /// hold it ([`LatticeStore::ack`]). Pass `u32::MAX` to ignore
    /// acknowledgements and rely on the cap alone.
    pub fn next_due(&mut self, ack_goal: u32) -> Option<&Cell<B>> {
        if self.count == 0 {
            return None;
        }
        let mut best: Option<usize> = None;
        let mut best_tx = u8::MAX;
        for off in 0..SLOTS {
            let i = (self.cursor + off) % SLOTS;
            if !self.used[i] {
                continue;
            }
            let tx = self.cells[i].tx;
            if tx < REDUNDANCY && tx < best_tx && self.acked[i].count_ones() < ack_goal {
                best_tx = tx;
                best = Some(i);
                if tx == 0 {
                    break;
                }
            }
        }
        let i = best?;
        self.cursor = (i + 1) % SLOTS;
        self.cells[i].tx = self.cells[i].tx.saturating_add(1);
        Some(&self.cells[i])
    }

    /// Reset broadcast counters so every cell may be gossiped again soon.
    ///
    /// Acknowledgements are kept: a cell every known peer already holds is
    /// not re-sent just because the counters were reset, so a periodic
    /// refresh costs only what new peers have not yet received.
    pub fn mark_all_dirty(&mut self) {
        for c in &mut self.cells {
            c.tx = 0;
        }
    }

    /// Cells still due for broadcast under `ack_goal` (see [`Self::next_due`]).
    pub fn due_count(&self, ack_goal: u32) -> usize {
        (0..SLOTS)
            .filter(|&i| {
                self.used[i]
                    && self.cells[i].tx < REDUNDANCY
                    && self.acked[i].count_ones() < ack_goal
            })
            .count()
    }
}

impl<const SLOTS: usize, const B: usize> Default for LatticeStore<SLOTS, B> {
    fn default() -> Self {
        Self::new()
    }
}

/// A stored object and its fountain-sending state.
#[derive(Clone, Debug)]
pub struct Object<const MAX_LEN: usize> {
    /// Content tag (first 8 bytes of the body's SHA-256).
    pub tag: u64,
    /// Body length in bytes.
    pub len: u16,
    /// Body, zero-padded past `len`.
    pub body: [u8; MAX_LEN],
    /// Next droplet id to transmit.
    pub next_id: u32,
    /// Completed transmission sweeps without anyone asking for more.
    pub sweeps: u8,
    /// Insertion sequence number (older = smaller); drives eviction.
    pub seq: u32,
}

impl<const MAX_LEN: usize> Object<MAX_LEN> {
    /// The body bytes.
    pub fn body(&self) -> &[u8] {
        &self.body[..self.len as usize]
    }
}

/// Fixed-capacity store of content-addressed objects.
pub struct ObjectStore<const SLOTS: usize, const MAX_LEN: usize> {
    objs: [Object<MAX_LEN>; SLOTS],
    used: [bool; SLOTS],
    /// Per slot, the peers known to hold that object (bitmask over
    /// [`crate::peers::PeerTable`] slots).
    acked: [AckMask; SLOTS],
    /// Per slot, the Index sweep generation in which the object was last
    /// advertised by a change-triggered sweep (0 = not yet).
    ad_gen: [u8; SLOTS],
    count: usize,
    /// Monotonic insertion counter.
    seq: u32,
}

impl<const SLOTS: usize, const MAX_LEN: usize> ObjectStore<SLOTS, MAX_LEN> {
    /// An empty store.
    pub fn new() -> Self {
        Self {
            objs: [const {
                Object {
                    tag: 0,
                    len: 0,
                    body: [0; MAX_LEN],
                    next_id: 0,
                    sweeps: 0,
                    seq: 0,
                }
            }; SLOTS],
            seq: 0,
            used: [false; SLOTS],
            acked: [0; SLOTS],
            ad_gen: [0; SLOTS],
            count: 0,
        }
    }

    /// Peers known to hold the object `tag`, as a bitmask over peer slots.
    /// Zero for a tag the store does not hold.
    pub fn acked(&self, tag: u64) -> AckMask {
        self.find(tag).map_or(0, |i| self.acked[i])
    }

    /// How many peers are known to hold the object `tag`.
    pub fn acked_count(&self, tag: u64) -> u32 {
        self.acked(tag).count_ones()
    }

    /// Record that the peer in `slot` holds the object `tag`. Returns true if
    /// that was new information.
    pub fn ack(&mut self, tag: u64, slot: usize) -> bool {
        let Some(i) = self.find(tag) else {
            return false;
        };
        let bit = ack_bit(slot);
        let fresh = self.acked[i] & bit == 0;
        self.acked[i] |= bit;
        fresh
    }

    /// Withdraw the acknowledgement of the peer in `slot` for `tag`.
    pub fn unack(&mut self, tag: u64, slot: usize) {
        if let Some(i) = self.find(tag) {
            self.acked[i] &= !ack_bit(slot);
        }
    }

    /// Should the object `tag` be advertised in the current change-triggered
    /// Index sweep? See [`LatticeStore::ad_due`].
    pub fn ad_due(&mut self, tag: u64, goal: u32, gen: u8, every: u8) -> bool {
        let Some(i) = self.find(tag) else {
            return false;
        };
        let last = self.ad_gen[i];
        let due = last == 0 || (self.acked[i].count_ones() < goal && gen_due(last, gen, every));
        if due {
            self.ad_gen[i] = gen;
        }
        due
    }

    /// Answer a repeat advertisement of `tag`; see [`LatticeStore::answer`].
    pub fn answer(&mut self, tag: u64, gen: u8, every: u8) -> bool {
        let Some(i) = self.find(tag) else {
            return false;
        };
        if self.ad_gen[i] == 0 || !gen_due(self.ad_gen[i], gen, every) {
            return false;
        }
        self.ad_gen[i] = 0;
        true
    }

    /// Advertise every object in the next change-triggered sweep.
    pub fn readvertise_all(&mut self) {
        self.ad_gen = [0; SLOTS];
    }

    /// Forget every acknowledgement held by the peers in `slots` — peers
    /// that expired or whose slots were recycled.
    pub fn clear_acks(&mut self, slots: AckMask) {
        for a in &mut self.acked {
            *a &= !slots;
        }
    }

    /// Number of objects.
    pub fn len(&self) -> usize {
        self.count
    }

    /// True if no objects.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Maximum number of objects.
    pub const fn capacity() -> usize {
        SLOTS
    }

    /// Maximum object length in bytes.
    pub const fn max_len() -> usize {
        MAX_LEN
    }

    /// Order-independent hash of the stored tags. Tags are content hashes,
    /// so this covers the bodies too.
    pub fn store_hash(&self) -> u64 {
        let mut sum = 0u64;
        for i in 0..SLOTS {
            if self.used[i] {
                sum = sum.wrapping_add(mix64(self.objs[i].tag ^ 0x0BDA_5EED_0000_0001));
            }
        }
        mix64(sum ^ mix64(self.count as u64))
    }

    /// Is an object with this tag stored?
    pub fn contains(&self, tag: u64) -> bool {
        self.find(tag).is_some()
    }

    /// Body of an object, if stored.
    pub fn get(&self, tag: u64) -> Option<&[u8]> {
        self.find(tag).map(|i| self.objs[i].body())
    }

    /// Object record including send state.
    pub fn get_obj(&self, tag: u64) -> Option<&Object<MAX_LEN>> {
        self.find(tag).map(|i| &self.objs[i])
    }

    /// Iterate objects mutably.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Object<MAX_LEN>> {
        self.objs
            .iter_mut()
            .zip(self.used.iter())
            .filter_map(|(o, &u)| if u { Some(o) } else { None })
    }

    /// Mutable access to an object's send state.
    pub fn get_mut(&mut self, tag: u64) -> Option<&mut Object<MAX_LEN>> {
        self.find(tag).map(move |i| &mut self.objs[i])
    }

    fn find(&self, tag: u64) -> Option<usize> {
        (0..SLOTS).find(|&i| self.used[i] && self.objs[i].tag == tag)
    }

    /// Insert a verified body. Returns its tag. Duplicate inserts are no-ops.
    pub fn insert(&mut self, body: &[u8]) -> Result<Tag, StoreError> {
        if body.is_empty() {
            return Err(StoreError {
                kind: StoreErrorKind::Empty,
            });
        }
        if body.len() > MAX_LEN {
            return Err(StoreError {
                kind: StoreErrorKind::TooLarge {
                    got: body.len(),
                    max: MAX_LEN,
                },
            });
        }
        if body.len() > u16::MAX as usize {
            return Err(StoreError {
                kind: StoreErrorKind::TooLarge {
                    got: body.len(),
                    max: u16::MAX as usize,
                },
            });
        }
        let tag = Tag::of(body);
        if self.contains(tag.0) {
            return Ok(tag);
        }
        let Some(i) = (0..SLOTS).position(|i| !self.used[i]) else {
            return Err(StoreError {
                kind: StoreErrorKind::Full,
            });
        };
        let o = &mut self.objs[i];
        o.tag = tag.0;
        o.len = body.len() as u16;
        o.body = [0; MAX_LEN];
        o.body[..body.len()].copy_from_slice(body);
        o.next_id = 0;
        o.sweeps = 0;
        self.acked[i] = 0;
        self.ad_gen[i] = 0;
        self.seq = self.seq.wrapping_add(1);
        o.seq = self.seq;
        self.used[i] = true;
        self.count += 1;
        Ok(tag)
    }

    /// Evict the **oldest inserted** object that is not still being
    /// transmitted, and store `body` in its place. Falls back to the oldest
    /// overall if every object is mid-transmission. Returns the tag.
    pub fn insert_evicting(&mut self, body: &[u8]) -> Result<Tag, StoreError> {
        if body.is_empty() || body.len() > MAX_LEN {
            return Err(StoreError {
                kind: if body.is_empty() {
                    StoreErrorKind::Empty
                } else {
                    StoreErrorKind::TooLarge {
                        got: body.len(),
                        max: MAX_LEN,
                    }
                },
            });
        }
        let tag = Tag::of(body);
        if self.contains(tag.0) {
            return Ok(tag);
        }
        if self.count < SLOTS {
            return self.insert(body);
        }
        let idle = (0..SLOTS)
            .filter(|&i| self.objs[i].sweeps >= MAX_SWEEPS)
            .min_by_key(|&i| self.objs[i].seq);
        let victim = match idle {
            Some(v) => v,
            None => (0..SLOTS).min_by_key(|&i| self.objs[i].seq).unwrap(),
        };
        self.seq = self.seq.wrapping_add(1);
        let o = &mut self.objs[victim];
        o.tag = tag.0;
        o.len = body.len() as u16;
        o.body = [0; MAX_LEN];
        o.body[..body.len()].copy_from_slice(body);
        o.next_id = 0;
        o.sweeps = 0;
        // The slot's previous occupant is gone; its holders do not hold this.
        self.acked[victim] = 0;
        self.ad_gen[victim] = 0;
        o.seq = self.seq;
        Ok(tag)
    }

    /// Iterate objects.
    pub fn iter(&self) -> impl Iterator<Item = &Object<MAX_LEN>> {
        self.objs
            .iter()
            .zip(self.used.iter())
            .filter_map(|(o, &u)| u.then_some(o))
    }

    /// `(key, 0)` index entries for every stored object.
    pub fn index_entries(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.iter().map(|o| (o.tag, 0))
    }
}

impl<const SLOTS: usize, const MAX_LEN: usize> Default for ObjectStore<SLOTS, MAX_LEN> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    fn h(ms: u64, node: u32) -> Hlc {
        Hlc::from_parts(ms, 0, node)
    }

    #[test]
    fn lww_keeps_newest_and_breaks_ties_on_value() {
        let mut s: LatticeStore<4, 8> = LatticeStore::new();
        let mut c = Hlc::new(1);
        s.merge(
            1,
            h(10, 1),
            MergeOp::LastWriterWins,
            b"aaa",
            false,
            &mut c,
            0,
        );
        assert_eq!(
            s.merge(
                1,
                h(9, 2),
                MergeOp::LastWriterWins,
                b"zzz",
                false,
                &mut c,
                0
            ),
            Merge::Stale
        );
        assert_eq!(s.get(1).unwrap().value_bytes(), b"aaa");
        assert_eq!(
            s.merge(
                1,
                h(11, 2),
                MergeOp::LastWriterWins,
                b"bbb",
                false,
                &mut c,
                0
            ),
            Merge::Applied
        );
        assert_eq!(s.get(1).unwrap().value_bytes(), b"bbb");
        // Same stamp, different value: deterministic (greater bytes win).
        assert_eq!(
            s.merge(
                1,
                h(11, 2),
                MergeOp::LastWriterWins,
                b"ccc",
                false,
                &mut c,
                0
            ),
            Merge::Restamped
        );
        assert_eq!(s.get(1).unwrap().value_bytes(), b"ccc");
        assert_eq!(
            s.merge(
                1,
                h(11, 2),
                MergeOp::LastWriterWins,
                b"aaa",
                false,
                &mut c,
                0
            ),
            Merge::Stale
        );
    }

    #[test]
    fn max_and_or_are_order_independent_and_idempotent() {
        let mut s: LatticeStore<4, 8> = LatticeStore::new();
        let mut c = Hlc::new(7);
        s.merge(
            2,
            h(5, 1),
            MergeOp::Max,
            &5u64.to_be_bytes(),
            false,
            &mut c,
            0,
        );
        s.merge(
            2,
            h(4, 2),
            MergeOp::Max,
            &9u64.to_be_bytes(),
            false,
            &mut c,
            0,
        );
        assert_eq!(s.get(2).unwrap().value_bytes(), &9u64.to_be_bytes());
        assert_eq!(
            s.merge(
                2,
                h(4, 2),
                MergeOp::Max,
                &9u64.to_be_bytes(),
                false,
                &mut c,
                0
            ),
            Merge::Stale
        );
        // A newer stamp carrying a smaller value. The sender's stamp denotes 3
        // and ours holds 9, so we keep 9 under a stamp above it (and re-gossip)
        // rather than borrowing a stamp that means something else elsewhere.
        assert_eq!(
            s.merge(
                2,
                h(6, 3),
                MergeOp::Max,
                &3u64.to_be_bytes(),
                false,
                &mut c,
                0
            ),
            Merge::Restamped
        );
        assert!(s.get(2).unwrap().hlc > h(6, 3));
        assert_eq!(s.get(2).unwrap().value_bytes(), &9u64.to_be_bytes());

        s.merge(3, h(1, 1), MergeOp::Or, &[0b0000_0101], false, &mut c, 0);
        s.merge(3, h(1, 2), MergeOp::Or, &[0b0000_1010], false, &mut c, 0);
        assert_eq!(s.get(3).unwrap().value_bytes(), &[0b0000_1111]);
        assert_eq!(
            s.merge(3, h(1, 2), MergeOp::Or, &[0b0000_1010], false, &mut c, 0),
            Merge::Stale
        );
        // Bits we lack under a newer stamp from another node. Our joined value
        // is not what that stamp denotes at its writer, so it is restamped,
        // not adopted. (The old rule adopted the stamp here — see "One stamp,
        // one value" in the module docs.)
        assert_eq!(
            s.merge(3, h(1, 3), MergeOp::Or, &[0b0001_0000], false, &mut c, 100),
            Merge::Restamped
        );
        assert!(s.get(3).unwrap().hlc > h(1, 3));
        // Same-or-lower version but new bits -> restamp so peers refetch.
        assert_eq!(
            s.merge(3, h(1, 1), MergeOp::Or, &[0b0100_0000], false, &mut c, 100),
            Merge::Restamped
        );
        assert_eq!(s.get(3).unwrap().hlc.node, 7);
        assert!(
            s.get(3).unwrap().hlc > h(1, 3),
            "restamp must exceed the version it replaced"
        );
        assert_eq!(s.get(3).unwrap().value_bytes(), &[0b0101_1111]);
    }

    #[test]
    fn merge_is_commutative_under_random_orders() {
        let writes: [(u64, Hlc, MergeOp, [u8; 2]); 5] = [
            (9, h(10, 1), MergeOp::Or, [0b0000_0011, 0]),
            (9, h(11, 2), MergeOp::Or, [0b0000_1100, 0]),
            (9, h(9, 3), MergeOp::Or, [0b0000_0000, 0]),
            (9, h(12, 4), MergeOp::Or, [0b0000_0000, 0]),
            (9, h(12, 5), MergeOp::Or, [0b0010_0000, 0]),
        ];
        let mut results = std::collections::HashSet::new();
        let mut r = crate::rng::SplitMix64::new(1);
        for _ in 0..200 {
            let mut order: std::vec::Vec<usize> = (0..writes.len()).collect();
            // Fisher-Yates with duplicates injected
            for i in (1..order.len()).rev() {
                let j = r.next_below(i as u32 + 1) as usize;
                order.swap(i, j);
            }
            if r.next_below(2) == 0 {
                let k = r.next_below(order.len() as u32) as usize;
                order.push(order[k]);
            }
            let mut s: LatticeStore<4, 8> = LatticeStore::new();
            let mut c = Hlc::new(42);
            for &i in &order {
                let (k, hlc, op, v) = writes[i];
                s.merge(k, hlc, op, &v, false, &mut c, 500);
            }
            let cell = s.get(9).unwrap();
            // The *value* must be order-independent. The version may differ
            // (each restamp bumps the local clock) but must be monotonic.
            results.insert((cell.value, cell.len));
            assert!(cell.hlc >= h(12, 4));
        }
        assert_eq!(
            results.len(),
            1,
            "value must not depend on arrival order: {results:?}"
        );
        let (v, _) = *results.iter().next().unwrap();
        assert_eq!(v[0], 0b0010_1111);
    }

    #[test]
    fn indirect_cells_lww_on_tag_and_link_objects() {
        let mut s: LatticeStore<4, 8> = LatticeStore::new();
        let mut c = Hlc::new(3);
        let t1 = Tag::of(b"object one");
        let t2 = Tag::of(b"object two");
        assert_eq!(
            s.merge(
                4,
                h(5, 1),
                MergeOp::LastWriterWins,
                &t1.to_bytes(),
                true,
                &mut c,
                0
            ),
            Merge::Applied
        );
        assert_eq!(
            s.merge(4, h(6, 1), MergeOp::Or, &t2.to_bytes(), true, &mut c, 0),
            Merge::Applied
        );
        assert_eq!(s.get(4).unwrap().tag(), Some(t2.0));
        assert_eq!(
            s.merge(
                4,
                h(1, 1),
                MergeOp::LastWriterWins,
                &t1.to_bytes(),
                true,
                &mut c,
                0
            ),
            Merge::Stale
        );
        // Malformed indirect (wrong length) is ignored.
        assert_eq!(
            s.merge(
                5,
                h(9, 1),
                MergeOp::LastWriterWins,
                &[1, 2, 3],
                true,
                &mut c,
                0
            ),
            Merge::Stale
        );
        assert!(s.get(5).is_none());
    }

    #[test]
    fn local_write_stamps_clock_and_resets_tx() {
        let mut s: LatticeStore<4, 8> = LatticeStore::new();
        let mut c = Hlc::new(9);
        let a = s
            .write(1, MergeOp::LastWriterWins, b"first", &mut c, 1000)
            .unwrap();
        let b = s
            .write(1, MergeOp::LastWriterWins, b"second", &mut c, 1000)
            .unwrap();
        assert!(b > a);
        assert_eq!(s.get(1).unwrap().value_bytes(), b"second");
        assert!(s
            .write(1, MergeOp::LastWriterWins, b"", &mut c, 1000)
            .is_err());
        assert!(s
            .write(2, MergeOp::LastWriterWins, &[0u8; 9], &mut c, 1000)
            .is_err());
        let t = s.write_indirect(2, Tag(77), &mut c, 1000).unwrap();
        assert_eq!(s.get(2).unwrap().tag(), Some(77));
        assert!(t > b);
    }

    #[test]
    fn store_full_reports_error_without_overwriting() {
        let mut s: LatticeStore<2, 8> = LatticeStore::new();
        let mut c = Hlc::new(1);
        assert!(s.write(1, MergeOp::LastWriterWins, b"a", &mut c, 1).is_ok());
        assert!(s.write(2, MergeOp::LastWriterWins, b"b", &mut c, 1).is_ok());
        assert!(
            s.write(2, MergeOp::LastWriterWins, b"bb", &mut c, 1)
                .is_ok(),
            "updating existing key is fine"
        );
        assert_eq!(
            s.write(3, MergeOp::LastWriterWins, b"c", &mut c, 1)
                .unwrap_err()
                .kind,
            StoreErrorKind::Full
        );
        assert_eq!(
            s.merge(3, h(1, 1), MergeOp::LastWriterWins, b"c", false, &mut c, 1),
            Merge::Stale
        );
        assert_eq!(s.get(1).unwrap().value_bytes(), b"a");
    }

    #[test]
    fn restamp_never_lowers_a_version_even_with_a_slow_clock() {
        // Remote is a day ahead of us.
        let remote = Hlc::from_parts(86_400_000, 0, 2);
        let mut s: LatticeStore<2, 8> = LatticeStore::new();
        let mut slow = Hlc::new(1);
        s.merge(1, remote, MergeOp::Or, &[0b0001], false, &mut slow, 5);
        // Same version, extra bits, local clock far behind.
        assert_eq!(
            s.merge(1, remote, MergeOp::Or, &[0b0010], false, &mut slow, 5),
            Merge::Restamped
        );
        let stamped = s.get(1).unwrap().hlc;
        assert!(stamped > remote);
        assert_eq!(stamped.node, 1);
        // The old record replayed can no longer win.
        assert_eq!(
            s.merge(1, remote, MergeOp::Or, &[0b0001], false, &mut slow, 5),
            Merge::Stale
        );
        assert_eq!(s.get(1).unwrap().value_bytes(), &[0b0011]);
        // And the local clock was pulled forward past the restamp.
        assert!(slow.now(5) > stamped);
    }

    #[test]
    fn scheduler_rotates_and_respects_redundancy() {
        let mut s: LatticeStore<4, 8> = LatticeStore::new();
        let mut c = Hlc::new(1);
        for k in 1..=3u64 {
            s.write(k, MergeOp::LastWriterWins, &[k as u8], &mut c, k)
                .unwrap();
        }
        // `u32::MAX` = no acknowledgement is ever enough: fixed redundancy.
        let goal = u32::MAX;
        let mut seen = std::collections::BTreeMap::new();
        while let Some(cell) = s.next_due(goal) {
            *seen.entry(cell.key).or_insert(0) += 1;
        }
        assert_eq!(
            seen.into_iter().collect::<std::vec::Vec<_>>(),
            std::vec![(1, REDUNDANCY), (2, REDUNDANCY), (3, REDUNDANCY)]
        );
        assert_eq!(s.due_count(goal), 0);
        assert!(s.next_due(goal).is_none());
        s.mark_all_dirty();
        assert_eq!(s.due_count(goal), 3);
        // A merge resets only that cell's counter.
        s.next_due(goal);
        s.merge(2, h(1, 2), MergeOp::Or, &[0xFF], false, &mut c, 99);
        assert_eq!(
            s.get(2).unwrap().tx,
            REDUNDANCY - 1,
            "relayed writes get one pass"
        );
        assert_eq!(s.get(2).unwrap().value_bytes(), &[0xFF]);
    }

    #[test]
    fn acknowledgements_stop_gossip_before_the_cap() {
        let mut s: LatticeStore<4, 8> = LatticeStore::new();
        let mut c = Hlc::new(1);
        s.write(1, MergeOp::LastWriterWins, b"a", &mut c, 1)
            .unwrap();
        s.write(2, MergeOp::LastWriterWins, b"b", &mut c, 2)
            .unwrap();
        // Nobody known: a goal of 1 behaves like the cap (nothing is acked).
        assert_eq!(s.due_count(1), 2);
        assert_eq!(s.acked_count(1), 0);
        assert!(!s.ack(9, 0), "unknown key");
        assert!(s.ack(1, 0), "first ack is new information");
        assert!(!s.ack(1, 0), "repeated ack is not");
        assert!(s.ack(1, 1));
        assert_eq!(s.acked(1), 0b011);
        assert_eq!(s.acked_count(1), 2);
        assert_eq!(s.acked_count(2), 0);
        assert_eq!(
            s.due_count(2),
            1,
            "only key 2 is still short of two holders"
        );
        assert_eq!(s.due_count(3), 2, "a third holder would change that");
        assert!(s.is_due(2, 2) && !s.is_due(1, 2));
        assert!(!s.is_due(1, 1) && !s.is_due(9, 1));
        // Key 1 is not served while two holders suffice; key 2 runs to the cap.
        let mut served = std::collections::BTreeMap::new();
        while let Some(cell) = s.next_due(2) {
            *served.entry(cell.key).or_insert(0) += 1;
        }
        assert_eq!(
            served.into_iter().collect::<std::vec::Vec<_>>(),
            std::vec![(2, REDUNDANCY)]
        );
        assert_eq!(
            s.get(1).unwrap().tx,
            0,
            "a fully acknowledged cell is never broadcast"
        );
        assert_eq!(s.get(2).unwrap().tx, REDUNDANCY);
        // A rising goal makes key 1 due again — up to the cap, never past it.
        s.mark_all_dirty();
        assert!(s.is_due(1, 3));
        s.next_due(3);
        assert_eq!(s.get(1).unwrap().tx, 1);
        // A peer asking for the key cannot hold it.
        s.unack(1, 0);
        assert_eq!(s.acked(1), 0b010);
        s.unack(1, 7);
        assert_eq!(s.acked(1), 0b010);
    }

    #[test]
    fn acknowledgements_are_reset_when_the_value_or_version_changes() {
        let mut s: LatticeStore<4, 8> = LatticeStore::new();
        let mut c = Hlc::new(7);
        s.merge(1, h(10, 2), MergeOp::Or, &[0b0001], false, &mut c, 0);
        s.ack(1, 0);
        s.ack(1, 3);
        // Local write: new value and version.
        s.write(1, MergeOp::Or, &[0b0010], &mut c, 50).unwrap();
        assert_eq!(s.acked(1), 0, "a local write withdraws every ack");
        s.ack(1, 1);
        // Remote write under a newer stamp that joins new bits: restamped.
        assert_eq!(
            s.merge(1, h(60, 3), MergeOp::Or, &[0b0100], false, &mut c, 50),
            Merge::Restamped
        );
        assert_eq!(s.acked(1), 0, "a restamp withdraws every ack");
        s.ack(1, 2);
        // Same value arriving under a newer stamp: the value does not change
        // but the version does, and the acks belong to the old version.
        let newer = Hlc {
            wall: s.get(1).unwrap().hlc.wall + 5,
            node: 4,
        };
        assert_eq!(
            s.merge(1, newer, MergeOp::Or, &[0b0111], false, &mut c, 50),
            Merge::Stale
        );
        assert_eq!(s.get(1).unwrap().hlc, newer);
        assert_eq!(s.acked(1), 0);
        // A stale duplicate changes nothing, acks included.
        s.ack(1, 0);
        assert_eq!(
            s.merge(1, h(1, 9), MergeOp::Or, &[0b0001], false, &mut c, 50),
            Merge::Stale
        );
        assert_eq!(s.acked(1), 1);
        // An indirect write goes through `put` and resets too.
        s.write_indirect(2, Tag(77), &mut c, 60).unwrap();
        s.ack(2, 0);
        s.write_indirect(2, Tag(77), &mut c, 61).unwrap();
        assert_eq!(s.acked(2), 0);
    }

    #[test]
    fn expiring_or_recycling_a_peer_slot_clears_its_acks() {
        let mut s: LatticeStore<4, 8> = LatticeStore::new();
        let mut c = Hlc::new(1);
        for k in 1..=3u64 {
            s.write(k, MergeOp::LastWriterWins, b"x", &mut c, k)
                .unwrap();
            s.ack(k, 0);
        }
        s.ack(2, 1);
        s.ack(3, 2);
        s.clear_acks(0b101); // slots 0 and 2 left the fleet
        assert_eq!((s.acked(1), s.acked(2), s.acked(3)), (0, 0b10, 0));
        s.clear_acks(0b10);
        assert_eq!((s.acked(1), s.acked(2), s.acked(3)), (0, 0, 0));
        assert_eq!(
            s.due_count(1),
            3,
            "with no holder left, everything is due again"
        );
    }

    #[test]
    fn store_hash_is_order_independent_and_changes_on_update() {
        let mut a: LatticeStore<4, 8> = LatticeStore::new();
        let mut b: LatticeStore<4, 8> = LatticeStore::new();
        let mut c = Hlc::new(1);
        a.merge(1, h(5, 1), MergeOp::LastWriterWins, b"x", false, &mut c, 0);
        a.merge(2, h(6, 1), MergeOp::LastWriterWins, b"y", false, &mut c, 0);
        b.merge(2, h(6, 1), MergeOp::LastWriterWins, b"y", false, &mut c, 0);
        b.merge(1, h(5, 1), MergeOp::LastWriterWins, b"x", false, &mut c, 0);
        assert_eq!(a.store_hash(), b.store_hash());
        a.merge(1, h(7, 1), MergeOp::LastWriterWins, b"x", false, &mut c, 0);
        assert_ne!(a.store_hash(), b.store_hash());
        b.merge(1, h(7, 1), MergeOp::LastWriterWins, b"x", false, &mut c, 0);
        assert_eq!(a.store_hash(), b.store_hash());
    }

    #[test]
    fn object_store_insert_lookup_evict() {
        let mut s: ObjectStore<2, 64> = ObjectStore::new();
        let t1 = s.insert(b"hello world").unwrap();
        assert_eq!(
            s.insert(b"hello world").unwrap(),
            t1,
            "duplicate insert is idempotent"
        );
        assert_eq!(s.len(), 1);
        assert_eq!(s.get(t1.0).unwrap(), b"hello world");
        let t2 = s.insert(b"second").unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s.insert(b"third").unwrap_err().kind, StoreErrorKind::Full);
        // Evicting insert replaces the oldest inserted object.
        let t3 = s.insert_evicting(b"third").unwrap();
        assert!(!s.contains(t1.0), "oldest object evicted first");
        assert!(s.contains(t2.0) && s.contains(t3.0));
        assert!(s.insert(b"").is_err());
        assert!(s.insert(&[7u8; 65]).is_err());
        let tags: std::vec::Vec<u64> = s
            .index_entries()
            .map(|(k, v)| {
                assert_eq!(v, 0);
                k
            })
            .collect();
        assert_eq!(tags.len(), 2);
    }

    #[test]
    fn index_advertisements_are_gated_by_acks_and_sweep_generation() {
        let mut s: LatticeStore<4, 8> = LatticeStore::new();
        let mut c = Hlc::new(1);
        s.write(1, MergeOp::LastWriterWins, b"a", &mut c, 1)
            .unwrap();
        s.write(2, MergeOp::LastWriterWins, b"b", &mut c, 1)
            .unwrap();
        // Never advertised: due in generation 1; advertising marks generation 1.
        assert!(s.ad_due(1, 2, 1, 3));
        assert!(s.ad_due(2, 2, 1, 3));
        // Generations 2 and 3 are too soon for either; a newer generation
        // re-advertises both.
        assert!(!s.ad_due(1, 2, 2, 3));
        assert!(!s.ad_due(1, 2, 3, 3));
        assert!(s.ad_due(1, 2, 4, 3));
        assert!(!s.ad_due(2, 2, 3, 3) && s.ad_due(2, 2, 4, 3));
        // An entry enough peers hold is never advertised, whatever its generation.
        s.ack(1, 0);
        s.ack(1, 3);
        assert!(!s.ad_due(1, 2, 50, 3));
        assert!(s.ad_due(1, 3, 50, 3));
        // A stranger arrives: everything is advertised again at once.
        s.ad_due(1, 3, 50, 3);
        s.readvertise_all();
        assert!(s.ad_due(1, 3, 51, 3));
        assert!(s.ad_due(2, 2, 51, 3));
        // `every <= 1` disables pacing; an unknown key is never due.
        assert!(s.ad_due(1, 3, 52, 1));
        assert!(!s.ad_due(9, 2, 60, 1));
        // A newly held entry is announced once whatever its acknowledgements.
        let mut fresh: LatticeStore<2, 8> = LatticeStore::new();
        let mut c2 = Hlc::new(5);
        fresh.merge(7, h(1, 1), MergeOp::LastWriterWins, b"x", false, &mut c2, 0);
        fresh.ack(7, 0);
        fresh.ack(7, 1);
        assert!(fresh.ad_due(7, 1, 1, 3), "first announcement ignores acks");
        assert!(!fresh.ad_due(7, 1, 4, 3), "then the acks quiet it");
        // ...until a peer that already credited it advertises it again.
        assert!(
            fresh.answer(7, 5, 3),
            "answer: our last word was two sweeps ago"
        );
        assert!(fresh.ad_due(7, 1, 5, 3));
        assert!(
            !fresh.answer(7, 6, 3),
            "but not again within three sweeps of our own advertisement"
        );
        assert!(!fresh.answer(9, 9, 3));
        assert!(fresh.answer(7, 8, 3), "three sweeps later, yes");
        assert!(!fresh.answer(7, 8, 3), "only once per answer");
        // The counter wraps without ever stalling an entry.
        let mut g = 250u8;
        s.ad_due(2, 2, g, 3);
        for _ in 0..3 {
            g = g.wrapping_add(1).max(1);
        }
        assert!(
            s.ad_due(2, 2, g, 3),
            "three sweeps later, across the u8 wrap"
        );
    }

    #[test]
    fn held_cells_are_rearmed_only_when_their_writer_falls_silent() {
        let mut s: LatticeStore<4, 8> = LatticeStore::new();
        let mut c = Hlc::new(1);
        // Two cells written by node 7, one by us.
        s.merge(1, h(10, 7), MergeOp::LastWriterWins, b"x", false, &mut c, 0);
        s.merge(2, h(11, 7), MergeOp::Or, &[1], false, &mut c, 0);
        s.write(3, MergeOp::LastWriterWins, b"me", &mut c, 1)
            .unwrap();
        assert_eq!(s.get(1).unwrap().tx, REDUNDANCY - 1);
        s.hold(1);
        s.hold(9);
        assert_eq!(s.get(1).unwrap().tx, REDUNDANCY, "held: no re-broadcast");
        assert!(!s.is_due(1, 1));
        assert!(
            s.is_due(2, 1),
            "the other cell from the same writer is untouched"
        );
        // Our own refresh re-arms our own writes only.
        while s.next_due(u32::MAX).is_some() {}
        assert!((1..=3).all(|k| !s.is_due(k, u32::MAX)));
        s.mark_own_dirty(1);
        assert!(s.is_due(3, u32::MAX) && !s.is_due(1, u32::MAX) && !s.is_due(2, u32::MAX));
        while s.next_due(u32::MAX).is_some() {}
        // Node 7 goes silent: its cells get exactly one more pass.
        s.rearm_writer(7);
        assert_eq!(s.get(1).unwrap().tx, REDUNDANCY - 1);
        assert_eq!(s.get(2).unwrap().tx, REDUNDANCY - 1);
        assert!(s.is_due(1, 1) && s.is_due(2, 1));
        s.next_due(1);
        s.next_due(1);
        assert!(!s.is_due(1, 1) && !s.is_due(2, 1), "one pass, not a loop");
        // A writer we hold nothing from changes nothing.
        s.rearm_writer(9);
        assert!(!s.is_due(1, 1) && !s.is_due(2, 1));
    }

    #[test]
    fn object_acknowledgements_follow_the_slot_not_the_tag() {
        let mut s = ObjectStore::<2, 64>::new();
        let t1 = s.insert(b"one").unwrap();
        let t2 = s.insert(b"two").unwrap();
        assert!(s.ack(t1.0, 0));
        assert!(s.ack(t1.0, 1));
        assert!(s.ack(t2.0, 1));
        assert_eq!((s.acked_count(t1.0), s.acked_count(t2.0)), (2, 1));
        assert!(
            !s.ack(0xDEAD, 0),
            "an object we do not hold cannot be acked"
        );
        s.unack(t1.0, 0);
        assert_eq!(s.acked(t1.0), 0b10);
        s.clear_acks(0b10);
        assert_eq!((s.acked(t1.0), s.acked(t2.0)), (0, 0));
        // Re-inserting the same body is a no-op and keeps its acks...
        s.ack(t2.0, 4);
        s.insert(b"two").unwrap();
        assert_eq!(s.acked(t2.0), 0b1_0000);
        // ...but an evicting insert hands the slot to a new object, whose
        // holders are nobody.
        let t3 = s.insert_evicting(b"three").unwrap();
        assert!(!s.contains(t1.0));
        assert_eq!(
            s.acked(t3.0),
            0,
            "the evicted object's holders do not hold the new one"
        );
        assert_eq!(s.acked(t2.0), 0b1_0000);
    }

    #[test]
    fn a_stamp_never_denotes_two_values() {
        // The scenario from examples/two_nodes.rs: two nodes write disjoint
        // flags to one key. Before the fix, whichever record arrived second
        // adopted the sender's stamp for a joined value the sender never held,
        // so both nodes showed the same (key, version) in their Index and the
        // same store hash — with different values.
        let mut a = LatticeStore::<4, 8>::new();
        let mut b = LatticeStore::<4, 8>::new();
        let (mut ca, mut cb) = (Hlc::new(1), Hlc::new(2));
        let sa = a.write(1, MergeOp::Or, &[0b0001], &mut ca, 10).unwrap();
        let sb = b.write(1, MergeOp::Or, &[0b0110], &mut cb, 11).unwrap();
        assert!(sb > sa);

        // b's original record reaches a.
        assert_eq!(
            a.merge(1, sb, MergeOp::Or, &[0b0110], false, &mut ca, 20),
            Merge::Restamped
        );
        assert_eq!(a.get(1).unwrap().value_bytes(), &[0b0111]);
        assert!(
            a.get(1).unwrap().hlc > sb,
            "a must not hold b's stamp for a value b never wrote"
        );

        // a's original record reaches b, before b hears a's restamp.
        assert_eq!(
            b.merge(1, sa, MergeOp::Or, &[0b0001], false, &mut cb, 21),
            Merge::Restamped
        );
        assert_eq!(b.get(1).unwrap().value_bytes(), &[0b0111]);
        assert!(b.get(1).unwrap().hlc > sb);

        // The hashes differ until the restamped records have crossed.
        assert_ne!(a.store_hash(), b.store_hash());
        let (ra, rb) = (a.get(1).unwrap().hlc, b.get(1).unwrap().hlc);
        a.merge(1, rb, MergeOp::Or, &[0b0111], false, &mut ca, 22);
        b.merge(1, ra, MergeOp::Or, &[0b0111], false, &mut cb, 23);
        // One (stamp, value) pair on both sides: the higher stamp, same value.
        assert_eq!(a.get(1).unwrap().hlc, b.get(1).unwrap().hlc);
        assert_eq!(a.get(1).unwrap().value_bytes(), &[0b0111]);
        assert_eq!(a.store_hash(), b.store_hash());
    }

    #[test]
    fn max_does_not_borrow_a_newer_stamp_for_a_larger_local_value() {
        let mut s = LatticeStore::<4, 8>::new();
        let mut c = Hlc::new(7);
        s.merge(
            2,
            h(5, 1),
            MergeOp::Max,
            &9u64.to_be_bytes(),
            false,
            &mut c,
            0,
        );
        // Newer stamp, smaller value: keep 9 under a stamp of our own.
        assert_eq!(
            s.merge(
                2,
                h(9, 2),
                MergeOp::Max,
                &3u64.to_be_bytes(),
                false,
                &mut c,
                0
            ),
            Merge::Restamped
        );
        assert_eq!(s.get(2).unwrap().value_bytes(), &9u64.to_be_bytes());
        assert!(s.get(2).unwrap().hlc > h(9, 2));

        // Same value at a newer stamp: exactly the sender's cell; adopt it.
        let cur = s.get(2).unwrap().hlc;
        let newer = Hlc {
            wall: cur.wall + 10,
            node: 3,
        };
        assert_eq!(
            s.merge(
                2,
                newer,
                MergeOp::Max,
                &9u64.to_be_bytes(),
                false,
                &mut c,
                0
            ),
            Merge::Stale
        );
        assert_eq!(s.get(2).unwrap().hlc, newer);

        // Newer stamp, smaller value, again: restamp above it and re-gossip.
        let smaller = Hlc {
            wall: newer.wall + 1,
            node: 4,
        };
        assert_eq!(
            s.merge(
                2,
                smaller,
                MergeOp::Max,
                &3u64.to_be_bytes(),
                false,
                &mut c,
                0
            ),
            Merge::Restamped
        );
        assert!(s.get(2).unwrap().hlc > smaller);
        assert_eq!(s.get(2).unwrap().value_bytes(), &9u64.to_be_bytes());
    }

    #[test]
    fn store_hash_covers_values_not_just_versions() {
        let mut a = LatticeStore::<4, 8>::new();
        let mut b = LatticeStore::<4, 8>::new();
        // Same node, same clock, same key: identical stamps, different values.
        let (mut ca, mut cb) = (Hlc::new(9), Hlc::new(9));
        let ha = a
            .write(1, MergeOp::LastWriterWins, b"one", &mut ca, 5)
            .unwrap();
        let hb = b
            .write(1, MergeOp::LastWriterWins, b"two", &mut cb, 5)
            .unwrap();
        assert_eq!(ha, hb);
        assert_ne!(
            a.store_hash(),
            b.store_hash(),
            "equal versions with different values must hash differently"
        );

        // The merge rule and the value length are part of the hash too.
        let mut c = LatticeStore::<4, 8>::new();
        c.write(1, MergeOp::Or, b"one", &mut Hlc::new(9), 5)
            .unwrap();
        assert_ne!(
            a.store_hash(),
            c.store_hash(),
            "merge rule must affect the hash"
        );
        let mut d = LatticeStore::<4, 8>::new();
        d.write(1, MergeOp::LastWriterWins, b"onex", &mut Hlc::new(9), 5)
            .unwrap();
        assert_ne!(
            a.store_hash(),
            d.store_hash(),
            "length must affect the hash"
        );
        let mut e = LatticeStore::<4, 8>::new();
        e.write(1, MergeOp::LastWriterWins, b"one", &mut Hlc::new(10), 5)
            .unwrap();
        assert_ne!(a.store_hash(), e.store_hash(), "node must affect the hash");

        // Identical content inserted in different orders hashes the same.
        let (mut x, mut y) = (LatticeStore::<8, 8>::new(), LatticeStore::<8, 8>::new());
        let (mut cx, mut cy) = (Hlc::new(1), Hlc::new(1));
        x.merge(1, h(1, 4), MergeOp::Or, &[1], false, &mut cx, 0);
        x.merge(2, h(2, 4), MergeOp::Max, &[7], false, &mut cx, 0);
        x.merge(3, h(3, 4), MergeOp::LastWriterWins, &[3], false, &mut cx, 0);
        y.merge(3, h(3, 4), MergeOp::LastWriterWins, &[3], false, &mut cy, 0);
        y.merge(2, h(2, 4), MergeOp::Max, &[7], false, &mut cy, 0);
        y.merge(1, h(1, 4), MergeOp::Or, &[1], false, &mut cy, 0);
        assert_eq!(x.store_hash(), y.store_hash());
    }

    // -----------------------------------------------------------------------
    // Counters
    // -----------------------------------------------------------------------

    /// Encode a canonical fixture. Panics on a fixture that is not canonical
    /// (an empty list is the zero counter, and is canonical).
    fn enc(pairs: &[(u32, u32)]) -> std::vec::Vec<u8> {
        let mut out = [0u8; 256];
        let n = counter_encode(pairs, &mut out);
        assert!(
            n > 0 || pairs.is_empty(),
            "fixture {pairs:?} is not canonical"
        );
        out[..n].to_vec()
    }

    /// Write pairs in the wire layout without any validation, to build the
    /// malformed values the encoder itself refuses to produce.
    fn raw(pairs: &[(u32, u32)]) -> std::vec::Vec<u8> {
        let mut out = std::vec::Vec::new();
        for &(node, count) in pairs {
            out.extend_from_slice(&node.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
        }
        out
    }

    fn counter_outcome(
        s: &mut LatticeStore<4, 64>,
        key: u64,
        incoming: Hlc,
        value: &[u8],
        clock: &mut Hlc,
        phys_ms: u64,
    ) -> Merge {
        s.merge(
            key,
            incoming,
            MergeOp::Counter,
            value,
            false,
            clock,
            phys_ms,
        )
    }

    /// Everything about a cell that a refused merge must leave alone.
    #[derive(Debug, PartialEq, Eq)]
    struct Snapshot {
        hlc: Hlc,
        value: [u8; 64],
        len: u8,
        tx: u8,
        acked: crate::peers::AckMask,
    }

    fn snap(s: &LatticeStore<4, 64>, key: u64) -> Option<Snapshot> {
        let c = s.get(key)?;
        Some(Snapshot {
            hlc: c.hlc,
            value: c.value,
            len: c.len,
            tx: c.tx,
            acked: s.acked(key),
        })
    }

    #[test]
    fn counter_helpers_encode_decode_and_validate() {
        assert_eq!(COUNTER_PAIR_LEN, 8);
        assert_eq!(
            (
                counter_capacity(0),
                counter_capacity(63),
                counter_capacity(64),
                counter_capacity(128)
            ),
            (0, 7, 8, 16)
        );
        // Wire layout: node then count, each little-endian, pairs in order.
        let bytes = enc(&[(1, 5), (0x0102_0304, 0x0A0B_0C0D)]);
        assert_eq!(bytes.len(), 16);
        assert_eq!(bytes[0..8], [1, 0, 0, 0, 5, 0, 0, 0]);
        assert_eq!(bytes[8..16], [4, 3, 2, 1, 13, 12, 11, 10]);
        assert!(counter_is_valid(&bytes));
        assert_eq!(counter_total(&bytes), 5 + 0x0A0B_0C0D);
        assert_eq!(counter_get(&bytes, 1), Some(5));
        assert_eq!(counter_get(&bytes, 0x0102_0304), Some(0x0A0B_0C0D));
        assert_eq!(counter_get(&bytes, 2), None);
        // The zero counter is the empty list.
        assert_eq!(enc(&[]), std::vec::Vec::<u8>::new());
        assert!(counter_is_valid(&[]));
        assert_eq!(counter_total(&[]), 0);
        assert_eq!(counter_get(&[], 1), None);
        // Every node id, including both extremes, sorts and round-trips.
        let wide = enc(&[(0, u32::MAX), (u32::MAX, 1)]);
        assert_eq!(counter_total(&wide), u32::MAX as u64 + 1);
        assert_eq!(
            (counter_get(&wide, 0), counter_get(&wide, u32::MAX)),
            (Some(u32::MAX), Some(1))
        );
        // The encoder takes a canonical list or nothing at all...
        for bad in [
            std::vec::Vec::from([(2, 1), (1, 1)]),
            std::vec::Vec::from([(1, 1), (1, 2)]),
            std::vec::Vec::from([(1, 0)]),
        ] {
            let mut out = [0xA5u8; 64];
            assert_eq!(
                counter_encode(&bad, &mut out),
                0,
                "{bad:?} is not canonical"
            );
            assert_eq!(out, [0xA5; 64], "nothing is written for a refused list");
        }
        // ...and so does a buffer that is too small.
        let mut small = [0u8; 12];
        assert_eq!(counter_encode(&[(1, 1), (2, 1)], &mut small), 0);
        assert_eq!(counter_encode(&[(1, 1)], &mut small), 8);
        // A malformed value has no total and no contributors.
        assert_eq!(counter_total(&[1, 0, 0, 0, 0, 0, 0, 0]), 0);
        assert_eq!(counter_get(&[1, 0, 0, 0, 1], 1), None);
    }

    #[test]
    fn counter_increment_helper_bumps_or_inserts_in_order() {
        let mut out = [0u8; 64];
        // A fresh counter gains its first pair...
        assert!(counter_increment(&[], 7, 3, &mut out));
        assert_eq!(&out[..8], enc(&[(7, 3)]).as_slice());
        // ...an existing pair is raised in place...
        let cur = enc(&[(1, 5), (3, 2)]);
        assert!(counter_increment(&cur, 3, 4, &mut out));
        assert_eq!(&out[..16], enc(&[(1, 5), (3, 6)]).as_slice());
        // ...and a new one is inserted in sorted position, shifting the rest.
        assert!(counter_increment(&cur, 2, 1, &mut out));
        assert_eq!(&out[..24], enc(&[(1, 5), (2, 1), (3, 2)]).as_slice());
        assert!(counter_increment(&cur, 0, 1, &mut out));
        assert_eq!(&out[..24], enc(&[(0, 1), (1, 5), (3, 2)]).as_slice());
        assert!(counter_increment(&cur, u32::MAX, 1, &mut out));
        assert_eq!(&out[..24], enc(&[(1, 5), (3, 2), (u32::MAX, 1)]).as_slice());
        // Refused, writing nothing: a zero increment, a malformed value, a
        // count past u32::MAX, and a pair that does not fit.
        let full = enc(&[(1, u32::MAX)]);
        let mut out = [0xA5u8; 24];
        for refused in [
            counter_increment(&cur, 1, 0, &mut out),
            counter_increment(&cur, 9, 0, &mut out),
            counter_increment(&[1, 0, 0, 0, 1], 1, 1, &mut out),
            counter_increment(&full, 1, 1, &mut out),
            counter_increment(&[1, 0, 0, 0, 0, 0, 0, 0], 1, 1, &mut out),
        ] {
            assert!(!refused);
            assert_eq!(out, [0xA5; 24]);
        }
        let mut narrow = [0u8; 16];
        assert!(
            !counter_increment(&cur, 2, 1, &mut narrow),
            "the shifted list needs 24 bytes"
        );
        assert_eq!(narrow, [0; 16], "a partial write is never left behind");
        assert!(
            counter_increment(&cur, 1, 1, &mut narrow),
            "a bump in place fits"
        );
        assert_eq!(&narrow[..16], enc(&[(1, 6), (3, 2)]).as_slice());
    }

    #[test]
    fn counter_merge_is_commutative_associative_and_idempotent() {
        // A reference join: each node's highest count.
        let mut expected: std::collections::BTreeMap<u32, u32> = std::collections::BTreeMap::new();
        let writes: std::vec::Vec<(Hlc, std::vec::Vec<u8>)> = (0..7)
            .map(|i| {
                let mut r = crate::rng::SplitMix64::new(100 + i);
                let mut pairs: std::vec::Vec<(u32, u32)> = std::vec::Vec::new();
                for node in 1..=6u32 {
                    if r.next_below(3) > 0 {
                        let count = 1 + r.next_below(1000);
                        pairs.push((node, count));
                        expected
                            .entry(node)
                            .and_modify(|m| *m = (*m).max(count))
                            .or_insert(count);
                    }
                }
                // Overlapping node ids, deliberately out of order, across stamps.
                (
                    h(10 + r.next_below(50) as u64, 1 + r.next_below(4)),
                    enc(&pairs),
                )
            })
            .collect();
        let expected = enc(&expected.into_iter().collect::<std::vec::Vec<_>>());
        let expected_total: u64 = counter_total(&expected);

        let mut results = std::collections::HashSet::new();
        let mut r = crate::rng::SplitMix64::new(1);
        for _ in 0..300 {
            let mut order: std::vec::Vec<usize> = (0..writes.len()).collect();
            for i in (1..order.len()).rev() {
                let j = r.next_below(i as u32 + 1) as usize;
                order.swap(i, j);
            }
            // Frames arrive duplicated on a real link.
            for _ in 0..r.next_below(4) {
                let k = r.next_below(order.len() as u32) as usize;
                order.push(order[k]);
            }
            let mut s: LatticeStore<4, 64> = LatticeStore::new();
            let mut c = Hlc::new(42);
            for &i in &order {
                let (hlc, v) = &writes[i];
                counter_outcome(&mut s, 7, *hlc, v, &mut c, 500);
            }
            let cell = s.get(7).unwrap();
            assert_eq!(cell.op, MergeOp::Counter);
            assert_eq!(
                cell.value_bytes(),
                expected.as_slice(),
                "value must not depend on arrival order"
            );
            assert_eq!(counter_total(cell.value_bytes()), expected_total);
            results.insert((cell.value, cell.len));
            assert!(cell.hlc >= writes.iter().map(|(h, _)| *h).max().unwrap());
            // Replaying every record, in another random order, changes nothing:
            // the join is idempotent and no stamp can any longer look newer.
            let before = snap(&s, 7);
            let mut again: std::vec::Vec<usize> = (0..writes.len()).collect();
            for i in (1..again.len()).rev() {
                let j = r.next_below(i as u32 + 1) as usize;
                again.swap(i, j);
            }
            for &i in &again {
                let (hlc, v) = &writes[i];
                assert_eq!(
                    counter_outcome(&mut s, 7, *hlc, v, &mut c, 500),
                    Merge::Stale
                );
            }
            assert_eq!(snap(&s, 7), before);
        }
        assert_eq!(
            results.len(),
            1,
            "value must not depend on arrival order: {results:?}"
        );

        // Associativity on the helpers themselves: either bracketing of a
        // random triple gives the same join, byte for byte.
        let (mut ab, mut left, mut bc, mut right) = ([0u8; 64], [0u8; 64], [0u8; 64], [0u8; 64]);
        for _ in 0..200 {
            let pick = |r: &mut crate::rng::SplitMix64| {
                writes[r.next_below(writes.len() as u32) as usize]
                    .1
                    .as_slice()
            };
            let (a, b, c) = (pick(&mut r), pick(&mut r), pick(&mut r));
            // (a ⊔ b) ⊔ c
            let n_ab = counter_join(a, b, &mut ab).unwrap();
            let n_left = counter_join(&ab[..n_ab], c, &mut left).unwrap();
            // a ⊔ (b ⊔ c)
            let n_bc = counter_join(b, c, &mut bc).unwrap();
            let n_right = counter_join(a, &bc[..n_bc], &mut right).unwrap();
            assert_eq!(left[..n_left], right[..n_right]);
        }
    }

    #[test]
    fn counter_malformed_encodings_are_refused() {
        let good = enc(&[(1, 5), (2, 3)]);
        let bad: std::vec::Vec<(&str, std::vec::Vec<u8>)> = std::vec![
            // Nodes out of order.
            ("unsorted", raw(&[(2, 1), (1, 1)])),
            // One node listed twice — in order, which only a byte check catches.
            ("duplicate node", raw(&[(1, 1), (1, 2)])),
            ("duplicate node, equal counts", raw(&[(1, 1), (1, 1)])),
            // A zero count is not a contributor.
            ("zero count", raw(&[(1, 0)])),
            (
                "zero count among others",
                [enc(&[(1, 1)]), std::vec![0; 8]].concat(),
            ),
            // Bytes that do not make a whole pair.
            ("trailing byte", [enc(&[(1, 1)]), std::vec![7]].concat()),
            (
                "trailing seven bytes",
                [enc(&[(1, 1)]), std::vec![7; 7]].concat(),
            ),
            ("count without a node", std::vec![5, 0, 0, 0]),
        ];
        for (what, value) in &bad {
            assert!(!counter_is_valid(value), "{what} must not be well-formed");
        }

        let mut s: LatticeStore<4, 64> = LatticeStore::new();
        let mut c = Hlc::new(9);
        counter_outcome(&mut s, 7, h(10, 1), &good, &mut c, 0);
        s.ack(7, 0);
        s.get_mut(7).unwrap().tx = REDUNDANCY;
        let before = snap(&s, 7);
        let before_clock = c;
        for (what, value) in &bad {
            // Into an existing cell: refused whatever the stamp...
            let outcome = counter_outcome(&mut s, 7, h(999, 4), value, &mut c, 500);
            assert_eq!(
                outcome,
                Merge::Stale,
                "{what}: a malformed value must be refused"
            );
            // ...and into a fresh one: no cell is created.
            let fresh = counter_outcome(&mut s, 8, h(999, 4), value, &mut c, 500);
            assert_eq!(
                fresh,
                Merge::Stale,
                "{what}: a malformed value must not create a cell"
            );
        }
        assert_eq!(
            snap(&s, 7),
            before,
            "a refused merge changes nothing — not the stamp, value, acks or tx"
        );
        assert!(s.get(8).is_none());
        assert_eq!(s.len(), 1);
        assert_eq!(
            c, before_clock,
            "a refused merge does not advance the clock"
        );
        assert_eq!(s.store_hash(), {
            let mut t: LatticeStore<4, 64> = LatticeStore::new();
            t.merge(
                7,
                h(10, 1),
                MergeOp::Counter,
                &good,
                false,
                &mut Hlc::new(9),
                0,
            );
            t.store_hash()
        });

        // A local write of a malformed value fails loudly, on a new key and on
        // an existing one, rather than being silently dropped by the merge.
        let err = |r: Result<Hlc, StoreError>| r.map_err(|e| e.kind);
        for (what, value) in &bad {
            assert_eq!(
                err(s.write(8, MergeOp::Counter, value, &mut c, 1)),
                Err(StoreErrorKind::Malformed),
                "{what}"
            );
            assert_eq!(
                err(s.write(7, MergeOp::Counter, value, &mut c, 1)),
                Err(StoreErrorKind::Malformed),
                "{what}"
            );
        }
        assert!(s.get(8).is_none());
        assert_eq!(snap(&s, 7), before);
        assert_eq!(
            c, before_clock,
            "a refused write does not advance the clock"
        );

        // A well-formed value under the same stamps is accepted, so the
        // refusals above were about the encoding.
        assert_eq!(
            counter_outcome(&mut s, 8, h(999, 4), &good, &mut c, 500),
            Merge::Applied
        );

        // A cell corrupted behind the store's back (here through `get_mut`)
        // is not a counter any more: a local increment reports it, and a
        // remote record cannot repair or clobber it.
        s.get_mut(8).unwrap().len = 3;
        let corrupted = snap(&s, 8);
        assert_eq!(
            s.increment(8, 9, 1, &mut c, 1).unwrap_err().kind,
            StoreErrorKind::Malformed
        );
        assert_eq!(
            counter_outcome(&mut s, 8, h(1000, 5), &good, &mut c, 1),
            Merge::Stale
        );
        assert_eq!(snap(&s, 8), corrupted);
        assert_eq!(
            err(s.write(8, MergeOp::Counter, &good, &mut c, 1)),
            Err(StoreErrorKind::Malformed)
        );
    }

    #[test]
    fn counter_overflow_of_the_contributor_list_is_reported() {
        // A 16-byte cell lists two contributors.
        let mut s: LatticeStore<4, 16> = LatticeStore::new();
        let mut c = Hlc::new(1);
        assert_eq!(s.increment(7, 1, 4, &mut c, 10), Ok(4));
        assert_eq!(s.increment(7, 2, 6, &mut c, 10), Ok(10));
        assert_eq!(s.get(7).unwrap().len, 16);
        // A third node does not fit: refused, with nothing written and the
        // clock untouched — not folded into someone else's count.
        let before = (s.get(7).unwrap().hlc, s.get(7).unwrap().value, s.acked(7));
        let before_clock = c;
        assert_eq!(
            s.increment(7, 3, 1, &mut c, 10).unwrap_err().kind,
            StoreErrorKind::CounterOverflow
        );
        assert_eq!(
            (s.get(7).unwrap().hlc, s.get(7).unwrap().value, s.acked(7)),
            before
        );
        assert_eq!(c, before_clock);
        // A listed node can still increment, so the cell is not dead.
        assert_eq!(s.increment(7, 1, 1, &mut c, 10), Ok(11));
        assert_eq!(counter_total(s.get(7).unwrap().value_bytes()), 11);
        // An 8-byte cell lists one contributor; a 7-byte cell lists none.
        let mut tiny: LatticeStore<2, 8> = LatticeStore::new();
        let mut ct = Hlc::new(2);
        assert_eq!(tiny.increment(7, 1, 1, &mut ct, 1), Ok(1));
        assert_eq!(
            tiny.increment(7, 2, 1, &mut ct, 1).unwrap_err().kind,
            StoreErrorKind::CounterOverflow
        );
        let mut none: LatticeStore<2, 7> = LatticeStore::new();
        assert_eq!(
            none.increment(7, 1, 1, &mut Hlc::new(3), 1)
                .unwrap_err()
                .kind,
            StoreErrorKind::CounterOverflow
        );
        assert_eq!(counter_capacity(7), 0);

        // A count does not wrap: u32::MAX is the ceiling.
        assert_eq!(s.increment(8, 1, u32::MAX, &mut c, 10), Ok(u32::MAX as u64));
        let full = snap16(&s, 8);
        assert_eq!(
            s.increment(8, 1, 1, &mut c, 10).unwrap_err().kind,
            StoreErrorKind::CounterOverflow
        );
        assert_eq!(snap16(&s, 8), full);
        assert_eq!(
            s.increment(8, 1, u32::MAX, &mut c, 10).unwrap_err().kind,
            StoreErrorKind::CounterOverflow
        );

        // A merge whose union does not fit is refused on both sides: neither
        // node can hold "both", and dropping a contributor would lose counts.
        let (mut x, mut y): (LatticeStore<4, 16>, LatticeStore<4, 16>) =
            (LatticeStore::new(), LatticeStore::new());
        let (mut cx, mut cy) = (Hlc::new(1), Hlc::new(2));
        x.increment(9, 1, 1, &mut cx, 1).unwrap();
        x.increment(9, 2, 1, &mut cx, 1).unwrap();
        y.increment(9, 3, 1, &mut cy, 50).unwrap();
        y.increment(9, 4, 1, &mut cy, 50).unwrap();
        let (sx, sy) = (snap16(&x, 9), snap16(&y, 9));
        let yc = *y.get(9).unwrap();
        let cx_before = cx;
        assert!(yc.hlc > x.get(9).unwrap().hlc);
        assert_eq!(
            x.merge(
                9,
                yc.hlc,
                MergeOp::Counter,
                yc.value_bytes(),
                false,
                &mut cx,
                60
            ),
            Merge::Stale
        );
        assert_eq!(
            snap16(&x, 9),
            sx,
            "a union that does not fit leaves the receiver unchanged"
        );
        assert_eq!(cx, cx_before, "and does not make the receiver restamp");
        let xc = *x.get(9).unwrap();
        assert_eq!(
            y.merge(
                9,
                xc.hlc,
                MergeOp::Counter,
                xc.value_bytes(),
                false,
                &mut cy,
                60
            ),
            Merge::Stale
        );
        assert_eq!(snap16(&y, 9), sy);
        // What does fit still merges: the same two contributors, higher counts.
        let higher = enc(&[(1, 9), (2, 1)]);
        assert_eq!(
            x.merge(
                9,
                Hlc {
                    wall: yc.hlc.wall + 1,
                    node: 5
                },
                MergeOp::Counter,
                &higher,
                false,
                &mut cx,
                60
            ),
            Merge::Applied
        );
        assert_eq!(x.get(9).unwrap().value_bytes(), higher.as_slice());
        // A local write that would overflow says so too: the value fits the
        // cell on its own, but its join with the two listed contributors
        // does not.
        let err = |r: Result<Hlc, StoreError>| r.map_err(|e| e.kind);
        assert_eq!(
            err(s.write(7, MergeOp::Counter, &enc(&[(3, 1)]), &mut c, 10)),
            Err(StoreErrorKind::CounterOverflow)
        );
        assert_eq!(
            err(s.write(
                7,
                MergeOp::Counter,
                &enc(&[(1, 4), (2, 6), (3, 1)]),
                &mut c,
                10
            )),
            Err(StoreErrorKind::TooLarge { got: 24, max: 16 })
        );
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Snapshot16 {
        hlc: Hlc,
        value: [u8; 16],
        len: u8,
    }

    fn snap16(s: &LatticeStore<4, 16>, key: u64) -> Option<Snapshot16> {
        let c = s.get(key)?;
        Some(Snapshot16 {
            hlc: c.hlc,
            value: c.value,
            len: c.len,
        })
    }

    #[test]
    fn counter_record_round_trips_the_wire() {
        // The merge op is the low 3 bits of the flags byte; Counter is 3.
        assert_eq!(MergeOp::Counter as u8, 3);
        assert_eq!(MergeOp::from_u8(3), Some(MergeOp::Counter));
        assert_eq!(MergeOp::from_u8(4), None);
        assert_eq!(
            (0..4)
                .map(MergeOp::from_u8)
                .map(|o| o.map(|o| o as u8))
                .collect::<std::vec::Vec<_>>(),
            std::vec![Some(0), Some(1), Some(2), Some(3)]
        );

        let value = enc(&[(1, 5), (0xDEAD_BEEF, 300)]);
        let mut buf = [0u8; 260];
        let n = crate::wire::build_record(
            &mut buf,
            0xDEAD_BEEF,
            0x1001,
            0x5000_0001_0000,
            MergeOp::Counter,
            &value,
            crate::wire::TTL_DEFAULT,
        )
        .unwrap();
        assert_eq!(n, 26 + value.len());
        assert_eq!(buf[1] & crate::wire::flags::OP_MASK, 3);
        assert_eq!(buf[1] & crate::wire::flags::INDIRECT, 0);
        assert_ne!(
            buf[1] & crate::wire::flags::RELAY,
            0,
            "a counter cell is relayed like any other"
        );
        assert_eq!(
            &buf[24..24 + value.len()],
            value.as_slice(),
            "the value travels as the canonical bytes, untouched"
        );
        let parsed = match crate::wire::parse(&buf[..n]) {
            Ok(crate::wire::Frame::Record {
                origin,
                key,
                wall,
                value: v,
                op,
                indirect,
                flags,
                ..
            }) => {
                assert_eq!((origin, key, wall), (0xDEAD_BEEF, 0x1001, 0x5000_0001_0000));
                assert_eq!(op, MergeOp::Counter);
                assert!(!indirect);
                assert_eq!(v, value.as_slice());
                assert_eq!(flags & crate::wire::flags::OP_MASK, 3);
                (op, v.to_vec())
            }
            other => panic!("{other:?}"),
        };
        assert_eq!(parsed, (MergeOp::Counter, value.clone()));
        // A relay keeps the op bits (and spends one hop).
        let mut relayed = [0u8; 260];
        let m = crate::wire::relay(&mut relayed, &buf[..n]).unwrap();
        assert_eq!(relayed[1] & crate::wire::flags::OP_MASK, 3);
        let (op0, value0, ttl0) = match crate::wire::parse(&buf[..n]).unwrap() {
            crate::wire::Frame::Record {
                op, value, hop_ttl, ..
            } => (op, value.to_vec(), hop_ttl),
            other => panic!("{other:?}"),
        };
        match crate::wire::parse(&relayed[..m]).unwrap() {
            crate::wire::Frame::Record {
                op, value, hop_ttl, ..
            } => {
                assert_eq!(op, op0);
                assert_eq!(value, value0.as_slice());
                assert_eq!(hop_ttl, ttl0 - 1);
            }
            other => panic!("{other:?}"),
        }

        // The parsed record merges into a store like a hand-built one: two
        // nodes' records, each parsed off the wire, converge.
        let mut a: LatticeStore<4, 64> = LatticeStore::new();
        let mut b: LatticeStore<4, 64> = LatticeStore::new();
        let (mut ca, mut cb) = (Hlc::new(1), Hlc::new(2));
        a.increment(0x1001, 1, 2, &mut ca, 10).unwrap();
        let from_a = {
            let c = a.get(0x1001).unwrap();
            let n = crate::wire::build_record(
                &mut buf,
                c.hlc.node,
                0x1001,
                c.hlc.wall,
                c.op,
                c.value_bytes(),
                crate::wire::TTL_DEFAULT,
            )
            .unwrap();
            crate::wire::parse(&buf[..n]).unwrap()
        };
        // The same record, built by hand from the increment's parts.
        let cell = *a.get(0x1001).unwrap();
        let mut buf2 = [0u8; 260];
        let n = crate::wire::build_record(
            &mut buf2,
            1,
            0x1001,
            cell.hlc.wall,
            MergeOp::Counter,
            &enc(&[(1, 2)]),
            crate::wire::TTL_DEFAULT,
        )
        .unwrap();
        assert_eq!(from_a, crate::wire::parse(&buf2[..n]).unwrap());
        assert_eq!(cell.hlc.node, 1);
        if let crate::wire::Frame::Record {
            key,
            wall,
            origin,
            value: v,
            op,
            indirect,
            ..
        } = from_a
        {
            assert_eq!(
                b.merge(
                    key,
                    Hlc { wall, node: origin },
                    op,
                    v,
                    indirect,
                    &mut cb,
                    20
                ),
                Merge::Applied
            );
        } else {
            panic!("expected a record");
        }
        assert_eq!(b.increment(0x1001, 2, 3, &mut cb, 20), Ok(5));
        assert_eq!(
            b.get(0x1001).unwrap().value_bytes(),
            enc(&[(1, 2), (2, 3)]).as_slice()
        );
        // And an INDIRECT record is never a counter, whatever its op bits.
        let n = crate::wire::build_record_indirect(
            &mut buf,
            1,
            0x1002,
            5,
            77,
            crate::wire::TTL_DEFAULT,
        )
        .unwrap();
        match crate::wire::parse(&buf[..n]).unwrap() {
            crate::wire::Frame::Record { op, indirect, .. } => {
                assert!(indirect);
                assert_eq!(op, MergeOp::LastWriterWins);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn increment_on_a_fresh_and_an_existing_key() {
        let mut s: LatticeStore<4, 64> = LatticeStore::new();
        let mut c = Hlc::new(7);
        // A fresh key: one pair, stamped by this node's clock.
        assert_eq!(s.increment(7, 7, 5, &mut c, 100), Ok(5));
        let cell = s.get(7).unwrap();
        assert_eq!(
            (cell.op, cell.indirect, cell.len),
            (MergeOp::Counter, false, 8)
        );
        assert_eq!(cell.value_bytes(), enc(&[(7, 5)]).as_slice());
        assert_eq!(cell.hlc, Hlc::from_parts(100, 0, 7));
        assert_eq!(cell.tx, 0, "a local write is worth gossiping in full");
        let first = cell.hlc;
        // The same key: the node's own count is raised, the stamp moves.
        assert_eq!(s.increment(7, 7, 2, &mut c, 100), Ok(7));
        let cell = s.get(7).unwrap();
        assert_eq!(cell.value_bytes(), enc(&[(7, 7)]).as_slice());
        assert_eq!(cell.len, 8);
        assert!(cell.hlc > first);
        assert_eq!(cell.hlc.node, 7);
        assert_eq!(
            (
                counter_total(cell.value_bytes()),
                counter_get(cell.value_bytes(), 7)
            ),
            (7, Some(7))
        );

        // Other nodes' counts, merged in from a record, are kept.
        assert_eq!(
            counter_outcome(&mut s, 7, h(200, 3), &enc(&[(3, 5)]), &mut c, 200),
            Merge::Restamped
        );
        assert_eq!(
            s.get(7).unwrap().value_bytes(),
            enc(&[(3, 5), (7, 7)]).as_slice()
        );
        assert_eq!(s.increment(7, 7, 3, &mut c, 200), Ok(15));
        assert_eq!(
            s.get(7).unwrap().value_bytes(),
            enc(&[(3, 5), (7, 10)]).as_slice()
        );
        assert_eq!(
            s.increment(7, 3, 1, &mut c, 200),
            Ok(16),
            "the store does not care whose id it is asked to bump"
        );
        assert_eq!(
            s.get(7).unwrap().value_bytes(),
            enc(&[(3, 6), (7, 10)]).as_slice()
        );

        // The write-through path: a new (stamp, value) pair withdraws every
        // acknowledgement and re-arms the broadcast counter.
        s.ack(7, 0);
        s.ack(7, 1);
        while s.next_due(u32::MAX).is_some() {}
        assert_eq!(s.get(7).unwrap().tx, REDUNDANCY);
        assert_eq!(s.increment(7, 7, 1, &mut c, 200), Ok(17));
        assert_eq!(s.acked(7), 0);
        assert_eq!(s.get(7).unwrap().tx, 0);

        // A zero increment is an empty write: refused, nothing changes.
        let before = snap(&s, 7);
        let before_clock = c;
        assert_eq!(
            s.increment(7, 7, 0, &mut c, 200).unwrap_err().kind,
            StoreErrorKind::Empty
        );
        assert_eq!(
            s.increment(8, 7, 0, &mut c, 200).unwrap_err().kind,
            StoreErrorKind::Empty
        );
        assert_eq!(snap(&s, 7), before);
        assert!(s.get(8).is_none());
        assert_eq!(c, before_clock);

        // An object reference is not a counter.
        s.write_indirect(8, Tag(77), &mut c, 200).unwrap();
        assert_eq!(
            s.increment(8, 7, 1, &mut c, 200).unwrap_err().kind,
            StoreErrorKind::Malformed
        );
        assert_eq!(s.get(8).unwrap().tag(), Some(77));

        // A new key needs a slot.
        let mut one: LatticeStore<1, 64> = LatticeStore::new();
        let mut c1 = Hlc::new(1);
        assert_eq!(one.increment(1, 1, 1, &mut c1, 1), Ok(1));
        assert_eq!(
            one.increment(2, 1, 1, &mut c1, 1).unwrap_err().kind,
            StoreErrorKind::Full
        );
        assert_eq!(
            one.increment(1, 1, 1, &mut c1, 1),
            Ok(2),
            "the key that fits still increments"
        );
        // The store hash covers the rule and the value like any other cell.
        let mut same: LatticeStore<1, 64> = LatticeStore::new();
        let c1 = *one.get(1).unwrap();
        same.merge(
            1,
            c1.hlc,
            c1.op,
            c1.value_bytes(),
            false,
            &mut Hlc::new(2),
            0,
        );
        assert_eq!(one.store_hash(), same.store_hash());
    }

    #[test]
    fn counter_merge_follows_the_stamp_rules() {
        let mut s: LatticeStore<4, 64> = LatticeStore::new();
        let mut c = Hlc::new(9);
        counter_outcome(&mut s, 7, h(10, 1), &enc(&[(1, 5)]), &mut c, 0);
        // A newer record that already contains everything we hold is exactly
        // what the sender holds: adopt its stamp.
        let both = enc(&[(1, 5), (2, 3)]);
        assert_eq!(
            counter_outcome(&mut s, 7, h(20, 2), &both, &mut c, 0),
            Merge::Applied
        );
        assert_eq!(s.get(7).unwrap().hlc, h(20, 2));
        assert_eq!(s.get(7).unwrap().value_bytes(), both.as_slice());
        // The same value under a newer stamp: the value does not change, the
        // version does — it is the sender's cell, exactly.
        let tx = s.get(7).unwrap().tx;
        assert_eq!(
            counter_outcome(&mut s, 7, h(30, 3), &both, &mut c, 0),
            Merge::Stale
        );
        assert_eq!(s.get(7).unwrap().hlc, h(30, 3));
        assert_eq!(s.get(7).unwrap().tx, tx);
        // An older duplicate changes nothing at all.
        let before = snap(&s, 7);
        assert_eq!(
            counter_outcome(&mut s, 7, h(20, 2), &both, &mut c, 0),
            Merge::Stale
        );
        assert_eq!(
            counter_outcome(&mut s, 7, h(20, 2), &enc(&[(1, 5)]), &mut c, 0),
            Merge::Stale
        );
        assert_eq!(snap(&s, 7), before);
        // A newer stamp carrying a count we exceed: keep ours under a stamp
        // above the sender's, and gossip it — the sender is behind.
        assert_eq!(
            counter_outcome(&mut s, 7, h(40, 4), &enc(&[(1, 3), (2, 3)]), &mut c, 0),
            Merge::Restamped
        );
        assert!(s.get(7).unwrap().hlc > h(40, 4));
        assert_eq!(s.get(7).unwrap().value_bytes(), both.as_slice());
        assert_eq!(
            s.get(7).unwrap().tx,
            REDUNDANCY - 1,
            "relayed state gets one pass"
        );
        // A new contributor under an older stamp: the join is new to the
        // world, so it is restamped above our own stamp and re-gossipped.
        let ours = s.get(7).unwrap().hlc;
        assert_eq!(
            counter_outcome(&mut s, 7, h(15, 5), &enc(&[(3, 1)]), &mut c, 0),
            Merge::Restamped
        );
        assert!(s.get(7).unwrap().hlc > ours);
        assert_eq!(
            s.get(7).unwrap().value_bytes(),
            enc(&[(1, 5), (2, 3), (3, 1)]).as_slice()
        );
        assert_eq!(
            s.get(7).unwrap().hlc.node,
            9,
            "restamped with the local clock"
        );

        // A node whose clock is a day behind a record it stored (the store
        // does not pull the clock forward; `Node` does) still stamps its own
        // increment above that record, so the increment cannot be undone by
        // an older duplicate.
        let mut slow_store: LatticeStore<4, 64> = LatticeStore::new();
        let mut slow = Hlc::new(5);
        let far = Hlc::from_parts(86_400_000, 0, 2);
        assert_eq!(
            counter_outcome(&mut slow_store, 7, far, &enc(&[(2, 3)]), &mut slow, 1),
            Merge::Applied
        );
        assert_eq!(slow_store.increment(7, 5, 4, &mut slow, 1), Ok(7));
        let cell = slow_store.get(7).unwrap();
        assert_eq!(cell.value_bytes(), enc(&[(2, 3), (5, 4)]).as_slice());
        assert!(cell.hlc > far);
        assert_eq!(cell.hlc.node, 5);
        assert_eq!(
            counter_outcome(&mut slow_store, 7, far, &enc(&[(2, 3)]), &mut slow, 1),
            Merge::Stale
        );
        assert_eq!(
            slow_store.get(7).unwrap().value_bytes(),
            enc(&[(2, 3), (5, 4)]).as_slice()
        );
    }

    #[test]
    fn a_counter_stamp_never_denotes_two_values() {
        // Two nodes increment the same key concurrently. Each one's value is
        // new to the other, so each merge produces a value neither side wrote
        // — which must not travel under the sender's stamp.
        let (mut a, mut b): (LatticeStore<4, 64>, LatticeStore<4, 64>) =
            (LatticeStore::new(), LatticeStore::new());
        let (mut ca, mut cb) = (Hlc::new(1), Hlc::new(2));
        a.increment(1, 1, 5, &mut ca, 10).unwrap();
        b.increment(1, 2, 3, &mut cb, 11).unwrap();
        let (sa, sb) = (a.get(1).unwrap().hlc, b.get(1).unwrap().hlc);
        assert!(sb > sa);
        let (mine, yours, both) = (enc(&[(1, 5)]), enc(&[(2, 3)]), enc(&[(1, 5), (2, 3)]));

        // b's original record reaches a: the join is not b's value.
        assert_eq!(
            counter_outcome(&mut a, 1, sb, &yours, &mut ca, 20),
            Merge::Restamped
        );
        assert_eq!(a.get(1).unwrap().value_bytes(), both.as_slice());
        assert!(
            a.get(1).unwrap().hlc > sb,
            "a must not hold b's stamp for a value b never wrote"
        );
        assert_eq!(
            counter_total(a.get(1).unwrap().value_bytes()),
            8,
            "neither increment is lost"
        );

        // a's original record reaches b, before b hears a's restamp.
        assert_eq!(
            counter_outcome(&mut b, 1, sa, &mine, &mut cb, 21),
            Merge::Restamped
        );
        assert_eq!(b.get(1).unwrap().value_bytes(), both.as_slice());
        assert!(b.get(1).unwrap().hlc > sb);

        // Until the restamped records have crossed, the two agree on the
        // value but not on the stamp, so the hashes differ...
        assert_ne!(a.get(1).unwrap().hlc, b.get(1).unwrap().hlc);
        assert_ne!(a.store_hash(), b.store_hash());
        let (ra, rb) = (a.get(1).unwrap().hlc, b.get(1).unwrap().hlc);
        // ...and whichever order they cross in, both end at the higher stamp
        // with the same value: one (stamp, value) pair.
        counter_outcome(&mut a, 1, rb, &both, &mut ca, 22);
        counter_outcome(&mut b, 1, ra, &both, &mut cb, 23);
        assert_eq!(a.get(1).unwrap().hlc, b.get(1).unwrap().hlc);
        assert_eq!(a.get(1).unwrap().hlc, ra.max(rb));
        assert_eq!(a.get(1).unwrap().value_bytes(), both.as_slice());
        assert_eq!(a.store_hash(), b.store_hash());

        // The original records, replayed, can no longer do anything.
        assert_eq!(
            counter_outcome(&mut a, 1, sb, &yours, &mut ca, 30),
            Merge::Stale
        );
        assert_eq!(
            counter_outcome(&mut a, 1, sa, &mine, &mut ca, 30),
            Merge::Stale
        );
        assert_eq!(
            counter_outcome(&mut b, 1, sa, &mine, &mut cb, 30),
            Merge::Stale
        );
        assert_eq!(
            counter_outcome(&mut b, 1, sb, &yours, &mut cb, 30),
            Merge::Stale
        );
        assert_eq!(a.store_hash(), b.store_hash());

        // A later increment on one side is a write like any other: it travels
        // under its own stamp and the other side adopts it.
        assert_eq!(a.increment(1, 1, 2, &mut ca, 40), Ok(10));
        let grown = enc(&[(1, 7), (2, 3)]);
        let later = a.get(1).unwrap().hlc;
        assert_eq!(
            counter_outcome(&mut b, 1, later, &grown, &mut cb, 41),
            Merge::Applied
        );
        assert_eq!(
            (b.get(1).unwrap().hlc, b.get(1).unwrap().value_bytes()),
            (later, grown.as_slice())
        );
        assert_eq!(b.store_hash(), a.store_hash());
    }

    /// Every ordering of the six directed deliveries among three nodes.
    fn exchange_orders() -> std::vec::Vec<std::vec::Vec<usize>> {
        fn perms(items: &[usize]) -> std::vec::Vec<std::vec::Vec<usize>> {
            if items.is_empty() {
                return std::vec::Vec::from([std::vec::Vec::new()]);
            }
            let mut all = std::vec::Vec::new();
            for (i, &head) in items.iter().enumerate() {
                let mut rest: std::vec::Vec<usize> = items.to_vec();
                rest.remove(i);
                for mut tail in perms(&rest) {
                    tail.insert(0, head);
                    all.push(tail);
                }
            }
            all
        }
        let orders = perms(&(0..6).collect::<std::vec::Vec<_>>());
        assert_eq!(orders.len(), 720);
        orders
    }

    #[test]
    fn counter_concurrent_increments_lose_nothing_in_every_exchange_order() {
        // Three nodes, two increments each on their own clock — node 3 runs a
        // day ahead, so the others must restamp above stamps their own clocks
        // have never reached. Every order of the six directed deliveries is
        // tried, and after each delivery no two nodes may hold one stamp with
        // different values.
        const KEY: u64 = 7;
        let (ids, amounts): ([u32; 3], [[u32; 2]; 3]) = ([1, 2, 3], [[5, 2], [3, 1], [7, 4]]);
        let phys = [100u64, 90, 86_400_000];
        let expected = enc(&[(1, 7), (2, 4), (3, 11)]);
        let expected_total = 7 + 4 + 11;
        let links: [(usize, usize); 6] = [(0, 1), (0, 2), (1, 0), (1, 2), (2, 0), (2, 1)];
        let mut checked_one_stamp_one_value = 0;
        for order in exchange_orders() {
            let mut s: [LatticeStore<4, 64>; 3] = Default::default();
            let mut clocks = [Hlc::new(ids[0]), Hlc::new(ids[1]), Hlc::new(ids[2])];
            for i in 0..3 {
                for &by in &amounts[i] {
                    s[i].increment(KEY, ids[i], by, &mut clocks[i], phys[i])
                        .unwrap();
                }
            }
            let mut check = |s: &[LatticeStore<4, 64>; 3]| {
                for i in 0..3 {
                    for j in 0..i {
                        let (ci, cj) = (s[i].get(KEY).unwrap(), s[j].get(KEY).unwrap());
                        assert!(
                            ci.hlc != cj.hlc || ci.value_bytes() == cj.value_bytes(),
                            "nodes {i} and {j} hold one stamp with two values"
                        );
                    }
                }
                checked_one_stamp_one_value += 1;
            };
            let state = |s: &[LatticeStore<4, 64>; 3]| {
                s.each_ref().map(|st| {
                    (
                        st.get(KEY).unwrap().hlc,
                        st.get(KEY).unwrap().value,
                        st.get(KEY).unwrap().len,
                    )
                })
            };
            check(&s);
            let mut converged = false;
            for _ in 0..16 {
                let before = state(&s);
                for &link in &order {
                    let (from, to) = links[link];
                    let record = *s[from].get(KEY).unwrap();
                    let target = &mut s[to];
                    // As `Node::apply` does: observe the writer's stamp, then merge.
                    clocks[to].observe(record.hlc);
                    target.merge(
                        KEY,
                        record.hlc,
                        MergeOp::Counter,
                        record.value_bytes(),
                        false,
                        &mut clocks[to],
                        phys[to],
                    );
                    check(&s);
                }
                if state(&s) == before {
                    converged = true;
                    break;
                }
            }
            assert!(converged, "exchange order {order:?} did not converge");
            let final_ = state(&s);
            assert_eq!(final_[0], final_[1]);
            assert_eq!(final_[1], final_[2], "exchange order {order:?}");
            let (_, value, len) = final_[0];
            assert_eq!(
                &value[..len as usize],
                expected.as_slice(),
                "exchange order {order:?}"
            );
            assert_eq!(counter_total(&value[..len as usize]), expected_total);
            assert_eq!(s[0].store_hash(), s[1].store_hash());
            assert_eq!(s[1].store_hash(), s[2].store_hash());
        }
        assert!(checked_one_stamp_one_value > 720 * 6);
    }

    #[test]
    fn counter_converges_through_node_gossip() {
        use crate::fountain::DecoderPool;
        use crate::hal::RxMeta;
        use crate::link::BLE_EXT_ADV_LR;
        use crate::node::{Node, Sent};
        type N = Node<32, 64, 4, 4096, 64>;
        let (mut a, mut b) = (N::new(1, 0), N::new(2, 0));
        let (mut pa, mut pb) = (
            DecoderPool::<64, 1, 192, 4>::new(),
            DecoderPool::<64, 1, 192, 4>::new(),
        );
        const KEY: u64 = 0x2002;
        // Each node bumps its own contribution on the store, with its own id.
        a.cells.increment(KEY, a.id, 1, &mut a.clock, 1).unwrap();
        a.cells.increment(KEY, a.id, 1, &mut a.clock, 1).unwrap();
        b.cells.increment(KEY, b.id, 1, &mut b.clock, 1).unwrap();
        // A third contributor arrives at b only by record, as a remote write.
        let mut far = LatticeStore::<4, 64>::new();
        far.increment(KEY, 3, 10, &mut Hlc::new(3), 1).unwrap();
        let far_cell = *far.get(KEY).unwrap();
        b.cells.merge(
            KEY,
            far_cell.hlc,
            MergeOp::Counter,
            far_cell.value_bytes(),
            false,
            &mut b.clock,
            1,
        );

        let (mut buf, mut relay) = ([0u8; 300], [0u8; 300]);
        let mut records = 0;
        for _ in 0..60 {
            let (n, what) = a.next_frame(&mut buf, &BLE_EXT_ADV_LR, 10);
            if n > 0 {
                records += matches!(what, Sent::Record { key: KEY, .. }) as usize;
                b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut relay, 10);
            }
            let (n, what) = b.next_frame(&mut buf, &BLE_EXT_ADV_LR, 10);
            if n > 0 {
                records += matches!(what, Sent::Record { key: KEY, .. }) as usize;
                a.handle_frame(&buf[..n], RxMeta::GOOD, &mut pa, &mut relay, 10);
            }
        }
        assert!(
            records >= 2,
            "the counter cell must have been gossipped as Records"
        );
        let (ca, cb) = (a.cells.get(KEY).unwrap(), b.cells.get(KEY).unwrap());
        assert_eq!((ca.op, cb.op), (MergeOp::Counter, MergeOp::Counter));
        assert_eq!(ca.value_bytes(), enc(&[(1, 2), (2, 1), (3, 10)]).as_slice());
        assert_eq!(cb.value_bytes(), ca.value_bytes());
        assert_eq!(ca.hlc, cb.hlc, "one (stamp, value) pair on both nodes");
        assert_eq!(
            (
                counter_total(ca.value_bytes()),
                counter_total(cb.value_bytes())
            ),
            (13, 13)
        );
        assert_eq!(a.store_hash(), b.store_hash());
    }
}
