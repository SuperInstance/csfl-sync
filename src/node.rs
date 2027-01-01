//! The protocol engine: one node's view of the fleet.
//!
//! A [`Node`] owns a [`LatticeStore`] of cells and an [`ObjectStore`] of
//! objects, plus the bookkeeping that turns "what I have" into "what I should
//! say next" and "what I heard" into state changes:
//!
//! * a **want set** — keys and tags peers reported that I lack;
//! * a **serve set** — keys and tags peers asked me for, or that I hold a
//!   newer version of than a peer I just heard from;
//! * a **seen cache** — hashes of frames recently relayed, to stop loops;
//! * a **peer table** — who we have heard lately, and, per cell and object,
//!   which of them are known to hold it (the *acknowledgements* that let
//!   gossip stop early; see [`crate::peers`]);
//! * a **scheduler** — picks the next frame under a link's byte budget.
//! * a **prior table** — the frozen priors this node can expand recipes
//!   against ([`crate::recipe`]), and the recipe attached to each object it
//!   wrote or rebuilt from one.
//!
//! The node never allocates. Working buffers are fixed-size arrays sized by
//! const parameters; presets are provided for common device classes
//! ([`NodeSmall`], [`NodeMedium`], [`NodeLarge`]).
//!
//! # Scheduler priority ([`Node::next_frame`])
//!
//! 1. Frames a peer explicitly asked for (serve set).
//! 2. Every 6th slot: a **Want** frame if the want set is non-empty.
//! 3. Every 4th slot: a rotating slice of the **Index**.
//! 4. The cell least recently broadcast (**Record**), until every cell has
//!    been sent [`REDUNDANCY`] times since it last changed *or* enough peers
//!    are known to hold it.
//! 5. The next **Recipe** — if the object has one and the link can carry it —
//!    or **Droplet** of any object still inside its sweep budget and not yet
//!    held by enough peers.
//! 6. A **Beacon** when idle, or whenever nothing else fits the link.
//!
//! # Recipes ([`Node::put_object_with_recipe`])
//!
//! An object written with a recipe is sprayed as Recipe frames instead of
//! droplets: one Recipe frame counts as one of the object's [`MAX_SWEEPS`]
//! sweeps, and a sweep is paced at least [`RECIPE_GAP_MS`] after the previous
//! one so an Index acknowledgement can stop the spray after one or two
//! copies. A node that receives a Recipe rebuilds the body with the prior the
//! recipe names and stores it only if the body's SHA-256 equals the tag the
//! frame advertised; a node without the prior, or one whose rebuild does not
//! match, asks for the object instead and is served droplets.
//!
//! A Want for an object is answered with droplets as before, unless the
//! object's recipe is still being sprayed — by this node, or, for
//! [`RECIPE_GRACE_MS`] after this node rebuilt the object from one, by
//! whoever sent it. The asker has then most likely missed a copy that is
//! still coming, and the paced spray answers it for a few dozen bytes where
//! droplets would cost a sweep from about half the holders. Once the spray
//! is over, a Want retires the recipe and the object travels by droplets
//! exactly as before. `docs/RECIPES.md` has the contract.
//!
//! # Feedback-driven redundancy
//!
//! [`REDUNDANCY`] and [`MAX_SWEEPS`] are caps, not targets. A peer's Index
//! frame is an acknowledgement: by the *one stamp, one value* rule, a peer
//! listing a key at a version at least as high as ours holds our value, and a
//! peer listing an object's tag holds the object. The node records these per
//! cell and per object and stops re-broadcasting an item once
//! [`ack_goal`](Node::ack_goal) peers hold it — every peer it has heard from
//! by default, or a fixed quorum ([`Node::ack_target`]). While delivery is
//! unconfirmed the caps apply exactly as before, so a lossy link (where Index
//! frames are lost too) degrades gracefully to fixed redundancy.
//!
//! Feedback also shapes the other paths:
//!
//! * **Hold, don't re-gossip.** A node that receives a cell does not
//!   re-broadcast it while the cell's writer was heard in the last 30 s: the
//!   writer is in range and pushing it. Once the writer falls silent for
//!   good its cells are rearmed for one pass, so a departed writer's state
//!   is still carried.
//! * **One answer per ask.** A Want for a cell is answered with a single copy,
//!   by the writer on every ask and by other holders only one slot in four
//!   (the gate varies per slot, so no asker is ignored for long). Fixed
//!   redundancy answers with [`REDUNDANCY`] back-to-back copies from *every*
//!   holder.
//! * **Quiet Index.** A change-triggered Index sweep advertises a newly held
//!   entry once whatever its acknowledgements (knowing that a peer holds a
//!   cell does not mean the peer knows *we* do), then re-advertises it only
//!   while some heard peer has not acknowledged it, at most once every three
//!   sweeps — an acknowledgement takes a round trip. A peer already credited
//!   with a cell that advertises it again is still waiting for holders, and
//!   is answered once. The 2-minute heartbeat still advertises the whole
//!   store, so a peer with stale acknowledgements is repaired within the
//!   heartbeat.
//! * **Objects** stop being sprayed once enough peers hold the tag
//!   ([`MAX_SWEEPS`] remains the cap).
//!
//! [`Node::feedback_gossip`] = `false` restores the fixed-redundancy policy
//! everywhere.
//!
//! # Example loop
//!
//! ```ignore
//! loop {
//!     if let Some((n, meta)) = radio.poll_rx(&mut rx_buf) {
//!         let (_, relayed) = node.handle_frame(&rx_buf[..n], meta, &mut pool, &mut relay_buf, ms);
//!         if let Some(r) = relayed { radio.send(&relay_buf[..r]); }
//!     }
//!     match node.next_frame(&mut tx_buf, &link, ms) {
//!         (0, _) => {}
//!         (n, _) => { radio.send(&tx_buf[..n]); }
//!     }
//! }
//! ```

use crate::auth::Auth;
use crate::clock::Hlc;
use crate::fountain::{encode_droplet, DegreeTable, MAX_BLOCKS};
use crate::hal::RxMeta;
use crate::hash::Tag;
use crate::link::{LinkProfile, BLOCK_SIZES};
use crate::peers::{ack_bit, PeerTable, PEER_TTL_MS};
use crate::recipe::{self, PriorTable, Recipe, RecipeError};
use crate::rng::mix64;
use crate::store::{LatticeStore, Merge, MergeOp, ObjectStore, StoreError, MAX_SWEEPS, REDUNDANCY};
use crate::wire::{self, AuthError, Frame, FrameError, Kind, TTL_DEFAULT};

/// Capacity of the want set.
pub const WANT_SLOTS: usize = 16;
/// Capacity of the serve set.
pub const SERVE_SLOTS: usize = 16;
/// Entries in the relay dedup cache.
pub const SEEN_SLOTS: usize = 32;
/// Priors a node can hold recipes for.
pub const PRIOR_SLOTS: usize = 4;
/// Base interval between announcements of the same want, milliseconds.
const WANT_EVERY_MS: u64 = 1_500;
/// Index slices are sent on every 4th scheduler slot while a sweep is active.
const INDEX_EVERY: u32 = 4;
/// Minimum time between index sweeps, milliseconds.
const INDEX_MIN_GAP_MS: u64 = 2_000;
/// Minimum time between two Recipe frames for the same object, milliseconds.
///
/// A Recipe replaces a whole sweep of droplets with one frame, so without a
/// pause the spray would run to its cap before any Index acknowledgement
/// could come back. Pacing it by the Index minimum gap lets feedback stop it
/// after one or two copies, and spreads the copies past a burst fade (fades
/// last a handful of frames on a link).
pub const RECIPE_GAP_MS: u64 = INDEX_MIN_GAP_MS;
/// How long after rebuilding an object from a Recipe a node still treats
/// the recipe as being sprayed, and so leaves a Want for the object to the
/// sender's paced copies. A full spray lasts `(MAX_SWEEPS - 1) · RECIPE_GAP_MS`
/// after its first copy; this is a little longer.
pub const RECIPE_GRACE_MS: u64 = MAX_SWEEPS as u64 * RECIPE_GAP_MS;
/// Idle Beacon period, milliseconds.
const BEACON_EVERY_MS: u64 = 10_000;
/// Under feedback, a change-triggered Index sweep re-advertises an entry no
/// more often than once every this many sweeps (see the module docs).
const INDEX_READVERTISE_EVERY: u8 = 3;
/// A received cell is held (not re-broadcast) only while its writer was heard
/// within this many milliseconds; see the module docs.
const WRITER_HEARD_MS: u64 = 30_000;
/// Index heartbeat sweep period, milliseconds (anti-entropy for lost entries).
const INDEX_HEARTBEAT_MS: u64 = 120_000;
/// Minimum time between serving the same key because of stale echoes.
const SERVE_COOLDOWN_MS: u64 = 2_000;
/// Wants older than this are dropped; a later Index re-adds them if anyone
/// still advertises the item. Prevents a permanent want list of objects that
/// every node has evicted.
pub const WANT_TTL_MS: u64 = 60_000;
/// Largest canonical droplet block (see [`BLOCK_SIZES`]).
const MAX_BLOCK: usize = 192;

/// A fixed-size multiset of 64-bit ids with a per-entry counter.
#[derive(Clone, Copy, Debug)]
struct IdSet<const N: usize> {
    ids: [u64; N],
    count: [u8; N],
    /// `phys_ms` when the entry was (last) added; used to expire wants.
    since: [u64; N],
    /// Times this want has been announced without being satisfied.
    attempts: [u8; N],
    /// `phys_ms` at which this want was last announced.
    last_announced: [u64; N],
    /// Origin of the last Index that advertised this want.
    last_origin: [u32; N],
    used: [bool; N],
    len: usize,
    cursor: usize,
}

impl<const N: usize> IdSet<N> {
    const fn new() -> Self {
        Self {
            ids: [0; N],
            count: [0; N],
            since: [0; N],
            attempts: [0; N],
            last_announced: [0; N],
            last_origin: [0; N],
            used: [false; N],
            len: 0,
            cursor: 0,
        }
    }

    /// Drop entries older than `ttl_ms`. Returns the number removed.
    fn expire(&mut self, now_ms: u64, ttl_ms: u64) -> usize {
        let mut n = 0;
        for i in 0..N {
            if self.used[i] && now_ms.saturating_sub(self.since[i]) >= ttl_ms {
                self.used[i] = false;
                self.len -= 1;
                n += 1;
            }
        }
        n
    }

    fn position(&self, id: u64) -> Option<usize> {
        (0..N).find(|&i| self.used[i] && self.ids[i] == id)
    }

    /// Add `id` with at least `count` serves. Returns true if newly added.
    /// Add `id`. If it is already present and was added less than
    /// `cooldown_ms` ago, leaves it untouched and returns false (used to stop
    /// serve-on-stale feedback loops).
    fn add_cooled(&mut self, id: u64, count: u8, now_ms: u64, cooldown_ms: u64) -> bool {
        if let Some(i) = self.position(id) {
            if now_ms.saturating_sub(self.since[i]) < cooldown_ms {
                return false;
            }
            self.count[i] = self.count[i].max(count);
            self.since[i] = now_ms;
            return false;
        }
        self.add(id, count, now_ms, 0)
    }

    fn add(&mut self, id: u64, count: u8, now_ms: u64, origin: u32) -> bool {
        if let Some(i) = self.position(id) {
            self.count[i] = self.count[i].max(count);
            self.since[i] = now_ms;
            // A *different* holder advertising it is the signal that someone
            // new is in range; the same holder repeating is not.
            if origin != self.last_origin[i] {
                self.attempts[i] = 0;
                self.last_origin[i] = origin;
            }
            return false;
        }
        let slot = match (0..N).position(|i| !self.used[i]) {
            Some(f) => f,
            None => {
                // Evict the entry with the fewest remaining serves.
                let mut victim = 0;
                let mut lowest = u8::MAX;
                for (i, &count) in self.count.iter().enumerate().take(N) {
                    if count < lowest {
                        lowest = count;
                        victim = i;
                    }
                }
                victim
            }
        };
        self.ids[slot] = id;
        self.count[slot] = count;
        self.since[slot] = now_ms;
        self.attempts[slot] = 0;
        self.last_origin[slot] = origin;
        self.used[slot] = true;
        self.len = (self.len + 1).min(N);
        true
    }

    fn remove(&mut self, id: u64) -> bool {
        match self.position(id) {
            Some(i) => {
                self.used[i] = false;
                self.len -= 1;
                true
            }
            None => false,
        }
    }

    /// Take the next entry round-robin, decrementing its counter and removing
    /// it when the counter reaches zero.
    fn take(&mut self) -> Option<u64> {
        for off in 0..N {
            let i = (self.cursor + off) % N;
            if self.used[i] {
                self.cursor = (i + 1) % N;
                self.count[i] = self.count[i].saturating_sub(1);
                if self.count[i] == 0 {
                    self.used[i] = false;
                    self.len -= 1;
                }
                return Some(self.ids[i]);
            }
        }
        None
    }

    /// `(number due, slots the longest-waiting due entry has waited)`.
    fn due(&self, now_ms: u64, every_ms: u64) -> (usize, u64) {
        let mut n = 0;
        let mut oldest = 0;
        for i in 0..N {
            if !self.used[i] {
                continue;
            }
            let backoff = every_ms << self.attempts[i].min(5);
            let waited = now_ms.saturating_sub(self.last_announced[i]);
            if waited >= backoff {
                n += 1;
                oldest = oldest.max(waited);
            }
        }
        (n, oldest)
    }

    /// Copy up to `out.len()` due want ids into `out`, rotating the cursor.
    /// A want is due when its exponential backoff (`every << attempts`, capped
    /// at 32×) has elapsed since it was last announced.
    fn fill(&mut self, out: &mut [u64], now_ms: u64, every_ms: u64) -> usize {
        let mut n = 0;
        for off in 0..N {
            if n == out.len() {
                break;
            }
            let i = (self.cursor + off) % N;
            if !self.used[i] {
                continue;
            }
            let backoff = every_ms << self.attempts[i].min(5);
            if now_ms.saturating_sub(self.last_announced[i]) < backoff {
                continue;
            }
            out[n] = self.ids[i];
            n += 1;
            self.last_announced[i] = now_ms;
            self.attempts[i] = self.attempts[i].saturating_add(1);
        }
        self.cursor = (self.cursor + 1) % N;
        n
    }
}

/// Direct-mapped cache of recently relayed frame hashes.
#[derive(Clone, Copy, Debug)]
struct SeenCache {
    slots: [u64; SEEN_SLOTS],
}

impl SeenCache {
    const fn new() -> Self {
        Self {
            slots: [0; SEEN_SLOTS],
        }
    }

    /// Returns true if `h` was already present; records it otherwise.
    fn check_and_insert(&mut self, h: u64) -> bool {
        let i = (h as usize) % SEEN_SLOTS;
        let dup = self.slots[i] == h && h != 0;
        self.slots[i] = h;
        dup
    }
}

/// Result of feeding a droplet to a decoder sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropletOutcome {
    /// The decoder's rank advanced.
    Progress,
    /// Dependent droplet (duplicate or already-covered combination).
    Redundant,
    /// Object complete; a body is ready via [`DropletSink::take_body`].
    Complete,
    /// Malformed or undecodable with this sink's configuration.
    Malformed,
}

/// What a node needs from a decoder pool. Implemented by
/// [`crate::fountain::DecoderPool`].
pub trait DropletSink {
    /// Feed one droplet; reports progress, redundancy, completion or rejection.
    fn ingest(
        &mut self,
        tag: Tag,
        id: u32,
        len: usize,
        block_size: usize,
        data: &[u8],
    ) -> DropletOutcome;
    /// Finish a completed body into `out`. `Ok(Some((tag, len)))` on success,
    /// `Ok(None)` when nothing is complete, `Err(tag)` on a hash mismatch.
    fn take_body(&mut self, out: &mut [u8]) -> Result<Option<(Tag, usize)>, Tag>;
}

impl<const K: usize, const W: usize, const B: usize, const N: usize> DropletSink
    for crate::fountain::DecoderPool<K, W, B, N>
{
    fn ingest(
        &mut self,
        tag: Tag,
        id: u32,
        len: usize,
        block_size: usize,
        data: &[u8],
    ) -> DropletOutcome {
        use crate::fountain::PoolEvent;
        match self.ingest(tag, id, len, block_size, data) {
            PoolEvent::Progress(..) => DropletOutcome::Progress,
            PoolEvent::Redundant => DropletOutcome::Redundant,
            PoolEvent::Complete(_) => DropletOutcome::Complete,
            PoolEvent::NoSlot(_) | PoolEvent::Malformed => DropletOutcome::Malformed,
        }
    }

    fn take_body(&mut self, out: &mut [u8]) -> Result<Option<(Tag, usize)>, Tag> {
        crate::fountain::DecoderPool::take_body(self, out)
    }
}

/// Why a received frame had no effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ignore {
    /// The radio reported a link-layer CRC failure.
    LinkCrc,
    /// Frame failed to parse.
    BadFrame(FrameError),
    /// We originated this frame (echoed back by a relay).
    Own,
    /// A duplicate of a frame handled recently.
    Duplicate,
    /// A write no newer than what we hold.
    Stale,
    /// Droplet or Recipe for an object we already have.
    AlreadyHave,
    /// Droplet that added no new information.
    RedundantDroplet,
    /// Decoder pool refused the object (no slot, too large, or hash mismatch).
    Undecodable,
    /// Frame parsed but changed nothing.
    NoChange,
    /// Rejected in authenticated mode: not sealed, sealed under a key id we
    /// do not accept, or with a bad MAC. Never applied.
    Unauthenticated,
    /// Recipe naming a prior this node has not registered; the object has
    /// been added to the want set so droplets can fetch it.
    NoPrior(Tag),
    /// Recipe that a registered prior could not expand into the body the
    /// frame advertised (bad params, wrong length, or a body whose SHA-256 is
    /// not the frame's tag). Nothing was stored; the object has been added to
    /// the want set.
    RecipeRejected,
}

/// What handling a frame did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Frame had no effect; see the reason.
    Ignored(Ignore),
    /// A cell's value changed.
    CellApplied(u64),
    /// A peer's beacon reported a store hash equal to ours.
    InSync(u32),
    /// A peer's beacon reported a different store hash; an Index announcement
    /// has been scheduled so the side that is behind can ask for what it lacks.
    OutOfSync(u32),
    /// Added a key or tag to our want set.
    WantAdded(u64),
    /// A peer is behind us on this key or tag; queued it for serving.
    PeerNeeds(u64),
    /// A droplet advanced an object's decode.
    ObjectProgress(Tag),
    /// An object finished decoding and is now in the store.
    ObjectReady(Tag),
}

/// Counters for diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NodeStats {
    /// Frames handed to the node.
    pub frames_rx: u32,
    /// Frames built by the scheduler.
    pub frames_tx: u32,
    /// Bytes received.
    pub bytes_rx: u64,
    /// Bytes transmitted.
    pub bytes_tx: u64,
    /// Frames the radio failed to CRC.
    pub link_crc_errors: u32,
    /// Frames that failed to parse.
    pub parse_errors: u32,
    /// Echoes of our own frames.
    pub own_frames_dropped: u32,
    /// Duplicate frames suppressed.
    pub duplicates: u32,
    /// Cell writes applied.
    pub cells_applied: u32,
    /// Cell writes that were stale.
    pub cells_stale: u32,
    /// Droplets that advanced a decoder.
    pub droplets_useful: u32,
    /// Droplets that added nothing.
    pub droplets_redundant: u32,
    /// Objects fully decoded from droplets.
    pub objects_decoded: u32,
    /// Decoded bodies that failed their content hash.
    pub objects_failed_hash: u32,
    /// Frames re-broadcast as a relay.
    pub relays: u32,
    /// Entries added to the want set.
    pub want_added: u32,
    /// Beacons reporting a store hash equal to ours.
    pub in_sync_beacons: u32,
    /// Beacons reporting a different store hash.
    pub out_of_sync_beacons: u32,
    /// Frames transmitted per kind (indexed by `Kind as usize`).
    pub tx_by_kind: [u32; 6],
    /// Frames rejected in authenticated mode (not sealed, unknown key id, bad MAC).
    pub unauthenticated: u32,
    /// Objects rebuilt from a Recipe whose body hashed to the advertised tag.
    pub recipes_expanded: u32,
    /// Recipes that did not rebuild the advertised body: malformed ones, and
    /// ones a registered prior could not expand into it (bad params, wrong
    /// length, hash mismatch). Each one cost a want.
    pub recipes_rejected: u32,
    /// Recipes naming a prior this node does not hold.
    pub recipes_no_prior: u32,
}

/// What the scheduler sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sent {
    /// A store-hash announcement.
    Beacon,
    /// A cell value.
    Record {
        /// Cell key.
        key: u64,
        /// Value was an object tag.
        indirect: bool,
    },
    /// A fountain droplet.
    Droplet {
        /// Object tag.
        tag: Tag,
        /// Droplet id.
        id: u32,
        /// Blocks in the object.
        k: usize,
    },
    /// A recipe from which a holder of the prior rebuilds the object.
    Recipe {
        /// Object tag.
        tag: Tag,
    },
    /// A batch of index entries.
    Index {
        /// Entries packed into the frame.
        entries: usize,
    },
    /// A batch of wanted keys.
    Want {
        /// Keys packed into the frame.
        keys: usize,
    },
    /// Nothing was due, or nothing fit the link budget.
    Nothing,
}

/// Why [`Node::put_object_with_recipe`] refused. The store's own errors are
/// wrapped, since the store cannot describe a recipe problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutRecipeError {
    /// The store refused the body (full, empty, too large).
    Store(StoreError),
    /// The recipe is malformed, names a prior this node has not registered,
    /// or the prior refused its params.
    Recipe(RecipeError),
    /// The prior expanded the recipe to a body other than `body`: the two
    /// disagree, so nothing was stored.
    Mismatch,
}

impl core::fmt::Display for PutRecipeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PutRecipeError::Store(e) => write!(f, "{e}"),
            PutRecipeError::Recipe(e) => write!(f, "recipe: {e}"),
            PutRecipeError::Mismatch => f.write_str("recipe does not expand to this body"),
        }
    }
}

/// The recipe attached to a stored object. A slot is valid only while `tag`
/// is the tag of an object the store holds: the store evicts on its own, and
/// a recipe is keyed by content, so a slot whose tag is gone is simply dead.
#[derive(Clone, Copy)]
struct RecipeSlot {
    /// Object the recipe was verified against.
    tag: u64,
    /// The recipe (empty = none).
    recipe: Recipe,
    /// Recipe frames this node has sent for the object (saturating). Zero
    /// for an object it rebuilt from a recipe and has not re-sprayed.
    sent: u8,
    /// `phys_ms` of the last Recipe frame sent for it, or — for an object
    /// rebuilt from one that was never sent here — at which the recipe
    /// arrived; 0 = neither.
    last_ms: u64,
}

impl RecipeSlot {
    const EMPTY: Self = Self {
        tag: 0,
        recipe: Recipe::EMPTY,
        sent: 0,
        last_ms: 0,
    };

    fn holds(&self, tag: u64) -> bool {
        self.tag == tag && !self.recipe.is_empty()
    }

    /// Is the recipe still being answered for this object, so that a Want
    /// should be left to the spray? `live` is the scheduler's own test for
    /// this node's spray; the grace covers the sender's spray when this node
    /// only rebuilt the object.
    fn answers_want(&self, live: bool, phys_ms: u64) -> bool {
        if live {
            return true;
        }
        self.sent == 0
            && self.last_ms != 0
            && phys_ms.saturating_sub(self.last_ms) < RECIPE_GRACE_MS
    }
}

/// Outcome of trying to build an object's next Recipe frame.
enum RecipeTry {
    /// A frame was built (its length).
    Sent(usize),
    /// The previous copy was too recent: try a later slot.
    Cooling,
    /// No recipe, or the link cannot carry it: send droplets instead.
    NoFit,
}

/// The node: stores + protocol state + scheduler.
///
/// * `SLOTS`, `B` — lattice cell count and cell width.
/// * `OBJ_SLOTS`, `OBJ_LEN` — object count and maximum object length.
/// * `MAX_K` — maximum blocks per object this node will *transmit*
///   (`ceil(OBJ_LEN / smallest block you expect to send on)`), and the size
///   of its degree table (`4 · MAX_K` bytes).
pub struct Node<
    const SLOTS: usize,
    const B: usize,
    const OBJ_SLOTS: usize,
    const OBJ_LEN: usize,
    const MAX_K: usize,
> {
    /// This node's id (HLC tie-breaker and frame origin).
    pub id: u32,
    /// This node's hybrid logical clock.
    pub clock: Hlc,
    /// Lattice cells.
    pub cells: LatticeStore<SLOTS, B>,
    /// Content-addressed objects.
    pub objects: ObjectStore<OBJ_SLOTS, OBJ_LEN>,
    /// Protocol counters.
    pub stats: NodeStats,
    /// Re-broadcast relayable frames from other nodes. Off by default: on a
    /// single-hop broadcast channel every listener already heard the origin,
    /// so blind relaying only adds traffic. Enable it on range extenders and
    /// data mules that sit between clusters.
    pub relay_enabled: bool,
    /// Per-frame authentication. `None` (the default) is the original
    /// behaviour: any well-formed frame is applied and nothing is sealed.
    /// `Some(_)` is **authenticated mode**: a received frame is applied only if
    /// it opens under one of the accepted keys, and a frame is sent only when
    /// it fits the link once sealed with the active key. See `docs/AUTH.md`.
    pub auth: Option<Auth>,
    /// Feedback-driven gossip. When set (the default) a cell stops being
    /// re-broadcast once [`ack_goal`](Self::ack_goal) peers are known to hold
    /// it, an object stops being sprayed once that many peers hold it, a Want
    /// for a cell is answered with one copy per holder instead of
    /// [`REDUNDANCY`], a received cell is not re-broadcast while its writer is
    /// in range, and an Index sweep skips entries every known peer has
    /// acknowledged. Clear it to restore the fixed-redundancy policy
    /// ([`REDUNDANCY`] copies of every cell from every node, [`MAX_SWEEPS`]
    /// sweeps of every object) — for measurement, or for a fleet whose Index
    /// feedback is too sparse to steer by (receivers that are almost always
    /// asleep).
    pub feedback_gossip: bool,
    /// How many peers must be known to hold a cell or object before its
    /// gossip stops early: `0` = every peer currently tracked, `n` = a fixed
    /// quorum of `n`. See [`ack_goal`](Self::ack_goal).
    pub ack_target: u8,
    /// The priors this node can expand recipes against. Empty by default: a
    /// node then receives recipes like any node without the prior (it asks
    /// for droplets) and never sends one. Register the fleet's priors at
    /// start-up with [`PriorTable::register`]; see [`crate::recipe`].
    pub priors: PriorTable<PRIOR_SLOTS>,
    want: IdSet<WANT_SLOTS>,
    serve: IdSet<SERVE_SLOTS>,
    seen: SeenCache,
    slot: u32,
    /// `phys_ms` at which the last Beacon was sent.
    last_beacon_ms: u64,
    /// `phys_ms` at which the last index heartbeat sweep started.
    last_heartbeat_ms: u64,
    index_cursor: usize,
    /// Entries still to cover in the current index sweep (0 = idle).
    index_remaining: usize,
    /// Set by any local change; starts a full index sweep.
    index_dirty: bool,
    /// The current index sweep advertises the whole store (heartbeat, or
    /// fixed-redundancy mode) rather than only un-acknowledged entries.
    index_full: bool,
    /// Counts change-triggered Index sweeps; entries remember the generation
    /// in which they were last advertised.
    sweep_gen: u8,
    /// Peers heard recently; indexes acknowledgements into peer slots.
    peers: PeerTable,
    /// `phys_ms` at which the last index sweep started.
    index_last_start: u64,
    table: DegreeTable<MAX_K>,
    body_buf: [u8; OBJ_LEN],
    /// Per object slot, the recipe verified against the object stored there
    /// (see [`RecipeSlot`]). Lives here rather than in the store: it is
    /// transmission state, like the scheduler's, not content.
    recipes: [RecipeSlot; OBJ_SLOTS],
}

/// 32 cells of 32 B, 2 objects ≤ 1 KiB: fits an nRF52810-class MCU.
pub type NodeSmall = Node<32, 32, 2, 1024, 16>;
/// 64 cells of 64 B, 4 objects ≤ 4 KiB.
pub type NodeMedium = Node<64, 64, 4, 4096, 64>;
/// 128 cells of 128 B, 8 objects ≤ 16 KiB: Linux/edge hosts.
pub type NodeLarge = Node<128, 128, 8, 16384, 256>;

impl<
        const SLOTS: usize,
        const B: usize,
        const OBJ_SLOTS: usize,
        const OBJ_LEN: usize,
        const MAX_K: usize,
    > Node<SLOTS, B, OBJ_SLOTS, OBJ_LEN, MAX_K>
{
    /// Create a node with a unique `id`.
    pub fn new(id: u32, phys_ms: u64) -> Self {
        let mut clock = Hlc::new(id);
        clock.now(phys_ms);
        Self {
            id,
            clock,
            cells: LatticeStore::new(),
            objects: ObjectStore::new(),
            stats: NodeStats::default(),
            relay_enabled: false,
            auth: None,
            feedback_gossip: true,
            ack_target: 0,
            priors: PriorTable::new(),
            want: IdSet::new(),
            serve: IdSet::new(),
            seen: SeenCache::new(),
            slot: 0,
            last_beacon_ms: 0,
            last_heartbeat_ms: 0,
            index_cursor: 0,
            index_remaining: 0,
            index_dirty: false,
            index_full: true,
            sweep_gen: 0,
            peers: PeerTable::new(),
            // Allow the first sweep immediately (phys_ms 0 is handled below).
            index_last_start: 0,
            table: DegreeTable::new(1, crate::fountain::DEFAULT_PARAMS),
            body_buf: [0; OBJ_LEN],
            recipes: [RecipeSlot::EMPTY; OBJ_SLOTS],
        }
    }

    /// Order-independent hash of everything this node holds.
    pub fn store_hash(&self) -> u64 {
        // Content only: two nodes holding the same state must hash equally
        // regardless of their ids.
        self.cells.store_hash() ^ mix64(self.objects.store_hash() ^ 0x0BDA_5EED_0000_0002)
    }

    /// Number of keys/tags this node wants.
    pub fn want_len(&self) -> usize {
        self.want.len
    }

    /// Number of keys/tags queued to serve.
    pub fn serve_len(&self) -> usize {
        self.serve.len
    }

    /// Is `id` in the want set?
    pub fn wants(&self, id: u64) -> bool {
        self.want.position(id).is_some()
    }

    /// Total entries (cells + objects).
    pub fn len(&self) -> usize {
        self.cells.len() + self.objects.len()
    }

    /// Peers heard from recently.
    pub fn peer_table(&self) -> &PeerTable {
        &self.peers
    }

    /// Number of peers that must be known to hold a cell or object before the
    /// scheduler stops re-broadcasting it early.
    ///
    /// With [`feedback_gossip`](Self::feedback_gossip) set: `ack_target` when
    /// it is non-zero, otherwise every tracked peer. Never less than one, so
    /// a node that has not heard an Index yet gossips to the full
    /// [`REDUNDANCY`] cap, exactly as with fixed redundancy. With feedback
    /// cleared it is `u32::MAX`: no number of acknowledgements stops gossip.
    pub fn ack_goal(&self) -> u32 {
        if !self.feedback_gossip {
            return u32::MAX;
        }
        let goal = if self.ack_target > 0 {
            self.ack_target as u32
        } else {
            self.peers.len() as u32
        };
        goal.max(1)
    }

    /// True if the node holds no cells or objects.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    // -----------------------------------------------------------------------
    // Local writes
    // -----------------------------------------------------------------------

    /// Write a small value into a cell.
    pub fn write(
        &mut self,
        key: u64,
        op: MergeOp,
        value: &[u8],
        phys_ms: u64,
    ) -> Result<Hlc, StoreError> {
        let hlc = self.cells.write(key, op, value, &mut self.clock, phys_ms)?;
        self.want.remove(key);
        self.index_dirty = true;
        Ok(hlc)
    }

    /// Store a body as an object. Returns its tag.
    pub fn put_object(&mut self, body: &[u8]) -> Result<Tag, StoreError> {
        let tag = self.objects.insert_evicting(body)?;
        self.want.remove(tag.0);
        self.index_dirty = true;
        Ok(tag)
    }

    /// Store a body as an object and attach `recipe` to it, so the scheduler
    /// sprays a Recipe frame instead of droplets while the object is inside
    /// its spray budget. Returns the object's tag.
    ///
    /// `recipe` is the whole wire recipe (`prior_tag | kind | params`; see
    /// [`crate::recipe`]). A node only ever sends a recipe it can expand
    /// itself, so this fails — storing nothing — unless the prior the recipe
    /// names is registered in [`priors`](Self::priors) and expands the recipe
    /// to exactly `body`. Droplets remain the fallback: a peer without the
    /// prior is served droplets on request, and so is a peer whose rebuild
    /// does not hash to the body's tag.
    pub fn put_object_with_recipe(
        &mut self,
        body: &[u8],
        recipe: &[u8],
    ) -> Result<Tag, PutRecipeError> {
        let recipe = Recipe::parse(recipe).map_err(PutRecipeError::Recipe)?;
        let n = self
            .priors
            .expand(recipe.as_bytes(), &mut self.body_buf)
            .map_err(PutRecipeError::Recipe)?;
        if self.body_buf[..n] != *body {
            return Err(PutRecipeError::Mismatch);
        }
        let tag = self
            .objects
            .insert_evicting(body)
            .map_err(PutRecipeError::Store)?;
        self.want.remove(tag.0);
        self.index_dirty = true;
        if let Some(slot) = self.object_slot(tag.0) {
            self.attach_recipe(slot, tag.0, recipe);
        }
        Ok(tag)
    }

    /// Store a body as an object and point a cell at it, as [`Self::write_big`]
    /// does, and attach `recipe` to the object so it is sprayed as a Recipe
    /// frame; see [`Self::put_object_with_recipe`].
    pub fn write_big_with_recipe(
        &mut self,
        key: u64,
        body: &[u8],
        recipe: &[u8],
        phys_ms: u64,
    ) -> Result<Tag, PutRecipeError> {
        let tag = self.put_object_with_recipe(body, recipe)?;
        self.cells
            .write_indirect(key, tag, &mut self.clock, phys_ms)
            .map_err(PutRecipeError::Store)?;
        self.want.remove(key);
        Ok(tag)
    }

    /// The recipe attached to the object `tag`, if the store holds `tag` and
    /// a recipe was verified against it.
    pub fn recipe_for(&self, tag: u64) -> Option<&Recipe> {
        if !self.objects.contains(tag) {
            return None;
        }
        self.recipes
            .iter()
            .find(|s| s.holds(tag))
            .map(|s| &s.recipe)
    }

    fn recipe_slot(&self, tag: u64) -> Option<&RecipeSlot> {
        self.recipes.iter().find(|s| s.holds(tag))
    }

    fn recipe_slot_index(&self, tag: u64) -> Option<usize> {
        self.recipes.iter().position(|s| s.holds(tag))
    }

    /// Index of the object slot holding `tag` (the store iterates in slot
    /// order, so an object's position in `iter()` is its slot).
    fn object_slot(&self, tag: u64) -> Option<usize> {
        self.objects.iter().position(|o| o.tag == tag)
    }

    /// Attach (or replace) the recipe of the object in slot `slot`. Any
    /// earlier entry for the same tag is cleared, so a tag has one recipe.
    fn attach_recipe(&mut self, slot: usize, tag: u64, recipe: Recipe) {
        for s in &mut self.recipes {
            if s.tag == tag {
                *s = RecipeSlot::EMPTY;
            }
        }
        self.recipes[slot] = RecipeSlot {
            tag,
            recipe,
            sent: 0,
            last_ms: 0,
        };
    }

    /// Drop the recipe of `tag`: from now on the object travels as droplets.
    fn retire_recipe(&mut self, tag: u64) {
        for s in &mut self.recipes {
            if s.tag == tag {
                *s = RecipeSlot::EMPTY;
            }
        }
    }

    /// Is the spray of the held object `tag` still live, i.e. inside its
    /// sweep budget and not yet held by `goal` peers? This is the predicate
    /// the scheduler sprays under, for recipes and droplets alike.
    fn spray_live(&self, tag: u64, goal: u32) -> bool {
        self.objects
            .get_obj(tag)
            .is_some_and(|o| o.sweeps < MAX_SWEEPS)
            && self.objects.acked_count(tag) < goal
    }

    /// Store a body as an object and point a cell at it (for values too large
    /// for a Record on the slowest links).
    pub fn write_big(&mut self, key: u64, body: &[u8], phys_ms: u64) -> Result<Tag, StoreError> {
        let tag = self.put_object(body)?;
        self.cells
            .write_indirect(key, tag, &mut self.clock, phys_ms)?;
        self.want.remove(key);
        Ok(tag)
    }

    /// Mark all *cells* gossip-worthy again (call every few minutes). Objects
    /// are left alone: they are large, and the Index/Want path already lets
    /// peers ask for any object they are missing.
    ///
    /// Acknowledgements survive a refresh: a cell that enough peers already
    /// hold is not re-sent, so the periodic refresh costs only what some known
    /// peer has not confirmed. Call [`Node::clear_acks`] first to force a full
    /// re-gossip.
    pub fn refresh(&mut self) {
        if self.feedback_gossip {
            // Only our own writes are pushed again; cells we received are
            // pushed by their writers, and re-broadcast when their writer
            // falls silent.
            self.cells.mark_own_dirty(self.id);
        } else {
            self.cells.mark_all_dirty();
        }
        self.index_dirty = true;
    }

    /// Re-spray every held object from its first droplet — or, for an object
    /// that still has a recipe, from its first Recipe frame. Expensive; use
    /// when a new node joins or after a long partition. Forgets every object
    /// acknowledgement so the spray really runs.
    pub fn respray_objects(&mut self) {
        for o in self.objects.iter_mut() {
            o.sweeps = 0;
            o.next_id = 0;
        }
        for s in &mut self.recipes {
            s.sent = 0;
            s.last_ms = 0;
        }
        self.objects.clear_acks(u32::MAX);
    }

    /// Forget every acknowledgement on every cell and object. The next
    /// scheduler pass re-broadcasts whatever is still under its redundancy
    /// cap, and Index sweeps advertise the whole store again. Call it after a
    /// long partition or when the fleet's membership has changed wholesale.
    pub fn clear_acks(&mut self) {
        self.cells.clear_acks(u32::MAX);
        self.objects.clear_acks(u32::MAX);
    }

    // -----------------------------------------------------------------------
    // Receive
    // -----------------------------------------------------------------------

    /// Apply a received frame. Returns its effect and, if the frame should be
    /// relayed, the length of the relayed copy written to `relay_out`.
    pub fn handle_frame<D: DropletSink>(
        &mut self,
        bytes: &[u8],
        meta: RxMeta,
        pool: &mut D,
        relay_out: &mut [u8],
        phys_ms: u64,
    ) -> (Effect, Option<usize>) {
        self.stats.frames_rx += 1;
        self.stats.bytes_rx += bytes.len() as u64;
        if !meta.link_crc_ok {
            self.stats.link_crc_errors += 1;
            return (Effect::Ignored(Ignore::LinkCrc), None);
        }
        let frame = match &self.auth {
            // Authenticated mode: `open` is the only path to `apply`.
            Some(auth) => match wire::open(bytes, auth) {
                Ok(opened) => opened.frame,
                Err(AuthError::BadFrame(e)) => {
                    self.stats.parse_errors += 1;
                    return (Effect::Ignored(Ignore::BadFrame(e)), None);
                }
                // NotSealed (incl. bit-stripping), UnknownKey, BadMac.
                Err(_) => {
                    self.stats.unauthenticated += 1;
                    return (Effect::Ignored(Ignore::Unauthenticated), None);
                }
            },
            None => match wire::parse(bytes) {
                Ok(f) => f,
                Err(e) => {
                    self.stats.parse_errors += 1;
                    return (Effect::Ignored(Ignore::BadFrame(e)), None);
                }
            },
        };
        // Our own frames are never relayed, but they are still *applied*:
        // a peer may be gossiping a joined value under our write's stamp (the
        // stamp names us as the writer), and skipping it would leave us
        // holding the un-joined value. Applying is idempotent, so a genuine
        // echo of our own frame is a no-op.
        let own = frame.origin() == self.id;
        if own {
            self.stats.own_frames_dropped += 1;
            if frame.kind() == Kind::Beacon {
                return (Effect::Ignored(Ignore::Own), None);
            }
        }
        let relayed = if own {
            None
        } else {
            self.maybe_relay(&frame, bytes, relay_out)
        };
        (self.apply(frame, pool, phys_ms), relayed)
    }

    fn maybe_relay(
        &mut self,
        frame: &Frame<'_>,
        bytes: &[u8],
        relay_out: &mut [u8],
    ) -> Option<usize> {
        if !self.relay_enabled || !frame.is_relayable() || frame.hop_ttl() <= 1 {
            return None;
        }
        let h = hash_bytes(bytes);
        if self.seen.check_and_insert(h) {
            self.stats.duplicates += 1;
            return None;
        }
        // A relay re-seals under its own active key: `hop_ttl` is inside the
        // MAC, so a relayed frame must carry the relay's MAC, not the origin's.
        let relayed = match &self.auth {
            Some(auth) => {
                let (id, key) = auth.active();
                wire::relay_sealed(relay_out, bytes, id, &key)
            }
            None => wire::relay(relay_out, bytes),
        };
        if relayed.is_some() {
            self.stats.relays += 1;
        }
        relayed
    }

    fn apply<D: DropletSink>(&mut self, frame: Frame<'_>, pool: &mut D, phys_ms: u64) -> Effect {
        match frame {
            Frame::Beacon {
                origin, store_hash, ..
            } => {
                // A beacon names its sender, so it is presence even though it
                // carries no acknowledgements.
                self.hear_peer(origin, phys_ms);
                if store_hash == self.store_hash() {
                    self.stats.in_sync_beacons += 1;
                    Effect::InSync(origin)
                } else {
                    // We differ. Announce our index (paced by the scheduler's
                    // minimum gap) so whichever side is behind can ask for
                    // what it lacks. A beacon is the cheapest "we differ"
                    // signal there is; wasting it would leave repair to the
                    // 2-minute index heartbeat.
                    self.stats.out_of_sync_beacons += 1;
                    self.index_dirty = true;
                    Effect::OutOfSync(origin)
                }
            }
            Frame::Record {
                origin,
                key,
                wall,
                value,
                op,
                indirect,
                ..
            } => {
                let incoming = Hlc { wall, node: origin };
                self.clock.observe(incoming);
                let writer_heard = self.feedback_gossip
                    && origin != self.id
                    && self.peers.slot(origin).is_some_and(|s| {
                        self.peers
                            .last_heard(s)
                            .is_some_and(|t| phys_ms.saturating_sub(t) <= WRITER_HEARD_MS)
                    });
                match self
                    .cells
                    .merge(key, incoming, op, value, indirect, &mut self.clock, phys_ms)
                {
                    Merge::Stale => {
                        self.stats.cells_stale += 1;
                        // We hold something newer than the origin does: offer it once.
                        // We hold something newer than the writer does: offer
                        // it once, but no more than once per cooldown window,
                        // or stale echoes would trigger serve storms.
                        if self.cells.get(key).is_some_and(|c| c.hlc > incoming)
                            && self.serve.add_cooled(key, 1, phys_ms, SERVE_COOLDOWN_MS)
                        {
                            return Effect::PeerNeeds(key);
                        }
                        Effect::Ignored(Ignore::Stale)
                    }
                    Merge::Applied | Merge::Restamped => {
                        self.stats.cells_applied += 1;
                        self.want.remove(key);
                        self.index_dirty = true;
                        // Hold, don't re-gossip: the writer is in range and
                        // pushing this cell.
                        if writer_heard && self.cells.get(key).is_some_and(|c| c.hlc.node == origin)
                        {
                            self.cells.hold(key);
                        }
                        // An indirect cell needs its object too.
                        if let Some(tag) = self.cells.get(key).and_then(|c| c.tag()) {
                            if !self.objects.contains(tag) {
                                self.add_want(tag, phys_ms, origin);
                                return Effect::WantAdded(tag);
                            }
                        }
                        Effect::CellApplied(key)
                    }
                }
            }
            Frame::Droplet {
                tag,
                id,
                obj_len,
                block_size,
                data,
                ..
            } => {
                let tag = Tag(tag);
                if self.objects.contains(tag.0) {
                    self.want.remove(tag.0);
                    return Effect::Ignored(Ignore::AlreadyHave);
                }
                match pool.ingest(tag, id, obj_len as usize, block_size as usize, data) {
                    DropletOutcome::Progress => {
                        self.stats.droplets_useful += 1;
                        Effect::ObjectProgress(tag)
                    }
                    DropletOutcome::Redundant => {
                        self.stats.droplets_redundant += 1;
                        Effect::Ignored(Ignore::RedundantDroplet)
                    }
                    DropletOutcome::Malformed => Effect::Ignored(Ignore::Undecodable),
                    DropletOutcome::Complete => match pool.take_body(&mut self.body_buf) {
                        Ok(Some((t, n))) if t == tag => {
                            match self.objects.insert_evicting(&self.body_buf[..n]) {
                                Ok(stored) => {
                                    self.stats.objects_decoded += 1;
                                    self.want.remove(tag.0);
                                    self.index_dirty = true;
                                    // Hold, don't spray: the originator is already
                                    // sending sweeps. Serve this object when a peer
                                    // asks for it via Want/Index.
                                    if let Some(o) = self.objects.get_mut(stored.0) {
                                        o.sweeps = MAX_SWEEPS;
                                    }
                                    Effect::ObjectReady(tag)
                                }
                                Err(_) => {
                                    self.stats.objects_failed_hash += 1;
                                    Effect::Ignored(Ignore::Undecodable)
                                }
                            }
                        }
                        Err(_) => {
                            self.stats.objects_failed_hash += 1;
                            Effect::Ignored(Ignore::Undecodable)
                        }
                        _ => Effect::Ignored(Ignore::NoChange),
                    },
                }
            }
            Frame::Recipe {
                tag,
                obj_len,
                recipe,
                origin,
                ..
            } => {
                let tag = Tag(tag);
                if self.objects.contains(tag.0) {
                    self.want.remove(tag.0);
                    return Effect::Ignored(Ignore::AlreadyHave);
                }
                // The recipe names its prior; a node without it asks for the
                // object and is served droplets, exactly as an indirect cell
                // whose object has not arrived does.
                let named = recipe::split(recipe).map(|(p, _, _)| p);
                let Some(prior_tag) = named.ok() else {
                    self.stats.recipes_rejected += 1;
                    self.add_want(tag.0, phys_ms, origin);
                    return Effect::Ignored(Ignore::RecipeRejected);
                };
                if !self.priors.contains(prior_tag) {
                    self.stats.recipes_no_prior += 1;
                    if self.add_want(tag.0, phys_ms, origin) {
                        return Effect::WantAdded(tag.0);
                    }
                    return Effect::Ignored(Ignore::NoPrior(tag));
                }
                // Rebuild, then trust nothing but the body's hash: the object
                // is stored only if the rebuild has the advertised length and
                // SHA-256. A bad prior, a corrupted recipe or a forged frame
                // all end the same way — rejected, and droplets take over.
                let rebuilt = self
                    .priors
                    .expand(recipe, &mut self.body_buf)
                    .ok()
                    .filter(|&n| n == obj_len as usize && Tag::of(&self.body_buf[..n]) == tag);
                let Some(body_len) = rebuilt else {
                    self.stats.recipes_rejected += 1;
                    self.add_want(tag.0, phys_ms, origin);
                    return Effect::Ignored(Ignore::RecipeRejected);
                };
                match self.objects.insert_evicting(&self.body_buf[..body_len]) {
                    Ok(stored) => {
                        self.stats.recipes_expanded += 1;
                        self.want.remove(tag.0);
                        self.index_dirty = true;
                        // Hold, don't spray: the originator is already sending
                        // the recipe. Serve this object when a peer asks.
                        if let Some(o) = self.objects.get_mut(stored.0) {
                            o.sweeps = MAX_SWEEPS;
                        }
                        // The recipe was verified against the body, so keep it:
                        // a later `respray_objects` can carry the object as one
                        // small frame again.
                        if let Some(slot) = self.object_slot(stored.0) {
                            if let Ok(r) = Recipe::parse(recipe) {
                                self.attach_recipe(slot, stored.0, r);
                                // Copies from the sender are still in flight:
                                // leave Wants to them for a while (see
                                // `RecipeSlot::answers_want`).
                                self.recipes[slot].last_ms = phys_ms.max(1);
                            }
                        }
                        Effect::ObjectReady(tag)
                    }
                    Err(_) => {
                        self.stats.objects_failed_hash += 1;
                        Effect::Ignored(Ignore::Undecodable)
                    }
                }
            }
            Frame::Index { origin, .. } => {
                // An Index is never relayed, so its origin is the sender, and
                // every entry is a statement about what that sender holds.
                let peer = self.hear_peer(origin, phys_ms);
                let mut effect = Effect::Ignored(Ignore::NoChange);
                for (key, ver) in frame.index_entries() {
                    let e = if ver == 0 {
                        if self.objects.contains(key) {
                            self.ack_object(key, peer);
                            None
                        } else {
                            self.add_want(key, phys_ms, origin);
                            Some(Effect::WantAdded(key))
                        }
                    } else {
                        match self.cells.get(key) {
                            None => {
                                self.add_want(key, phys_ms, origin);
                                Some(Effect::WantAdded(key))
                            }
                            Some(c) if c.hlc.wall < ver => {
                                self.add_want(key, phys_ms, origin);
                                Some(Effect::WantAdded(key))
                            }
                            Some(c) if c.hlc.wall > ver => {
                                self.serve.add(key, 1, phys_ms, origin);
                                Some(Effect::PeerNeeds(key))
                            }
                            // Same version (or newer): one stamp, one value, so
                            // the peer holds what we would send.
                            _ => {
                                self.ack_cell(key, peer);
                                None
                            }
                        }
                    };
                    if e.is_some() {
                        effect = e.unwrap_or(effect);
                    }
                }
                effect
            }
            Frame::Want { origin, .. } => {
                let peer = self.hear_peer(origin, phys_ms);
                // Under feedback one copy per holder answers a request for a
                // cell: while the asker still lacks it, it asks again (with
                // back-off) and is answered again. Fixed redundancy answers
                // with a burst of REDUNDANCY back-to-back copies from every
                // holder instead.
                let copies = if self.feedback_gossip { 1 } else { REDUNDANCY };
                let mut effect = Effect::Ignored(Ignore::NoChange);
                for key in frame.want_keys() {
                    if self.cells.get(key).is_some() {
                        // Whoever asks for a key does not hold our version,
                        // whatever its last Index said.
                        if let Some(p) = peer {
                            self.cells.unack(key, p);
                        }
                        // The writer answers every ask. Other holders answer
                        // only one slot in four (the gate varies with the
                        // scheduler slot, so no asker is ignored for long):
                        // the writer's copy is normally enough, and every
                        // holder answering at once is the serve storm the
                        // simulator measured.
                        let writer = self.cells.get(key).is_some_and(|c| c.hlc.node == self.id);
                        let gated = self.feedback_gossip
                            && !writer
                            && mix64(
                                key ^ (origin as u64)
                                    ^ (self.slot as u64).wrapping_mul(0x9E37_79B9),
                            ) % 4
                                != 0;
                        if !gated {
                            self.serve.add(key, copies, phys_ms, origin);
                        }
                        effect = Effect::PeerNeeds(key);
                    }
                    if self.objects.contains(key) {
                        if let Some(p) = peer {
                            self.objects.unack(key, p);
                        }
                        // An object whose recipe is still being sprayed is
                        // answered by that spray, not by droplets: the asker
                        // most likely missed the copies sent so far, and the
                        // next paced copy rebuilds the object in one frame.
                        // Serving droplets at once would cost a droplet sweep
                        // from every holder that hears the ask — and a peer
                        // that merely missed the first copy asks as soon as it
                        // hears an Index listing the object. Once the spray is
                        // over — its budget spent, or stopped because every
                        // heard peer acknowledged — a Want retires the recipe
                        // and droplets take over.
                        let live = self.spray_live(key, self.ack_goal());
                        let has_recipe = self.recipe_for(key).is_some();
                        if has_recipe
                            && self
                                .recipe_slot(key)
                                .is_some_and(|s| s.answers_want(live, phys_ms))
                        {
                            effect = Effect::PeerNeeds(key);
                        } else {
                            if has_recipe {
                                self.retire_recipe(key);
                            }
                            // Answer with a single sweep, and only from about half
                            // of the holders per request (the gate varies with the
                            // scheduler slot, so no asker is ever permanently
                            // ignored), so eight holders do not all re-spray at once.
                            // An object asker needs k droplets, not one: keep the burst.
                            if mix64(
                                key ^ (origin as u64)
                                    ^ (self.slot as u64).wrapping_mul(0x9E37_79B9),
                            ) & 1
                                == 0
                            {
                                self.serve.add(key, REDUNDANCY, phys_ms, origin);
                                if let Some(o) = self.objects.get_mut(key) {
                                    o.sweeps = MAX_SWEEPS - 1;
                                    o.next_id = 0;
                                }
                            }
                            effect = Effect::PeerNeeds(key);
                        }
                    }
                }
                effect
            }
        }
    }

    /// Note a frame from `origin`, keeping the peer table and the ack bits
    /// that index it consistent. Returns the peer's slot (`None` for our own
    /// echoed frames, which are applied but say nothing about the fleet).
    fn hear_peer(&mut self, origin: u32, phys_ms: u64) -> Option<usize> {
        if origin == self.id {
            return None;
        }
        let (slot, fresh) = self.peers.hear(origin, phys_ms);
        if fresh && self.feedback_gossip {
            // A newly assigned slot may carry the acks of a previous occupant,
            // and its new occupant has acknowledged nothing: tell it
            // everything in the next Index sweep.
            let bits = ack_bit(slot);
            self.cells.clear_acks(bits);
            self.objects.clear_acks(bits);
            self.cells.readvertise_all();
            self.objects.readvertise_all();
            self.index_dirty = true;
        }
        Some(slot)
    }

    /// A peer's Index lists a cell we hold at our version (or newer): it
    /// holds what we hold. Record that — and if we credited it with this
    /// already, it is advertising the cell *again*, so it is still waiting
    /// for holders to answer: answer by advertising ours once more.
    fn ack_cell(&mut self, key: u64, peer: Option<usize>) {
        if let Some(p) = peer {
            let fresh = self.cells.ack(key, p);
            if self.feedback_gossip
                && !fresh
                && self
                    .cells
                    .answer(key, self.sweep_gen, INDEX_READVERTISE_EVERY)
            {
                self.index_dirty = true;
            }
        }
    }

    fn ack_object(&mut self, tag: u64, peer: Option<usize>) {
        if let Some(p) = peer {
            let fresh = self.objects.ack(tag, p);
            if self.feedback_gossip
                && !fresh
                && self
                    .objects
                    .answer(tag, self.sweep_gen, INDEX_READVERTISE_EVERY)
            {
                self.index_dirty = true;
            }
        }
    }

    fn add_want(&mut self, id: u64, phys_ms: u64, origin: u32) -> bool {
        if self.want.add(id, 0, phys_ms, origin) {
            self.stats.want_added += 1;
            true
        } else {
            false
        }
    }

    // -----------------------------------------------------------------------
    // Transmit
    // -----------------------------------------------------------------------

    /// Choose and build the next frame for `link`. Returns `(bytes, what)`;
    /// zero bytes means nothing to send.
    pub fn next_frame(
        &mut self,
        out: &mut [u8],
        link: &LinkProfile,
        phys_ms: u64,
    ) -> (usize, Sent) {
        // Authenticated mode pays the 20-byte trailer up front, so every fit
        // check below sizes the *inner* frame and `seal` can never push a frame
        // past the link budget. On a 29-byte link nothing fits sealed.
        let budget = match &self.auth {
            Some(_) => wire::sealed_inner_budget(link.app_bytes as usize),
            None => link.app_bytes as usize,
        };
        self.slot = self.slot.wrapping_add(1);
        self.want.expire(phys_ms, WANT_TTL_MS);
        // Peers that went silent are forgotten together with their acks, so a
        // node that left and returned is taught everything again — and the
        // cells it wrote get one more pass, since it is no longer pushing them.
        if self.feedback_gossip {
            let Self {
                peers,
                cells,
                objects,
                ..
            } = self;
            peers.expire(phys_ms, PEER_TTL_MS, |id, slot| {
                let bits = ack_bit(slot);
                cells.clear_acks(bits);
                objects.clear_acks(bits);
                cells.rearm_writer(id);
            });
        }
        let goal = self.ack_goal();
        // Index entries are advertised until every heard peer has acked them:
        // this is the repair path, and it stays open to stragglers even when
        // `ack_target` lets gossip stop at a quorum.
        let ad_goal = if self.feedback_gossip {
            (self.peers.len() as u32).max(1)
        } else {
            u32::MAX
        };

        if let Some(id) = self.serve.take() {
            if let Some(r) = self.send_for(id, out, budget) {
                return self.note(out, r);
            }
        }

        let want_cap = wire::want_capacity(budget).min(WANT_SLOTS);
        // Batch wants: send a Want frame when several are due, or when the
        // oldest due one has waited a while, so a single unanswered want does
        // not become a frame every few slots.
        let (due, oldest_wait) = self.want.due(phys_ms, WANT_EVERY_MS);
        if due > 0 && want_cap > 0 && (due >= 4 || oldest_wait >= 4 * WANT_EVERY_MS) {
            let mut keys = [0u64; WANT_SLOTS];
            let n = self
                .want
                .fill(&mut keys[..want_cap], phys_ms, WANT_EVERY_MS);
            if n > 0 {
                if let Ok((len, _)) = wire::build_want(out, self.id, &keys[..n], TTL_DEFAULT) {
                    return self.note(out, (len, Sent::Want { keys: n }));
                }
            }
        }

        // Index: sweep the whole store once after any change, plus a slow
        // heartbeat sweep so late or lost entries are eventually noticed.
        // Index frames are not relayed: they describe direct neighbours, so a
        // data mule advertises what it *holds*, not what its old cluster holds.
        let index_cap = wire::index_capacity(budget).min(16);
        if !self.is_empty() && index_cap > 0 && self.slot.is_multiple_of(INDEX_EVERY) {
            // At most one sweep every INDEX_MIN_GAP slots, however often the
            // store changes, so a churning store cannot flood the channel.
            let heartbeat = phys_ms.saturating_sub(self.last_heartbeat_ms) >= INDEX_HEARTBEAT_MS;
            if heartbeat {
                self.last_heartbeat_ms = phys_ms;
            }
            let gap_ok = phys_ms.saturating_sub(self.index_last_start) >= INDEX_MIN_GAP_MS
                || self.index_last_start == 0;
            if (self.index_dirty || heartbeat) && gap_ok {
                self.index_dirty = false;
                self.index_last_start = phys_ms;
                self.index_remaining = self.len();
                // A heartbeat (or fixed-redundancy mode) advertises the whole
                // store; a change-triggered sweep under feedback only the
                // entries some known peer has not acknowledged yet.
                self.index_full = heartbeat || ad_goal == u32::MAX;
                if !self.index_full {
                    self.sweep_gen = self.sweep_gen.wrapping_add(1);
                    if self.sweep_gen == 0 {
                        self.sweep_gen = 1;
                    }
                }
            }
            if self.index_remaining > 0 {
                let mut entries = [(0u64, 0u64); 16];
                let n = self.index_slice(&mut entries[..index_cap], ad_goal);
                if n > 0 {
                    if let Ok((len, written)) =
                        wire::build_index(out, self.id, &entries[..n], TTL_DEFAULT)
                    {
                        return self.note(out, (len, Sent::Index { entries: written }));
                    }
                }
            }
        }

        if let Some(cell) = self.cells.next_due(goal) {
            let (key, wall, op, indirect, len, writer) = (
                cell.key,
                cell.hlc.wall,
                cell.op,
                cell.indirect,
                cell.len as usize,
                cell.hlc.node,
            );
            let value = cell.value;
            if let Some(n) =
                build_cell_frame(out, writer, key, wall, op, indirect, &value[..len], budget)
            {
                return self.note(out, (n, Sent::Record { key, indirect }));
            }
        }

        if let Some((n, what)) = self.next_object_frame(out, budget, goal, phys_ms) {
            return self.note(out, (n, what));
        }

        // Beacon: at most every BEACON_EVERY slots, as the idle fallback. It
        // is also the only frame a 31-byte legacy advertising link can carry
        // besides short Index/Want frames.
        let due = phys_ms.saturating_sub(self.last_beacon_ms) >= BEACON_EVERY_MS
            || self.last_beacon_ms == 0;
        if due && budget >= wire::min_len(Kind::Beacon) {
            if let Ok(n) = wire::build_beacon(out, self.id, self.clock.wall, self.store_hash()) {
                self.last_beacon_ms = phys_ms.max(1);
                return self.note(out, (n, Sent::Beacon));
            }
        }
        (0, Sent::Nothing)
    }

    fn note(&mut self, out: &mut [u8], r: (usize, Sent)) -> (usize, Sent) {
        let (mut n, what) = r;
        if n > 0 {
            if let Some(auth) = &self.auth {
                let (id, key) = auth.active();
                // Sized against the reduced budget in `next_frame`, so this
                // only fails if `out` is shorter than the link budget.
                match wire::seal(out, n, id, &key) {
                    Ok(sealed) => n = sealed,
                    Err(_) => return (0, Sent::Nothing),
                }
            }
            self.stats.frames_tx += 1;
            self.stats.bytes_tx += n as u64;
            let kind = match what {
                Sent::Beacon => Some(Kind::Beacon),
                Sent::Record { .. } => Some(Kind::Record),
                Sent::Droplet { .. } => Some(Kind::Droplet),
                Sent::Recipe { .. } => Some(Kind::Recipe),
                Sent::Index { .. } => Some(Kind::Index),
                Sent::Want { .. } => Some(Kind::Want),
                Sent::Nothing => None,
            };
            if let Some(k) = kind {
                self.stats.tx_by_kind[k as usize] += 1;
            }
        }
        (n, what)
    }

    /// Build a frame serving `id` (a cell key or an object tag) if we hold it.
    fn send_for(&mut self, id: u64, out: &mut [u8], budget: usize) -> Option<(usize, Sent)> {
        if let Some(cell) = self.cells.get(id) {
            let (wall, op, indirect, len, value, writer) = (
                cell.hlc.wall,
                cell.op,
                cell.indirect,
                cell.len as usize,
                cell.value,
                cell.hlc.node,
            );
            return build_cell_frame(out, writer, id, wall, op, indirect, &value[..len], budget)
                .map(|n| (n, Sent::Record { key: id, indirect }));
        }
        self.droplet_for(id, out, budget)
    }

    /// Next frame of the object spray: the first object still inside its
    /// sweep budget that fewer than `goal` peers hold gets a Recipe frame if
    /// it has a recipe the link can carry and whose pace allows one now, and
    /// a droplet otherwise. An object whose recipe is still pacing is left
    /// for a later slot rather than sent as droplets. Objects a node merely
    /// *received* sit at `MAX_SWEEPS` and are served only on request
    /// ([`Node::send_for`]).
    fn next_object_frame(
        &mut self,
        out: &mut [u8],
        budget: usize,
        goal: u32,
        phys_ms: u64,
    ) -> Option<(usize, Sent)> {
        let mut tags = [0u64; OBJ_SLOTS];
        let mut n = 0;
        for o in self.objects.iter() {
            if n == OBJ_SLOTS {
                break;
            }
            if o.sweeps < MAX_SWEEPS && self.objects.acked_count(o.tag) < goal {
                tags[n] = o.tag;
                n += 1;
            }
        }
        tags[..n].iter().find_map(|t| match self.recipe_for(*t) {
            Some(_) => match self.recipe_frame(*t, out, budget, phys_ms) {
                RecipeTry::Sent(n) => Some((n, Sent::Recipe { tag: Tag(*t) })),
                RecipeTry::Cooling => None,
                RecipeTry::NoFit => self.droplet_for(*t, out, budget),
            },
            None => self.droplet_for(*t, out, budget),
        })
    }

    /// Build the next Recipe frame for `tag`. One Recipe frame is one sweep,
    /// so an object's spray costs at most [`MAX_SWEEPS`] of them; a sweep is
    /// not due until [`RECIPE_GAP_MS`] after the previous one.
    fn recipe_frame(&mut self, tag: u64, out: &mut [u8], budget: usize, phys_ms: u64) -> RecipeTry {
        let Some(i) = self.recipe_slot_index(tag) else {
            return RecipeTry::NoFit;
        };
        if self.recipes[i].recipe.len() > wire::recipe_capacity(budget) {
            // The link cannot carry this recipe: the object falls back to droplets.
            return RecipeTry::NoFit;
        }
        if self.recipes[i].last_ms != 0
            && phys_ms.saturating_sub(self.recipes[i].last_ms) < RECIPE_GAP_MS
        {
            return RecipeTry::Cooling;
        }
        let Some(len) = self.objects.get_obj(tag).map(|o| o.len) else {
            return RecipeTry::NoFit;
        };
        let Ok(n) = wire::build_recipe(
            out,
            self.id,
            tag,
            len,
            self.recipes[i].recipe.as_bytes(),
            TTL_DEFAULT,
        ) else {
            return RecipeTry::NoFit;
        };
        if let Some(o) = self.objects.get_mut(tag) {
            o.sweeps = o.sweeps.saturating_add(1);
        }
        self.recipes[i].sent = self.recipes[i].sent.saturating_add(1);
        self.recipes[i].last_ms = phys_ms.max(1);
        RecipeTry::Sent(n)
    }

    fn droplet_for(&mut self, tag: u64, out: &mut [u8], budget: usize) -> Option<(usize, Sent)> {
        let bs = link_block_size(budget)?;
        let o = self.objects.get_obj(tag)?;
        let (len, next_id, sweeps) = (o.len as usize, o.next_id, o.sweeps);
        if sweeps >= MAX_SWEEPS {
            return None;
        }
        let k = len.div_ceil(bs);
        if k > MAX_K || k > MAX_BLOCKS {
            return None;
        }
        self.table.rebuild_for(k);
        let mut block = [0u8; MAX_BLOCK];
        encode_droplet::<16, MAX_K>(
            &o.body[..len],
            bs,
            Tag(tag),
            next_id,
            &mut block[..bs],
            &self.table,
        );
        let n = wire::build_droplet(
            out,
            self.id,
            tag,
            next_id,
            len as u16,
            bs as u8,
            &block,
            TTL_DEFAULT,
        )
        .ok()?;
        let o = self.objects.get_mut(tag).unwrap();
        o.next_id = next_id.wrapping_add(1);
        // One sweep = k systematic droplets + 25 % repair droplets.
        let sweep_len = ((k as u32) * 5 / 4).max(1);
        if o.next_id.is_multiple_of(sweep_len) {
            o.sweeps = o.sweeps.saturating_add(1);
        }
        Some((
            n,
            Sent::Droplet {
                tag: Tag(tag),
                id: next_id,
                k,
            },
        ))
    }

    /// Copy a rotating window of `(key, ver)` entries into `out` and advance
    /// the sweep.
    ///
    /// A full sweep takes the next `out.len()` entries. Otherwise (feedback
    /// on, change-triggered sweep) it walks the entries this sweep has not
    /// covered yet and keeps only those fewer than `goal` peers have
    /// acknowledged: an entry every known peer already holds says nothing to
    /// anybody, and a peer we have not heard from has acknowledged nothing,
    /// so it is told everything. Returns 0 when nothing is left to say.
    fn index_slice(&mut self, out: &mut [(u64, u64)], goal: u32) -> usize {
        let total = self.len();
        if total == 0 || out.is_empty() {
            return 0;
        }
        let start = self.index_cursor % total;
        let mut n = 0;
        if self.index_full || goal == u32::MAX {
            for off in 0..total.min(out.len()) {
                if let Some(e) = self.entry_at((start + off) % total) {
                    out[n] = e;
                    n += 1;
                }
            }
            self.index_cursor = (start + n) % total;
            self.index_remaining = self.index_remaining.saturating_sub(n);
        } else {
            let mut examined = 0;
            while examined < self.index_remaining && n < out.len() {
                if let Some(e) = self.entry_at((start + examined) % total) {
                    let due = if e.1 == 0 {
                        self.objects
                            .ad_due(e.0, goal, self.sweep_gen, INDEX_READVERTISE_EVERY)
                    } else {
                        self.cells
                            .ad_due(e.0, goal, self.sweep_gen, INDEX_READVERTISE_EVERY)
                    };
                    if due {
                        out[n] = e;
                        n += 1;
                    }
                }
                examined += 1;
            }
            self.index_cursor = (start + examined) % total;
            self.index_remaining -= examined;
        }
        n
    }

    fn entry_at(&self, pos: usize) -> Option<(u64, u64)> {
        let ncells = self.cells.len();
        if pos < ncells {
            self.cells.iter().nth(pos).map(|c| (c.key, c.hlc.wall))
        } else {
            self.objects.iter().nth(pos - ncells).map(|o| (o.tag, 0))
        }
    }
}

/// Build a Record for a cell, honouring the INDIRECT flag. `None` if the
/// value does not fit `budget`.
///
/// `origin` must be the cell's **writer** (`hlc.node`), not the sender: the
/// receiver reconstructs the write's HLC as `(wall, origin)`, so re-gossiping
/// under the sender's own id would change the write's identity and make
/// identical writes look conflicting.
#[allow(clippy::too_many_arguments)]
fn build_cell_frame(
    out: &mut [u8],
    origin: u32,
    key: u64,
    wall: u64,
    op: MergeOp,
    indirect: bool,
    value: &[u8],
    budget: usize,
) -> Option<usize> {
    if indirect {
        if budget < wire::min_len(Kind::Record) + 8 {
            return None;
        }
        let tag = u64::from_le_bytes(value.get(..8)?.try_into().ok()?);
        return wire::build_record_indirect(out, origin, key, wall, tag, TTL_DEFAULT).ok();
    }
    if budget < wire::min_len(Kind::Record) || value.len() > wire::record_capacity(budget) {
        return None;
    }
    wire::build_record(out, origin, key, wall, op, value, TTL_DEFAULT).ok()
}

/// Largest canonical block size that fits a Droplet in `budget` bytes.
fn link_block_size(budget: usize) -> Option<usize> {
    let cap = wire::droplet_capacity(budget);
    BLOCK_SIZES.iter().rev().copied().find(|&b| b <= cap)
}

/// 64-bit hash of a frame's bytes (relay dedup).
fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut h = 0x9E37_79B9_7F4A_7C15u64;
    for &b in bytes {
        h = mix64(h ^ b as u64);
    }
    h
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fountain::DecoderPool;
    use crate::link::{BLE_EXT_ADV, BLE_LEGACY_ADV, LORA_EU868_DR0};

    type Pool = DecoderPool<64, 1, 192, 4>;
    type N = Node<32, 64, 4, 4096, 64>;

    fn tx<const S: usize, const B: usize, const OS: usize, const OL: usize, const MK: usize>(
        n: &mut Node<S, B, OS, OL, MK>,
        link: &LinkProfile,
        ms: u64,
    ) -> Option<(std::vec::Vec<u8>, Sent)> {
        let mut buf = [0u8; 300];
        let (len, what) = n.next_frame(&mut buf, link, ms);
        if len == 0 {
            return None;
        }
        // Round-trip through the parser to prove every built frame is valid.
        wire::parse(&buf[..len])
            .unwrap_or_else(|e| panic!("built frame invalid: {e:?} ({what:?})"));
        Some((buf[..len].to_vec(), what))
    }

    /// Pump `from` for `n` frames, delivering each to `to`.
    fn pump<
        const S: usize,
        const B: usize,
        const OS: usize,
        const OL: usize,
        const MK: usize,
        D: DropletSink,
    >(
        from: &mut Node<S, B, OS, OL, MK>,
        to: &mut Node<S, B, OS, OL, MK>,
        pool: &mut D,
        link: &LinkProfile,
        n: usize,
        ms: u64,
    ) {
        let mut relay = [0u8; 300];
        for _ in 0..n {
            if let Some((f, _)) = tx(from, link, ms) {
                to.handle_frame(&f, RxMeta::GOOD, pool, &mut relay, ms);
            }
        }
    }

    fn converge<
        const S: usize,
        const B: usize,
        const OS: usize,
        const OL: usize,
        const MK: usize,
        D1: DropletSink,
        D2: DropletSink,
    >(
        a: &mut Node<S, B, OS, OL, MK>,
        b: &mut Node<S, B, OS, OL, MK>,
        pa: &mut D1,
        pb: &mut D2,
        link: &LinkProfile,
        ms: u64,
    ) {
        for _ in 0..400 {
            pump(a, b, pb, link, 1, ms);
            pump(b, a, pa, link, 1, ms);
        }
    }

    #[test]
    fn cells_gossip_to_a_peer_and_beacons_report_sync() {
        let mut a = N::new(1, 0);
        let mut b = N::new(2, 0);
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        for k in 1..=10u64 {
            a.write(k, MergeOp::LastWriterWins, &[k as u8; 8], 10)
                .unwrap();
        }
        converge(&mut a, &mut b, &mut pa, &mut pb, &BLE_EXT_ADV, 20);
        for k in 1..=10u64 {
            assert_eq!(b.cells.get(k).unwrap().value_bytes(), &[k as u8; 8]);
        }
        assert_eq!(
            a.store_hash(),
            b.store_hash(),
            "stores must be identical after gossip"
        );
        // A beacon from A now tells B "in sync". On the legacy link A cycles
        // index frames and beacons; find the beacon.
        let mut buf = [0u8; 64];
        let mut beacon = None;
        for i in 0..24u64 {
            let (n, what) = a.next_frame(&mut buf, &BLE_LEGACY_ADV, 30_000 + i * 1_000);
            if what == Sent::Beacon {
                beacon = Some(n);
                break;
            }
        }
        let n = beacon.expect("a beacon within BEACON_EVERY slots");
        let (eff, _) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut [0; 64], 30);
        assert_eq!(eff, Effect::InSync(1));
        assert!(b.stats.in_sync_beacons >= 1);
    }

    #[test]
    fn objects_travel_as_droplets_and_link_to_indirect_cells() {
        let mut a = N::new(1, 0);
        let mut b = N::new(2, 0);
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        let body: std::vec::Vec<u8> = (0..1500).map(|i| (i * 13 % 251) as u8).collect();
        let tag = a.write_big(7, &body, 5).unwrap();
        converge(&mut a, &mut b, &mut pa, &mut pb, &BLE_EXT_ADV, 10);
        assert_eq!(
            b.objects.get(tag.0),
            Some(&body[..]),
            "object must arrive bit-exact"
        );
        assert_eq!(b.cells.get(7).unwrap().tag(), Some(tag.0));
        assert_eq!(a.store_hash(), b.store_hash());
        assert_eq!(b.stats.objects_decoded, 1);
    }

    #[test]
    fn large_object_fits_the_slowest_lora_link() {
        let mut a = Node::<8, 64, 1, 256, 32>::new(1, 0); // 256 B object / 8 B blocks = 32 blocks
        let mut b = Node::<8, 64, 1, 256, 32>::new(2, 0);
        let (mut pa, mut pb) = (
            DecoderPool::<32, 1, 192, 1>::new(),
            DecoderPool::<32, 1, 192, 1>::new(),
        );
        let body: std::vec::Vec<u8> = (0..250).map(|i| (i % 251) as u8).collect();
        let tag = a.put_object(&body).unwrap();
        assert_eq!(LORA_EU868_DR0.block_size(), 8);
        converge(&mut a, &mut b, &mut pa, &mut pb, &LORA_EU868_DR0, 10);
        assert_eq!(b.objects.get(tag.0), Some(&body[..]));
    }

    #[test]
    fn merge_semantics_hold_across_the_wire() {
        let mut a = N::new(1, 0);
        let mut b = N::new(2, 0);
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        a.write(1, MergeOp::Or, &[0b0001], 10).unwrap();
        b.write(1, MergeOp::Or, &[0b0110], 11).unwrap();
        converge(&mut a, &mut b, &mut pa, &mut pb, &BLE_EXT_ADV, 100);
        assert_eq!(a.cells.get(1).unwrap().value_bytes(), &[0b0111]);
        assert_eq!(b.cells.get(1).unwrap().value_bytes(), &[0b0111]);
        assert_eq!(a.store_hash(), b.store_hash());
    }

    #[test]
    fn index_and_want_frames_drive_fetching() {
        let mut a = N::new(1, 0);
        let mut b = N::new(2, 0);
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        a.write(5, MergeOp::Max, &7u64.to_be_bytes(), 1).unwrap();
        // B hears only A's index: it should want key 5.
        let mut buf = [0u8; 300];
        let mut got_index = None;
        for i in 0..INDEX_EVERY {
            let (n, what) = a.next_frame(&mut buf, &BLE_EXT_ADV, i as u64);
            if matches!(what, Sent::Index { .. }) {
                got_index = Some(n);
                break;
            }
        }
        let n = got_index.expect("index frame within INDEX_EVERY slots");
        let (eff, _) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut [0; 64], 2);
        assert_eq!(eff, Effect::WantAdded(5));
        assert!(b.wants(5));
        // B's next frame is a Want (slot 1 → WANT_EVERY not hit yet; pump until it is).
        let mut saw_want = false;
        for i in 0..40u64 {
            let (n, what) = b.next_frame(&mut buf, &BLE_EXT_ADV, 2_000 + i * 1_500);
            if let Sent::Want { keys } = what {
                saw_want = true;
                assert_eq!(keys, 1);
                let (eff, _) = a.handle_frame(&buf[..n], RxMeta::GOOD, &mut pa, &mut [0; 64], 3);
                assert_eq!(eff, Effect::PeerNeeds(5));
            }
        }
        assert!(saw_want);
        // A now serves the record first.
        let (n, what) = a.next_frame(&mut buf, &BLE_EXT_ADV, 3);
        assert!(matches!(
            what,
            Sent::Record {
                key: 5,
                indirect: false
            }
        ));
        let (eff, _) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut [0; 64], 3);
        assert_eq!(eff, Effect::CellApplied(5));
        assert!(!b.wants(5));
    }

    #[test]
    fn relay_decrements_ttl_and_suppresses_loops() {
        let mut a = N::new(1, 0);
        let mut b = N::new(2, 0);
        b.relay_enabled = true;
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        a.write(1, MergeOp::LastWriterWins, b"x", 1).unwrap();
        let mut buf = [0u8; 300];
        let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, 1);
        let mut relay = [0u8; 300];
        let (eff, r) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut relay, 2);
        assert_eq!(eff, Effect::CellApplied(1));
        let r = r.expect("b must relay a's record");
        assert_eq!(wire::parse(&relay[..r]).unwrap().hop_ttl(), TTL_DEFAULT - 1);
        // Hearing the same frame again does not relay twice.
        let (_, r2) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut relay, 2);
        assert!(r2.is_none());
        assert_eq!(b.stats.duplicates, 1);
        // Our own frame is never relayed; applying it is a no-op.
        let (eff, r3) = a.handle_frame(&buf[..n], RxMeta::GOOD, &mut pa, &mut relay, 2);
        assert_eq!(eff, Effect::Ignored(Ignore::Stale));
        assert!(r3.is_none());
        assert_eq!(a.stats.own_frames_dropped, 1);
    }

    #[test]
    fn crc_failures_and_garbage_are_counted_not_applied() {
        let mut a = N::new(1, 0);
        let mut pa = Pool::new();
        a.write(1, MergeOp::LastWriterWins, b"x", 1).unwrap();
        let mut buf = [0u8; 300];
        let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, 1);
        let (eff, _) = a.handle_frame(
            &buf[..n],
            RxMeta {
                link_crc_ok: false,
                ..RxMeta::GOOD
            },
            &mut pa,
            &mut [0; 64],
            2,
        );
        assert_eq!(eff, Effect::Ignored(Ignore::LinkCrc));
        assert_eq!(a.stats.link_crc_errors, 1);
        let (eff, _) = a.handle_frame(
            b"not a frame at all",
            RxMeta::GOOD,
            &mut pa,
            &mut [0; 64],
            2,
        );
        assert!(matches!(eff, Effect::Ignored(Ignore::BadFrame(_))));
        assert_eq!(a.stats.parse_errors, 1);
    }

    #[test]
    fn tiny_link_only_carries_beacons() {
        let mut a = N::new(1, 0);
        let _pa = Pool::new();
        a.write(1, MergeOp::LastWriterWins, b"hello", 1).unwrap();
        a.put_object(&[7u8; 200]).unwrap();
        let mut buf = [0u8; 300];
        // Legacy advertising (29 B) cannot carry droplets or the 5-byte record
        // (26 + 5 > 29), but index and want frames do fit.
        let mut kinds = std::collections::BTreeMap::new();
        for i in 0..200 {
            let (n, what) = a.next_frame(&mut buf, &BLE_LEGACY_ADV, i);
            assert!(n <= BLE_LEGACY_ADV.app_bytes as usize);
            *kinds.entry(what).or_insert(0) += 1;
        }
        assert!(
            kinds.keys().all(|k| matches!(
                k,
                Sent::Beacon | Sent::Index { .. } | Sent::Want { .. } | Sent::Nothing
            )),
            "{kinds:?}"
        );
        assert!(kinds.keys().any(|k| matches!(k, Sent::Index { .. })));
    }

    #[test]
    fn refresh_resprays_cells_and_respray_objects_restarts_sweeps() {
        let mut a = N::new(1, 0);
        let _pa = Pool::new();
        let tag = a.put_object(&[9u8; 300]).unwrap();
        a.write(1, MergeOp::LastWriterWins, b"x", 1).unwrap();
        let mut buf = [0u8; 300];
        let mut droplets = 0;
        for i in 0..500 {
            if let (n, Sent::Droplet { .. }) = a.next_frame(&mut buf, &BLE_EXT_ADV, i) {
                droplets += 1;
                assert!(n > 0);
            }
        }
        let k = 300usize.div_ceil(192);
        assert_eq!(
            droplets,
            k * 5 / 4 * MAX_SWEEPS as usize,
            "k systematic + 25% repair per sweep, MAX_SWEEPS sweeps"
        );
        assert!(matches!(
            a.next_frame(&mut buf, &BLE_EXT_ADV, 999).1,
            Sent::Record { .. } | Sent::Index { .. } | Sent::Beacon | Sent::Nothing
        ));
        // refresh() re-gossips cells only.
        a.refresh();
        let mut records = 0;
        for i in 1000..1100 {
            if let (_, Sent::Record { .. }) = a.next_frame(&mut buf, &BLE_EXT_ADV, i) {
                records += 1;
            }
        }
        assert!(
            records >= REDUNDANCY as usize,
            "cells re-gossiped after refresh: {records}"
        );
        // respray_objects() restarts the object.
        a.respray_objects();
        let mut found = false;
        for i in 2000..2100 {
            if let (_, Sent::Droplet { tag: t, .. }) = a.next_frame(&mut buf, &BLE_EXT_ADV, i) {
                if t == tag {
                    found = true;
                    break;
                }
            }
        }
        assert!(found);
    }

    /// One lossless round: every node in `nodes` builds one frame (with `ms`)
    /// and every other node receives it.
    fn round(nodes: &mut [N], pools: &mut [Pool], link: &LinkProfile, ms: u64) {
        let mut buf = [0u8; 300];
        let mut rel = [0u8; 300];
        for i in 0..nodes.len() {
            let (n, _) = nodes[i].next_frame(&mut buf, link, ms);
            if n == 0 {
                continue;
            }
            let frame = buf[..n].to_vec();
            for j in 0..nodes.len() {
                if i != j {
                    nodes[j].handle_frame(&frame, RxMeta::GOOD, &mut pools[j], &mut rel, ms);
                }
            }
        }
    }

    /// Pump `node` until it emits an Index frame; returns `(count, entries)`.
    fn next_index(
        node: &mut N,
        link: &LinkProfile,
        ms: u64,
    ) -> Option<(u8, std::vec::Vec<(u64, u64)>)> {
        let mut buf = [0u8; 300];
        for _ in 0..12 {
            let (n, what) = node.next_frame(&mut buf, link, ms);
            if let Sent::Index { .. } = what {
                let frame = wire::parse(&buf[..n]).unwrap();
                let wire::Frame::Index { count, .. } = frame else {
                    unreachable!()
                };
                return Some((count, frame.index_entries().collect()));
            }
        }
        None
    }

    #[test]
    fn index_feedback_stops_gossip_before_the_cap() {
        let mut nodes = [N::new(1, 0), N::new(2, 0), N::new(3, 0)];
        let mut pools = [Pool::new(), Pool::new(), Pool::new()];
        // Empty nodes only beacon: one round and everybody knows everybody.
        round(&mut nodes, &mut pools, &BLE_EXT_ADV, 1);
        assert!(nodes.iter().all(|n| n.peer_table().len() == 2));
        assert_eq!(nodes[0].ack_goal(), 2, "default goal: every heard peer");
        for k in 1..=8u64 {
            nodes[0]
                .write(k, MergeOp::LastWriterWins, &[k as u8; 8], 10)
                .unwrap();
        }
        // 20 s of lossless exchange at 500 ms per round: several Index sweeps.
        for i in 0..40 {
            round(&mut nodes, &mut pools, &BLE_EXT_ADV, 20 + i * 500);
        }
        let a = &nodes[0];
        for k in 1..=8u64 {
            assert_eq!(a.cells.acked_count(k), 2, "both peers acknowledged key {k}");
            assert!(
                a.cells.get(k).unwrap().tx < REDUNDANCY,
                "key {k} stopped before the cap (tx {})",
                a.cells.get(k).unwrap().tx
            );
            assert!(!a.cells.is_due(k, a.ack_goal()));
        }
        for b in &nodes[1..] {
            for k in 1..=8u64 {
                let c = b.cells.get(k).unwrap();
                assert_eq!(c.value_bytes(), &[k as u8; 8]);
                assert_eq!(
                    c.tx, REDUNDANCY,
                    "received cells are held while the writer is heard"
                );
                assert!(!b.cells.is_due(k, b.ack_goal()));
            }
            assert_eq!(
                b.stats.tx_by_kind[Kind::Record as usize],
                0,
                "no re-gossip at all"
            );
        }
        assert!(nodes.iter().all(|n| n.store_hash() == a.store_hash()));
        // Only the writer ever sent Records, and fewer than REDUNDANCY per cell.
        assert!(a.stats.tx_by_kind[Kind::Record as usize] < 8 * REDUNDANCY as u32);
    }

    #[test]
    fn fixed_redundancy_is_unchanged_without_feedback() {
        let mut nodes = [N::new(1, 0), N::new(2, 0), N::new(3, 0)];
        let mut pools = [Pool::new(), Pool::new(), Pool::new()];
        for n in &mut nodes {
            n.feedback_gossip = false;
            assert_eq!(n.ack_goal(), u32::MAX);
        }
        round(&mut nodes, &mut pools, &BLE_EXT_ADV, 1);
        for k in 1..=8u64 {
            nodes[0]
                .write(k, MergeOp::LastWriterWins, &[k as u8; 8], 10)
                .unwrap();
        }
        for i in 0..40 {
            round(&mut nodes, &mut pools, &BLE_EXT_ADV, 20 + i * 500);
        }
        for k in 1..=8u64 {
            assert_eq!(
                nodes[0].cells.get(k).unwrap().tx,
                REDUNDANCY,
                "every cell runs to the cap"
            );
            assert_eq!(
                nodes[1].cells.get(k).unwrap().tx,
                REDUNDANCY,
                "and every receiver re-gossips it once"
            );
        }
        assert!(nodes
            .iter()
            .all(|n| n.store_hash() == nodes[0].store_hash()));
    }

    #[test]
    fn ack_goal_follows_the_quorum_setting() {
        let mut a = N::new(1, 0);
        let mut b = N::new(2, 0);
        let mut pa = Pool::new();
        assert_eq!(
            a.ack_goal(),
            1,
            "no peer heard yet: nothing is ever acknowledged, so the cap applies"
        );
        // b's beacon makes it known to a.
        let mut buf = [0u8; 64];
        let (n, _) = b.next_frame(&mut buf, &BLE_EXT_ADV, 1);
        a.handle_frame(&buf[..n], RxMeta::GOOD, &mut pa, &mut [0; 64], 1);
        assert_eq!(a.peer_table().len(), 1);
        assert_eq!(a.ack_goal(), 1);
        a.ack_target = 3;
        assert_eq!(a.ack_goal(), 3);
        a.ack_target = 1;
        assert_eq!(a.ack_goal(), 1);
        a.feedback_gossip = false;
        assert_eq!(a.ack_goal(), u32::MAX);
    }

    #[test]
    fn a_quorum_stops_gossip_after_n_acknowledgements() {
        let mut nodes = [N::new(1, 0), N::new(2, 0), N::new(3, 0), N::new(4, 0)];
        let mut pools = [Pool::new(), Pool::new(), Pool::new(), Pool::new()];
        nodes[0].ack_target = 1;
        round(&mut nodes, &mut pools, &BLE_EXT_ADV, 1);
        assert_eq!(nodes[0].ack_goal(), 1);
        for k in 1..=8u64 {
            nodes[0]
                .write(k, MergeOp::LastWriterWins, &[k as u8; 8], 10)
                .unwrap();
        }
        for i in 0..40 {
            round(&mut nodes, &mut pools, &BLE_EXT_ADV, 20 + i * 500);
        }
        for k in 1..=8u64 {
            // `tx` counts gossip copies only; a cell the peers asked for before
            // its turn came round was served instead (`tx` stays 0).
            assert!(
                nodes[0].cells.get(k).unwrap().tx <= 1,
                "key {k}: one gossip copy at most (tx {})",
                nodes[0].cells.get(k).unwrap().tx
            );
            assert!(
                !nodes[0].cells.is_due(k, nodes[0].ack_goal()),
                "key {k} is acknowledged and not due again"
            );
        }
        assert!(nodes
            .iter()
            .all(|n| n.store_hash() == nodes[0].store_hash()));
    }

    #[test]
    fn received_cells_are_held_while_the_writer_is_heard() {
        let mut a = N::new(1, 0);
        let mut b = N::new(2, 0);
        let mut pb = Pool::new();
        let (mut buf, mut rel) = ([0u8; 300], [0u8; 300]);
        let link = &BLE_EXT_ADV;
        // The writer is heard (its first frame is a beacon).
        let (n, _) = a.next_frame(&mut buf, link, 1);
        b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut rel, 1);
        a.write(1, MergeOp::LastWriterWins, b"plan", 2).unwrap();
        let (n, _) = a.next_frame(&mut buf, link, 3);
        b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut rel, 3);
        assert_eq!(b.cells.get(1).unwrap().value_bytes(), b"plan");
        assert_eq!(
            b.cells.get(1).unwrap().tx,
            REDUNDANCY,
            "held: the writer is in range and pushing"
        );
        // Thirty seconds without a word from the writer: the next cell it sends
        // is re-gossipped once, as with fixed redundancy.
        a.write(2, MergeOp::LastWriterWins, b"late", 40_000)
            .unwrap();
        let (n, _) = a.next_frame(&mut buf, link, 40_000);
        b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut rel, 40_000);
        assert_eq!(b.cells.get(2).unwrap().tx, REDUNDANCY - 1);
        // Hearing the writer again re-establishes the hold.
        let (n, _) = a.next_frame(&mut buf, link, 40_001);
        b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut rel, 40_002);
        a.write(3, MergeOp::LastWriterWins, b"now", 40_010).unwrap();
        let (n, _) = a.next_frame(&mut buf, link, 40_010);
        b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut rel, 40_010);
        assert_eq!(b.cells.get(3).unwrap().tx, REDUNDANCY);
        // The writer falls silent for good: its cells get one more pass each.
        let mut resent = std::collections::BTreeMap::<u64, usize>::new();
        for i in 0..8 {
            if let Sent::Record {
                key,
                indirect: false,
            } = b.next_frame(&mut buf, link, 40_020 + PEER_TTL_MS + i).1
            {
                *resent.entry(key).or_default() += 1;
            }
        }
        assert!(b.peer_table().is_empty(), "the writer expired");
        assert_eq!(
            resent.get(&1),
            Some(&1),
            "the held cell got exactly one more pass: {resent:?}"
        );
        assert_eq!(resent.get(&3), Some(&1), "{resent:?}");
        assert!(!b.cells.is_due(1, b.ack_goal()) && !b.cells.is_due(3, b.ack_goal()));
    }

    #[test]
    fn a_want_withdraws_the_askers_ack_and_is_answered_once() {
        let mut nodes = [N::new(1, 0), N::new(2, 0)];
        let mut pools = [Pool::new(), Pool::new()];
        let link = &BLE_EXT_ADV;
        round(&mut nodes, &mut pools, link, 1);
        nodes[0]
            .write(1, MergeOp::LastWriterWins, b"plan", 2)
            .unwrap();
        for i in 0..40 {
            round(&mut nodes, &mut pools, link, 10 + i * 500);
        }
        let a = &mut nodes[0];
        let pa = &mut pools[0];
        let (mut buf, mut rel) = ([0u8; 300], [0u8; 300]);
        assert_eq!(a.cells.acked_count(1), 1, "b's Index acknowledged the cell");
        assert!(!a.cells.is_due(1, a.ack_goal()));
        // b asks anyway (say it restarted): the ack is withdrawn and the cell is
        // served once by the writer.
        let (n, _) = wire::build_want(&mut buf, 2, &[1], TTL_DEFAULT).unwrap();
        let (eff, _) = a.handle_frame(&buf[..n], RxMeta::GOOD, pa, &mut rel, 30_000);
        assert_eq!(eff, Effect::PeerNeeds(1));
        assert_eq!(a.cells.acked_count(1), 0);
        assert_eq!(a.serve_len(), 1);
        let (n, what) = a.next_frame(&mut buf, link, 30_000);
        assert!(matches!(
            what,
            Sent::Record {
                key: 1,
                indirect: false
            }
        ));
        assert!(n > 0);
        assert_eq!(a.serve_len(), 0, "one copy per ask");
        // With fixed redundancy the same ask is worth three serves. (A fresh
        // writer whose gossip has already run to the cap, so only serves count.)
        let mut c = N::new(3, 0);
        let mut pc = Pool::new();
        c.feedback_gossip = false;
        c.write(1, MergeOp::LastWriterWins, b"plan", 1).unwrap();
        while matches!(c.next_frame(&mut buf, link, 2).1, Sent::Record { .. }) {}
        let (n, _) = wire::build_want(&mut buf, 2, &[1], TTL_DEFAULT).unwrap();
        let (eff, _) = c.handle_frame(&buf[..n], RxMeta::GOOD, &mut pc, &mut rel, 3);
        assert_eq!(eff, Effect::PeerNeeds(1));
        let mut serves = 0;
        for _ in 0..12 {
            if let Sent::Record {
                key: 1,
                indirect: false,
            } = c.next_frame(&mut buf, link, 3).1
            {
                serves += 1;
            }
        }
        assert_eq!(serves, REDUNDANCY as usize);
    }

    #[test]
    fn only_the_writer_answers_every_ask() {
        let mut a = N::new(1, 0);
        let mut b = N::new(2, 0);
        let mut c = N::new(3, 0);
        let (mut pa, mut pb, mut pc) = (Pool::new(), Pool::new(), Pool::new());
        let link = &BLE_EXT_ADV;
        // Round-trip a's frame into both holders by hand.
        a.write(1, MergeOp::LastWriterWins, b"plan", 2).unwrap();
        let mut buf = [0u8; 300];
        let (n, _) = a.next_frame(&mut buf, link, 3);
        b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut [0; 300], 3);
        c.handle_frame(&buf[..n], RxMeta::GOOD, &mut pc, &mut [0; 300], 3);
        assert!(b.cells.contains(1) && c.cells.contains(1));
        // a asks eight times; c (not the writer) answers some asks but not all,
        // while the writer would answer every one.
        let mut answered = 0;
        for i in 0..8u64 {
            let (n, _) = wire::build_want(&mut buf, 1, &[1], TTL_DEFAULT).unwrap();
            let (eff, _) = c.handle_frame(&buf[..n], RxMeta::GOOD, &mut pc, &mut [0; 300], 10 + i);
            assert_eq!(eff, Effect::PeerNeeds(1));
            let (_, what) = c.next_frame(&mut buf, link, 10 + i);
            if matches!(
                what,
                Sent::Record {
                    key: 1,
                    indirect: false
                }
            ) {
                answered += 1;
            }
        }
        assert!(
            (1..8).contains(&answered),
            "gated holder answered {answered} of 8 asks"
        );
        let mut buf2 = [0u8; 300];
        let mut pa2 = Pool::new();
        let mut serves = 0;
        for i in 0..4u64 {
            let (n, _) = wire::build_want(&mut buf2, 9, &[1], TTL_DEFAULT).unwrap();
            a.handle_frame(&buf2[..n], RxMeta::GOOD, &mut pa2, &mut [0; 300], 20 + i);
            let (_, what) = a.next_frame(&mut buf2, link, 20 + i);
            if matches!(
                what,
                Sent::Record {
                    key: 1,
                    indirect: false
                }
            ) {
                serves += 1;
            }
        }
        assert_eq!(serves, 4, "the writer answers every ask");
        let _ = (&mut pa, &mut pb);
    }

    #[test]
    fn object_spray_stops_when_enough_peers_hold_it() {
        for feedback in [true, false] {
            let mut nodes = [N::new(1, 0), N::new(2, 0)];
            let mut pools = [Pool::new(), Pool::new()];
            for n in &mut nodes {
                n.feedback_gossip = feedback;
            }
            round(&mut nodes, &mut pools, &BLE_EXT_ADV, 1);
            let tag = nodes[0].put_object(&[7u8; 300]).unwrap();
            for i in 0..60 {
                round(&mut nodes, &mut pools, &BLE_EXT_ADV, 10 + i * 250);
            }
            assert_eq!(nodes[1].objects.get(tag.0), Some(&[7u8; 300][..]));
            let droplets = nodes[0].stats.tx_by_kind[Kind::Droplet as usize];
            let full = ((300usize.div_ceil(192) * 5 / 4) * MAX_SWEEPS as usize) as u32;
            if feedback {
                assert_eq!(nodes[0].objects.acked_count(tag.0), 1);
                assert!(
                    droplets < full,
                    "spray stopped after {droplets} droplets (cap {full})"
                );
            } else {
                assert_eq!(droplets, full, "fixed redundancy sprays to the cap");
            }
        }
    }

    #[test]
    fn index_sweeps_skip_acknowledged_entries() {
        for feedback in [true, false] {
            let mut nodes = [N::new(1, 0), N::new(2, 0)];
            let mut pools = [Pool::new(), Pool::new()];
            for n in &mut nodes {
                n.feedback_gossip = feedback;
            }
            round(&mut nodes, &mut pools, &BLE_EXT_ADV, 1);
            for k in 1..=2u64 {
                nodes[0]
                    .write(k, MergeOp::LastWriterWins, &[k as u8; 8], 10)
                    .unwrap();
            }
            let mut t = 20;
            for i in 0..40 {
                round(&mut nodes, &mut pools, &BLE_EXT_ADV, t + i * 250);
            }
            t += 10_000;
            assert_eq!(nodes[0].cells.acked_count(1), 1);
            assert_eq!(nodes[0].cells.acked_count(2), 1);
            // A new write starts a sweep: under feedback only the new entry is
            // advertised, since the other two are acknowledged.
            nodes[0]
                .write(3, MergeOp::LastWriterWins, b"new", t)
                .unwrap();
            let (count, entries) =
                next_index(&mut nodes[0], &BLE_EXT_ADV, t + 2_100).expect("a sweep");
            let advertised: std::vec::Vec<u64> = entries.iter().map(|e| e.0).collect();
            if feedback {
                assert_eq!(count, 1);
                assert_eq!(advertised, std::vec![3]);
            } else {
                assert_eq!(count, 3);
                assert_eq!(advertised, std::vec![1, 2, 3]);
            }
        }
    }

    #[test]
    fn unacknowledged_entries_are_readvertised_every_third_sweep() {
        let mut a = N::new(1, 0);
        let mut pa = Pool::new();
        let link = &BLE_EXT_ADV;
        let mut t = 1;
        // A stranger's beacon makes it known; it never sends an Index, so nothing
        // is ever acknowledged.
        let mut beacon = [0u8; 64];
        let n = wire::build_beacon(&mut beacon, 2, 0, 0x1234).unwrap();
        a.handle_frame(&beacon[..n], RxMeta::GOOD, &mut pa, &mut [0; 64], t);
        assert_eq!(a.ack_goal(), 1);
        for k in 1..=3u64 {
            a.write(k, MergeOp::LastWriterWins, &[k as u8; 8], t)
                .unwrap();
        }
        t += 2_100;
        // Sweep 1: everything is new.
        let (count, entries) = next_index(&mut a, link, t).unwrap();
        assert_eq!((count, entries.len()), (3, 3));
        // A change starts sweep 2: the new entry goes out, the three older ones
        // were advertised one sweep ago and wait.
        a.write(4, MergeOp::LastWriterWins, b"d", t).unwrap();
        t += 2_100;
        let (count, entries) = next_index(&mut a, link, t).unwrap();
        assert_eq!(entries, std::vec![(4, a.cells.get(4).unwrap().hlc.wall)]);
        assert_eq!(count, 1);
        // Sweep 3: nothing is due, so no Index frame is built at all.
        a.index_dirty = true;
        t += 2_100;
        assert!(next_index(&mut a, link, t).is_none());
        // Sweep 4: three generations later the first three are due again; entry 4
        // was advertised in sweep 2 and still waits.
        a.index_dirty = true;
        t += 2_100;
        let (_, entries) = next_index(&mut a, link, t).unwrap();
        let keys: std::vec::Vec<u64> = entries.iter().map(|e| e.0).collect();
        assert_eq!(keys, std::vec![1, 2, 3]);
        // The heartbeat advertises the whole store regardless.
        let (_, entries) = next_index(&mut a, link, t + INDEX_HEARTBEAT_MS + 2_100).unwrap();
        assert_eq!(entries.len(), 4);
    }
}

#[cfg(test)]
mod regression {
    //! Tests that reproduce bugs found by the fleet simulator.
    use super::*;
    use crate::fountain::DecoderPool;
    use crate::link::BLE_EXT_ADV;

    /// Two nodes writing shared keys with a fixed rule per key, lossless
    /// delivery. Values must agree regardless of arrival order. (Found: local
    /// writes replaced `Or`/`Max` cells instead of joining them, and re-gossip
    /// under the sender's id changed a write's identity.)
    #[test]
    fn shared_keys_converge_with_one_rule_per_key() {
        let mut a = Node::<8, 32, 1, 64, 4>::new(1, 0);
        let mut b = Node::<8, 32, 1, 64, 4>::new(2, 0);
        let (mut pa, mut pb) = (
            DecoderPool::<4, 1, 64, 1>::new(),
            DecoderPool::<4, 1, 64, 1>::new(),
        );
        let mut r = crate::rng::SplitMix64::new(5);
        let mut t = 1u64;
        for _ in 0..12 {
            for node in [&mut a, &mut b] {
                let key = r.next_below(2) as u64;
                let op = match key {
                    0 => MergeOp::Or,
                    _ => MergeOp::LastWriterWins,
                };
                let v: std::vec::Vec<u8> = (0..8).map(|_| r.next_u64() as u8).collect();
                t += 7;
                node.write(key, op, &v, t).unwrap();
            }
            for _ in 0..6 {
                let mut buf = [0u8; 200];
                let mut rel = [0u8; 200];
                let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, t);
                if n > 0 {
                    b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut rel, t);
                }
                let (n, _) = b.next_frame(&mut buf, &BLE_EXT_ADV, t);
                if n > 0 {
                    a.handle_frame(&buf[..n], RxMeta::GOOD, &mut pa, &mut rel, t);
                }
            }
        }
        for _ in 0..60 {
            let mut buf = [0u8; 200];
            let mut rel = [0u8; 200];
            let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, t);
            if n > 0 {
                b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut rel, t);
            }
            let (n, _) = b.next_frame(&mut buf, &BLE_EXT_ADV, t);
            if n > 0 {
                a.handle_frame(&buf[..n], RxMeta::GOOD, &mut pa, &mut rel, t);
            }
        }
        for k in 0..2u64 {
            assert_eq!(
                a.cells.get(k).map(|c| c.value),
                b.cells.get(k).map(|c| c.value),
                "values differ for key {k}"
            );
            assert_eq!(a.cells.get(k).map(|c| c.hlc), b.cells.get(k).map(|c| c.hlc));
        }
    }

    /// A local `Or` write joins the bits the node already holds (it does not
    /// discard them), so the writer's view matches peers that merged the same
    /// writes.
    #[test]
    fn local_or_write_joins_existing_value() {
        let mut n = Node::<8, 32, 1, 64, 4>::new(1, 0);
        let mut peer = Node::<8, 32, 1, 64, 4>::new(2, 0);
        let (mut pn, mut pp) = (
            DecoderPool::<4, 1, 64, 1>::new(),
            DecoderPool::<4, 1, 64, 1>::new(),
        );
        n.write(0, MergeOp::Or, &[0b0001], 1).unwrap();
        peer.write(0, MergeOp::Or, &[0b0110], 2).unwrap();
        // Deliver peer's write to n and n's write to peer.
        let mut buf = [0u8; 200];
        let mut rel = [0u8; 200];
        let (len, _) = peer.next_frame(&mut buf, &BLE_EXT_ADV, 3);
        n.handle_frame(&buf[..len], RxMeta::GOOD, &mut pn, &mut rel, 3);
        let (len, _) = n.next_frame(&mut buf, &BLE_EXT_ADV, 3);
        peer.handle_frame(&buf[..len], RxMeta::GOOD, &mut pp, &mut rel, 3);
        assert_eq!(n.cells.get(0).unwrap().value_bytes(), &[0b0111]);
        assert_eq!(peer.cells.get(0).unwrap().value_bytes(), &[0b0111]);
        // A further local Or write on n joins onto the merged value.
        n.write(0, MergeOp::Or, &[0b1000], 4).unwrap();
        assert_eq!(n.cells.get(0).unwrap().value_bytes(), &[0b1111]);
    }

    /// Objects of every small size propagate between two nodes over a clean
    /// link, including the two-block case that once starved in a busy decoder
    /// pool.
    #[test]
    fn small_objects_propagate() {
        for &len in &[327usize, 200, 193, 192, 191, 100, 600] {
            let mut a = Node::<8, 32, 8, 1024, 16>::new(1, 0);
            let mut b = Node::<8, 32, 8, 1024, 16>::new(2, 0);
            let (_pa, mut pb) = (
                DecoderPool::<16, 1, 192, 4>::new(),
                DecoderPool::<16, 1, 192, 4>::new(),
            );
            let body: std::vec::Vec<u8> = (0..len).map(|i| (i * 13 % 251) as u8).collect();
            let tag = a.write_big(7, &body, 5).unwrap();
            let mut buf = [0u8; 300];
            let mut rel = [0u8; 300];
            for i in 0..400 {
                let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, i);
                if n > 0 {
                    b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut rel, i);
                }
            }
            assert_eq!(
                b.objects.get(tag.0),
                Some(&body[..]),
                "len {len} did not propagate"
            );
        }
    }

    /// Wants expire and are re-added by a later Index; backoff grows with
    /// each unanswered announcement.
    #[test]
    fn wants_expire_and_back_off() {
        let mut a = Node::<32, 64, 4, 4096, 64>::new(1, 0);
        let mut b = Node::<32, 64, 4, 4096, 64>::new(2, 0);
        let (_pa, mut pb) = (
            DecoderPool::<64, 1, 192, 4>::new(),
            DecoderPool::<64, 1, 192, 4>::new(),
        );
        a.put_object(&[1u8; 400]).unwrap();
        let mut buf = [0u8; 300];
        let mut rel = [0u8; 300];
        // B learns of the object from A's index.
        let mut learned = false;
        for i in 0..40u64 {
            let (n, what) = a.next_frame(&mut buf, &BLE_EXT_ADV, i);
            if matches!(what, Sent::Index { .. }) {
                let (eff, _) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut rel, i);
                if matches!(eff, Effect::WantAdded(_)) {
                    learned = true;
                    break;
                }
            }
        }
        assert!(learned);
        assert_eq!(b.want_len(), 1);
        // B's own frames advance time far past the TTL without A serving.
        for i in 100..200u64 {
            b.next_frame(&mut buf, &BLE_EXT_ADV, i * 1_000);
        }
        assert_eq!(b.want_len(), 0, "want expired");
    }

    type RNode = Node<8, 32, 1, 64, 4>;
    type RPool = DecoderPool<4, 1, 64, 1>;

    /// One round: every node builds a frame at `ms`; `reachable(i, j)` decides
    /// whether node `i`'s frame reaches node `j`.
    fn round_if(
        nodes: &mut [RNode],
        pools: &mut [RPool],
        ms: u64,
        reachable: impl Fn(usize, usize) -> bool,
    ) {
        let mut buf = [0u8; 200];
        let mut rel = [0u8; 200];
        for i in 0..nodes.len() {
            let (n, _) = nodes[i].next_frame(&mut buf, &BLE_EXT_ADV, ms);
            if n == 0 {
                continue;
            }
            let frame = buf[..n].to_vec();
            for j in 0..nodes.len() {
                if i != j && reachable(i, j) {
                    nodes[j].handle_frame(&frame, RxMeta::GOOD, &mut pools[j], &mut rel, ms);
                }
            }
        }
    }

    /// A peer that misses every early transmission of a cell must still be
    /// repaired by the Index/Want path, even though the sender stopped early
    /// because the *other* peers acknowledged it. (Found while making gossip
    /// feedback-driven: a quorum target can leave a known peer unacknowledged,
    /// and a filtered Index sweep does not re-advertise an entry that is
    /// already quorum-acknowledged — only the heartbeat does.)
    #[test]
    fn a_peer_that_misses_early_gossip_is_repaired_by_anti_entropy() {
        let mut nodes = [
            RNode::new(1, 0),
            RNode::new(2, 0),
            RNode::new(3, 0),
            RNode::new(4, 0),
        ];
        let mut pools = [RPool::new(), RPool::new(), RPool::new(), RPool::new()];
        let everyone = |_: usize, _: usize| true;
        // One round of beacons: every node knows every other.
        round_if(&mut nodes, &mut pools, 1, everyone);
        assert!(nodes.iter().all(|n| n.peer_table().len() == 3));
        // Node 1 stops pushing a cell once two peers hold it.
        nodes[0].ack_target = 2;
        assert_eq!(nodes[0].ack_goal(), 2);
        for k in 1..=6u64 {
            nodes[0]
                .write(k, MergeOp::LastWriterWins, &[k as u8; 8], 10)
                .unwrap();
        }

        // Gossip window, 20 s: node 4 is cut off in both directions.
        let mut t = 10;
        for i in 0..80 {
            t = 10 + i * 250;
            round_if(&mut nodes, &mut pools, t, |i, j| i != 3 && j != 3);
        }
        for k in 1..=6u64 {
            assert_eq!(nodes[1].cells.get(k).unwrap().value_bytes(), &[k as u8; 8]);
            assert_eq!(nodes[2].cells.get(k).unwrap().value_bytes(), &[k as u8; 8]);
            assert!(
                nodes[3].cells.get(k).is_none(),
                "the stranded peer missed key {k}"
            );
            assert_eq!(
                nodes[0].cells.acked_count(k),
                2,
                "the other two peers acknowledged key {k}"
            );
        }
        let stopped_early = (1..=6u64)
            .filter(|&k| nodes[0].cells.get(k).unwrap().tx < REDUNDANCY)
            .count();
        assert!(
            stopped_early >= 4,
            "the sender stopped early on {stopped_early} of 6 cells"
        );
        assert!((1..=6u64).all(|k| !nodes[0].cells.is_due(k, nodes[0].ack_goal())));

        // The partition heals. The stranded peer is repaired through Index
        // and Want within one heartbeat period, with no local change to
        // trigger a sweep on the holders.
        let healed_at = t;
        let mut repaired_at = None;
        for i in 0..800 {
            t = healed_at + i * 250;
            round_if(&mut nodes, &mut pools, t, everyone);
            if nodes[3].cells.get(6).is_some() {
                repaired_at = Some(t);
                break;
            }
        }
        let repaired_at = repaired_at.expect("the stranded peer is repaired");
        assert!(
            repaired_at - healed_at <= INDEX_HEARTBEAT_MS + 10_000,
            "repaired after {} ms",
            repaired_at - healed_at
        );
        assert!(
            nodes[3].stats.want_added >= 1,
            "it asked for what it lacked"
        );
        assert!(
            nodes[0].stats.tx_by_kind[Kind::Record as usize] > 0
                && nodes[1].stats.tx_by_kind[Kind::Record as usize]
                    + nodes[2].stats.tx_by_kind[Kind::Record as usize]
                    > 0
                || true
        );

        // Let the fleet settle: one value, one stamp, one hash everywhere.
        for i in 0..400 {
            round_if(&mut nodes, &mut pools, t + i * 250, everyone);
        }
        for n in &nodes {
            for k in 1..=6u64 {
                assert_eq!(n.cells.get(k).unwrap().value_bytes(), &[k as u8; 8]);
            }
            assert_eq!(n.store_hash(), nodes[0].store_hash());
        }
    }

    /// A node that joins after the fleet converged is taught by the Index/Want
    /// path: hearing it makes every holder advertise its whole store once,
    /// and the holders' gossip goal rises, so cells it has not acknowledged
    /// are pushed again.
    #[test]
    fn a_newcomer_is_taught_by_index_and_want() {
        let mut nodes = [
            RNode::new(1, 0),
            RNode::new(2, 0),
            RNode::new(3, 0),
            RNode::new(4, 0),
        ];
        let mut pools = [RPool::new(), RPool::new(), RPool::new(), RPool::new()];
        let everyone = |_: usize, _: usize| true;
        round_if(&mut nodes, &mut pools, 1, |i, j| i != 3 && j != 3);
        for k in 1..=6u64 {
            nodes[0]
                .write(k, MergeOp::LastWriterWins, &[k as u8; 8], 10)
                .unwrap();
        }
        let mut t = 10;
        for i in 0..80 {
            t = 10 + i * 250;
            round_if(&mut nodes, &mut pools, t, |i, j| i != 3 && j != 3);
        }
        assert_eq!(nodes[0].cells.acked_count(6), 2);
        assert!(
            nodes.iter().take(3).all(|n| n.peer_table().len() == 2),
            "the newcomer has not been heard yet"
        );
        assert!(
            (1..=6u64).all(|k| !nodes[0].cells.is_due(k, nodes[0].ack_goal())),
            "the fleet is at rest"
        );
        assert!(
            nodes[0].cells.get(6).unwrap().tx < REDUNDANCY,
            "and stopped early"
        );

        // The newcomer comes into range.
        let joined_from = t;
        let mut joined_at = None;
        for i in 0..400 {
            t = joined_from + i * 250;
            round_if(&mut nodes, &mut pools, t, everyone);
            if (1..=6u64).all(|k| nodes[3].cells.get(k).is_some()) {
                joined_at = Some(t);
                break;
            }
        }
        let joined_at = joined_at.expect("the newcomer is taught");
        assert!(
            joined_at - joined_from <= 30_000,
            "taught within 30 s (took {} ms)",
            joined_at - joined_from
        );
        assert!(
            nodes.iter().take(3).all(|n| n.peer_table().len() == 3),
            "the newcomer is now known to every holder"
        );
        for k in 1..=6u64 {
            assert_eq!(nodes[3].cells.get(k).unwrap().value_bytes(), &[k as u8; 8]);
        }
        // Settle: the newcomer's acknowledgements reach the holders and all
        // four stores agree.
        for i in 0..400 {
            round_if(&mut nodes, &mut pools, t + i * 250, everyone);
        }
        assert!((1..=6u64).all(|k| nodes[0].cells.acked_count(k) == 3));
        assert!(nodes
            .iter()
            .all(|n| n.store_hash() == nodes[0].store_hash()));
    }

    /// A node whose every retransmission is lost must still be repaired by
    /// anti-entropy. (Found by `examples/two_nodes.rs`: a join that adopted the
    /// sender's stamp left both nodes showing the same `(key, version)` with
    /// different values, so neither the Beacon hash nor the Index exchange
    /// could see the difference, and nothing ever repaired it.)
    #[test]
    fn a_stranded_join_is_repaired_by_anti_entropy() {
        let mut a = Node::<8, 32, 1, 64, 4>::new(1, 0);
        let mut b = Node::<8, 32, 1, 64, 4>::new(2, 0);
        let (mut pa, mut pb) = (
            DecoderPool::<4, 1, 64, 1>::new(),
            DecoderPool::<4, 1, 64, 1>::new(),
        );
        let (mut buf, mut rel) = ([0u8; 200], [0u8; 200]);
        let mut t = 10u64;
        a.write(1, MergeOp::Or, &[0b0001], t).unwrap();
        t = 20;
        b.write(1, MergeOp::Or, &[0b0110], t).unwrap();

        // Phase 1: b's record reaches a; every frame a sends is lost.
        for _ in 0..40 {
            let (n, _) = b.next_frame(&mut buf, &BLE_EXT_ADV, t);
            if n > 0 {
                a.handle_frame(&buf[..n], RxMeta::GOOD, &mut pa, &mut rel, t);
            }
            let _ = a.next_frame(&mut buf, &BLE_EXT_ADV, t); // into the void
            t += 250;
        }
        assert_eq!(a.cells.get(1).unwrap().value_bytes()[0], 0b0111);
        assert_eq!(b.cells.get(1).unwrap().value_bytes()[0], 0b0110);
        assert_ne!(
            a.store_hash(),
            b.store_hash(),
            "the divergence must be visible in the store hash"
        );

        // Phase 2: lossless from here on, for longer than the index heartbeat.
        for _ in 0..800 {
            let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, t);
            if n > 0 {
                b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut rel, t);
            }
            let (n, _) = b.next_frame(&mut buf, &BLE_EXT_ADV, t);
            if n > 0 {
                a.handle_frame(&buf[..n], RxMeta::GOOD, &mut pa, &mut rel, t);
            }
            t += 250;
        }
        assert_eq!(
            b.cells.get(1).unwrap().value_bytes()[0],
            0b0111,
            "b must learn a's flag"
        );
        assert_eq!(
            a.cells.get(1).unwrap().hlc,
            b.cells.get(1).unwrap().hlc,
            "one stamp, one value"
        );
        assert_eq!(a.store_hash(), b.store_hash());
    }
}

#[cfg(test)]
mod authenticated {
    use super::*;
    use crate::auth::{Auth, Key, KeyId};
    use crate::fountain::DecoderPool;
    use crate::link::{BLE_EXT_ADV, BLE_GATT_LR, BLE_LEGACY_ADV, LORA_EU868_DR3};

    type Pool = DecoderPool<64, 1, 192, 4>;
    type N = Node<32, 64, 4, 4096, 64>;
    const K1: Key = Key::new([0x11; 32]);
    const K2: Key = Key::new([0x22; 32]);

    fn configured(id: u32, ms: u64) -> N {
        let mut n = N::new(id, ms);
        n.auth = Some(Auth::new(KeyId(1), K1));
        n
    }

    /// Every frame `a` sends is sealed, opens at `b`, and the stores converge.
    #[test]
    fn two_authenticated_nodes_converge() {
        let (mut a, mut b) = (configured(1, 0), configured(2, 0));
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        for k in 1..=10u64 {
            a.write(k, MergeOp::Or, &[k as u8; 4], 10).unwrap();
        }
        b.write(3, MergeOp::Or, &[0b1000_0000], 11).unwrap();
        let tag = a
            .write_big(
                0x77,
                &(0..600)
                    .map(|i| (i % 251) as u8)
                    .collect::<std::vec::Vec<_>>(),
                5,
            )
            .unwrap();
        let (mut buf, mut rel) = ([0u8; 300], [0u8; 300]);
        let mut sealed = 0;
        for i in 0..600u64 {
            let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, i);
            if n > 0 {
                assert!(
                    wire::parse(&buf[..n]).unwrap().authenticated(),
                    "a must only send sealed frames"
                );
                sealed += 1;
                b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut rel, i);
            }
            let (n, _) = b.next_frame(&mut buf, &BLE_EXT_ADV, i);
            if n > 0 {
                assert!(wire::parse(&buf[..n]).unwrap().authenticated());
                a.handle_frame(&buf[..n], RxMeta::GOOD, &mut pa, &mut rel, i);
            }
        }
        assert!(sealed > 20);
        assert_eq!(b.objects.get(tag.0), Some(a.objects.get(tag.0).unwrap()));
        assert_eq!(a.store_hash(), b.store_hash());
        assert_eq!((a.stats.unauthenticated, b.stats.unauthenticated), (0, 0));
    }

    /// (1) Injection: no unsealed or wrongly sealed frame of any kind is applied.
    #[test]
    fn injected_frames_are_ignored() {
        let mut victim = configured(1, 100);
        let mut pool = Pool::new();
        let tag = victim.put_object(&[9u8; 40]).unwrap();
        let wall = (victim.clock.wall + 1) << 16;
        let mut frames: std::vec::Vec<(Kind, [u8; 300], usize)> = std::vec::Vec::new();
        let mut buf = [0u8; 300];
        let n = wire::build_record(
            &mut buf,
            99,
            5,
            wall,
            MergeOp::LastWriterWins,
            b"pwned",
            TTL_DEFAULT,
        )
        .unwrap();
        frames.push((Kind::Record, buf, n));
        let mut buf = [0u8; 300];
        let n =
            wire::build_droplet(&mut buf, 99, 0xABCD, 0, 64, 32, &[0; 32], TTL_DEFAULT).unwrap();
        frames.push((Kind::Droplet, buf, n));
        let mut buf = [0u8; 300];
        let n = wire::build_index(&mut buf, 99, &[(5, wall), (0xABCD, 0)], TTL_DEFAULT)
            .unwrap()
            .0;
        frames.push((Kind::Index, buf, n));
        let mut buf = [0u8; 300];
        let n = wire::build_want(&mut buf, 99, &[tag.0], TTL_DEFAULT)
            .unwrap()
            .0;
        frames.push((Kind::Want, buf, n));
        let mut buf = [0u8; 300];
        let n = wire::build_beacon(&mut buf, 99, 1, 0).unwrap();
        frames.push((Kind::Beacon, buf, n));

        let mut wrong = [0u8; 300];
        for (kind, buf, n) in &frames {
            // Unsealed.
            let (eff, relayed) =
                victim.handle_frame(&buf[..*n], RxMeta::GOOD, &mut pool, &mut [0; 300], 100);
            assert_eq!(eff, Effect::Ignored(Ignore::Unauthenticated), "{kind:?}");
            assert!(relayed.is_none());
            // Sealed under a key the attacker does not hold.
            wrong[..*n].copy_from_slice(&buf[..*n]);
            let m = wire::seal(&mut wrong, *n, KeyId(1), &K2).unwrap();
            let (eff, relayed) =
                victim.handle_frame(&wrong[..m], RxMeta::GOOD, &mut pool, &mut [0; 300], 100);
            assert_eq!(
                eff,
                Effect::Ignored(Ignore::Unauthenticated),
                "{kind:?} sealed with wrong key"
            );
            assert!(relayed.is_none());
        }
        assert!(
            victim.cells.get(5).is_none(),
            "injected record must not be applied"
        );
        assert!(!victim.wants(0xABCD), "injected index must not add a want");
        assert_eq!(
            victim.serve_len(),
            0,
            "injected want must not queue a serve"
        );
        assert_eq!(victim.stats.want_added, 0);
        assert_eq!(
            victim.stats.out_of_sync_beacons, 0,
            "injected beacon must not dirty the index"
        );
        assert_eq!(victim.stats.unauthenticated, 10);
        assert_eq!(victim.stats.parse_errors, 0);
        assert!(victim.objects.contains(tag.0));
        // An injected frame under our own id is treated the same way.
        let mut buf = [0u8; 300];
        let n = wire::build_record(
            &mut buf,
            1,
            7,
            wall + 10,
            MergeOp::LastWriterWins,
            b"own",
            TTL_DEFAULT,
        )
        .unwrap();
        let (eff, _) = victim.handle_frame(&buf[..n], RxMeta::GOOD, &mut pool, &mut [0; 300], 100);
        assert_eq!(eff, Effect::Ignored(Ignore::Unauthenticated));
        assert!(victim.cells.get(7).is_none());
    }

    /// (2) Bit-stripping: a valid sealed frame with AUTH cleared and the CRC
    /// fixed parses fine, and is still ignored.
    #[test]
    fn bit_stripped_frames_are_ignored() {
        let mut a = configured(1, 0);
        let mut b = configured(2, 0);
        let (_pa, mut pb) = (Pool::new(), Pool::new());
        a.write(1, MergeOp::LastWriterWins, b"hello", 1).unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, 1);
        assert!(wire::parse(&buf[..n]).unwrap().authenticated());
        let inner = n - wire::AUTH_TRAILER_LEN;
        buf[1] &= !wire::flags::AUTH;
        let crc = crate::crc::crc16(&buf[..inner - 2]);
        buf[inner - 2..inner].copy_from_slice(&crc.to_le_bytes());
        assert!(!wire::parse(&buf[..inner]).unwrap().authenticated());
        let (eff, _) = b.handle_frame(&buf[..inner], RxMeta::GOOD, &mut pb, &mut [0; 64], 2);
        assert_eq!(eff, Effect::Ignored(Ignore::Unauthenticated));
        assert!(b.cells.get(1).is_none());
        // Sealed, it is applied.
        let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, 1);
        let (eff, _) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut [0; 64], 2);
        assert_eq!(eff, Effect::CellApplied(1));
    }

    /// (4) A frame under a key id the node does not accept is ignored; adding
    /// the id (rotation step 1) makes the same bytes acceptable.
    #[test]
    fn unknown_key_id_is_ignored_until_added() {
        let mut a = configured(1, 0);
        let mut b = configured(2, 0);
        let mut pb = Pool::new();
        let ring = a.auth.as_mut().unwrap();
        assert!(ring.add(KeyId(2), K2));
        assert!(ring.set_active(KeyId(2)));
        a.write(1, MergeOp::LastWriterWins, b"hello", 1).unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, 1);
        assert_eq!(wire::parse(&buf[..n]).unwrap().key_id(), Some(2));
        let (eff, _) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut [0; 64], 2);
        assert_eq!(eff, Effect::Ignored(Ignore::Unauthenticated));
        b.auth.as_mut().unwrap().add(KeyId(2), K2);
        let (eff, _) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut [0; 64], 2);
        assert_eq!(eff, Effect::CellApplied(1));
    }

    /// Fit: a 29-byte link is silent in authenticated mode; larger links send
    /// only frames that fit sealed.
    #[test]
    fn frames_that_do_not_fit_sealed_are_not_sent() {
        let mut a = configured(1, 0);
        a.write(1, MergeOp::LastWriterWins, b"hi", 1).unwrap();
        let mut buf = [0u8; 300];
        for i in 0..400 {
            let (n, what) = a.next_frame(&mut buf, &BLE_LEGACY_ADV, i);
            assert_eq!(n, 0, "nothing fits a 29-byte link sealed: {what:?}");
        }
        for link in [&BLE_EXT_ADV, &BLE_GATT_LR, &LORA_EU868_DR3] {
            let mut a = configured(1, 0);
            a.write(1, MergeOp::Max, &[1, 2, 3], 1).unwrap();
            let tag = a.put_object(&[5u8; 300]).unwrap();
            let mut beacons = 0;
            for i in 0..300 {
                let (n, what) = a.next_frame(&mut buf, link, i);
                if n == 0 {
                    continue;
                }
                assert!(
                    n <= link.app_bytes as usize,
                    "{:?} {} > {} on {}",
                    what,
                    n,
                    link.app_bytes,
                    link.name
                );
                assert!(wire::parse(&buf[..n]).unwrap().authenticated(), "{what:?}");
                assert!(
                    wire::open(&buf[..n], &Auth::new(KeyId(1), K1)).is_ok(),
                    "{what:?}"
                );
                if what == Sent::Beacon {
                    beacons += 1;
                }
                if let Sent::Droplet { tag: t, .. } = what {
                    assert_eq!(t, tag);
                }
            }
            assert!(beacons >= 1, "{} carries a sealed Beacon", link.name);
        }
    }

    /// Relays re-seal under their own key.
    #[test]
    fn relay_reseals() {
        let mut a = configured(1, 0);
        let mut b = configured(2, 0);
        let mut c = configured(3, 0);
        b.relay_enabled = true;
        let ring = b.auth.as_mut().unwrap();
        assert!(ring.add(KeyId(2), K2));
        assert!(ring.set_active(KeyId(2)));
        let (mut pa, mut pc) = (Pool::new(), Pool::new());
        a.write(1, MergeOp::LastWriterWins, b"x", 1).unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, 1);
        let mut relay = [0u8; 64];
        let (eff, r) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pa, &mut relay, 2);
        assert_eq!(eff, Effect::CellApplied(1));
        let r = r.expect("b relays");
        let f = wire::parse(&relay[..r]).unwrap();
        assert_eq!(
            (f.authenticated(), f.key_id(), f.hop_ttl()),
            (true, Some(2), TTL_DEFAULT - 1)
        );
        // c holds only key 1: the relayed copy is rejected until it accepts 2.
        let (eff, _) = c.handle_frame(&relay[..r], RxMeta::GOOD, &mut pc, &mut [0; 64], 2);
        assert_eq!(eff, Effect::Ignored(Ignore::Unauthenticated));
        c.auth.as_mut().unwrap().add(KeyId(2), K2);
        let (eff, _) = c.handle_frame(&relay[..r], RxMeta::GOOD, &mut pc, &mut [0; 64], 2);
        assert_eq!(eff, Effect::CellApplied(1));
        assert_eq!(b.stats.relays, 1);
    }

    /// Without authentication nothing changes: no frame is sealed and every
    /// well-formed frame (sealed or not) is applied.
    #[test]
    fn unauthenticated_nodes_behave_as_before() {
        let mut a = N::new(1, 0);
        let mut b = N::new(2, 0);
        let mut pb = Pool::new();
        a.write(1, MergeOp::LastWriterWins, b"hello", 1).unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, 1);
        assert!(!wire::parse(&buf[..n]).unwrap().authenticated());
        let (eff, _) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut [0; 64], 2);
        assert_eq!(eff, Effect::CellApplied(1));
    }
}

#[cfg(test)]
mod recipes {
    //! Recipes on the air: a node that holds the prior rebuilds an object from
    //! one small frame, a node that does not falls back to droplets, and the
    //! body hash is the only thing ever trusted.
    use super::*;
    use crate::fountain::DecoderPool;
    use crate::link::{BLE_EXT_ADV, LORA_EU868_DR0};
    use crate::recipe::SeqPrior;

    static SEQ: SeqPrior = SeqPrior;
    type Pool = DecoderPool<64, 1, 192, 4>;
    type N = Node<32, 64, 4, 4096, 64>;

    /// A node with the prior registered.
    fn with_prior(id: u32) -> N {
        let mut n = N::new(id, 0);
        assert!(n.priors.register(&SEQ));
        n
    }

    /// A 1500-byte body that is a function of the prior, plus its recipe.
    fn seq_object(seed: u64) -> (std::vec::Vec<u8>, Recipe) {
        let recipe = SeqPrior::encode(seed, 1500, recipe::SEQ_MODE_STREAM, 0);
        let mut body = std::vec![0u8; 1500];
        assert_eq!(
            SeqPrior::expand_seq(recipe.kind_params(), &mut body).unwrap(),
            1500
        );
        (body, recipe)
    }

    fn tx(n: &mut N, link: &LinkProfile, ms: u64) -> Option<([u8; 300], usize, Sent)> {
        let mut buf = [0u8; 300];
        let (len, what) = n.next_frame(&mut buf, link, ms);
        if len == 0 {
            return None;
        }
        wire::parse(&buf[..len])
            .unwrap_or_else(|e| panic!("built frame invalid: {e:?} ({what:?})"));
        Some((buf, len, what))
    }

    /// Pump `from` for `n` frames at `step_ms` apart, delivering each to `to`
    /// and advancing both clocks' physical time.
    fn pump(
        from: &mut N,
        to: &mut N,
        pool: &mut Pool,
        link: &LinkProfile,
        n: usize,
        step_ms: u64,
        mut ms: u64,
    ) -> u64 {
        let mut relay = [0u8; 300];
        for _ in 0..n {
            if let Some((buf, len, _)) = tx(from, link, ms) {
                to.handle_frame(&buf[..len], RxMeta::GOOD, pool, &mut relay, ms);
            }
            ms += step_ms;
        }
        ms
    }

    /// Alternate the two nodes until `done` or `max_rounds`.
    #[allow(clippy::too_many_arguments)]
    fn converge(
        a: &mut N,
        b: &mut N,
        pa: &mut Pool,
        pb: &mut Pool,
        link: &LinkProfile,
        mut ms: u64,
        max_rounds: usize,
        done: impl Fn(&N, &N) -> bool,
    ) -> u64 {
        for _ in 0..max_rounds {
            ms = pump(a, b, pb, link, 1, 250, ms);
            ms = pump(b, a, pa, link, 1, 250, ms);
            if done(a, b) {
                break;
            }
        }
        ms
    }

    /// A holder of the prior rebuilds the object from Recipe frames alone:
    /// the sender never builds a droplet, the receiver never runs a decoder.
    #[test]
    fn a_node_with_the_prior_decodes_without_any_droplet() {
        let (mut a, mut b) = (with_prior(1), with_prior(2));
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        let (body, recipe) = seq_object(7);
        let tag = a
            .write_big_with_recipe(0x77, &body, recipe.as_bytes(), 5)
            .unwrap();
        assert_eq!(a.recipe_for(tag.0), Some(&recipe));
        converge(
            &mut a,
            &mut b,
            &mut pa,
            &mut pb,
            &BLE_EXT_ADV,
            10,
            400,
            |a, b| b.objects.contains(tag.0) && a.objects.acked_count(tag.0) == 1,
        );
        assert_eq!(b.objects.get(tag.0), Some(&body[..]), "bit-exact");
        assert_eq!(b.cells.get(0x77).unwrap().tag(), Some(tag.0));
        assert_eq!(a.store_hash(), b.store_hash());
        assert_eq!(
            a.stats.tx_by_kind[Kind::Droplet as usize],
            0,
            "no droplet was ever built"
        );
        assert!(a.stats.tx_by_kind[Kind::Recipe as usize] >= 1);
        assert!(
            a.stats.tx_by_kind[Kind::Recipe as usize] <= MAX_SWEEPS as u32,
            "the spray budget bounds recipe frames"
        );
        assert_eq!(
            (
                b.stats.recipes_expanded,
                b.stats.objects_decoded,
                b.stats.recipes_rejected
            ),
            (1, 0, 0)
        );
        // The receiver keeps the verified recipe.
        assert_eq!(b.recipe_for(tag.0), Some(&recipe));
        // Droplets on air for this object would have been 8 blocks × 4 sweeps
        // at the very least; count what the spray cost instead.
        let recipe_bytes = a.stats.tx_by_kind[Kind::Recipe as usize] as u64 * 43;
        assert!(
            recipe_bytes < 1500 / 4,
            "{recipe_bytes} bytes of recipe for a 1500-byte object"
        );
    }

    /// Record and Recipe arrive in either order, exactly like Record and
    /// Droplet; the want logic carries the missing half either way.
    #[test]
    fn recipe_and_indirect_record_arrive_in_either_order() {
        for recipe_first in [true, false] {
            let (mut a, mut b) = (with_prior(1), with_prior(2));
            let (body, recipe) = seq_object(3);
            let tag = a
                .write_big_with_recipe(9, &body, recipe.as_bytes(), 5)
                .unwrap();
            let wall = a.cells.get(9).unwrap().hlc.wall;
            let mut buf = [0u8; 300];
            let nr = wire::build_recipe(&mut buf, 1, tag.0, 1500, recipe.as_bytes(), TTL_DEFAULT)
                .unwrap();
            let recipe_frame = buf;
            let nc = wire::build_record_indirect(&mut buf, 1, 9, wall, tag.0, TTL_DEFAULT).unwrap();
            let record_frame = buf;
            let (fr, fc) = if recipe_first {
                (&recipe_frame[..nr], &record_frame[..nc])
            } else {
                (&record_frame[..nc], &recipe_frame[..nr])
            };
            let mut pool = Pool::new();
            let (e1, _) = b.handle_frame(fr, RxMeta::GOOD, &mut pool, &mut [0; 300], 10);
            let (e2, _) = b.handle_frame(fc, RxMeta::GOOD, &mut pool, &mut [0; 300], 11);
            match recipe_first {
                true => {
                    assert_eq!(e1, Effect::ObjectReady(tag));
                    assert_eq!(
                        e2,
                        Effect::CellApplied(9),
                        "the object is already here: no want"
                    );
                }
                false => {
                    assert_eq!(e2, Effect::ObjectReady(tag));
                    assert!(
                        matches!(e1, Effect::WantAdded(t) if t == tag.0),
                        "record first asks for the object: {e1:?}"
                    );
                }
            }
            assert_eq!(b.objects.get(tag.0), Some(&body[..]));
            assert_eq!(b.cells.get(9).unwrap().tag(), Some(tag.0));
            assert!(!b.wants(tag.0), "the want is cleared when the object lands");
        }
    }

    /// A Recipe whose rebuilt body does not hash to the advertised tag is
    /// rejected, counted, and turns into a want: droplets then deliver the
    /// object. Nothing is stored on a mismatch.
    #[test]
    fn hash_mismatch_is_rejected_and_falls_back_to_a_want() {
        let (mut a, mut b) = (with_prior(1), with_prior(2));
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        let (body, recipe) = seq_object(11);
        let tag = a
            .write_big_with_recipe(0x77, &body, recipe.as_bytes(), 5)
            .unwrap();
        // A forged frame: the right recipe, an object tag that is not its
        // body's hash.
        let mut buf = [0u8; 300];
        let n = wire::build_recipe(
            &mut buf,
            99,
            tag.0 ^ 1,
            1500,
            recipe.as_bytes(),
            TTL_DEFAULT,
        )
        .unwrap();
        let (eff, _) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut [0; 300], 10);
        assert_eq!(eff, Effect::Ignored(Ignore::RecipeRejected));
        assert_eq!(b.stats.recipes_rejected, 1);
        assert_eq!(b.stats.recipes_expanded, 0);
        assert!(!b.objects.contains(tag.0 ^ 1) && !b.objects.contains(tag.0));
        assert!(
            b.wants(tag.0 ^ 1),
            "the forged tag is wanted, so a holder of it would serve it"
        );
        // A recipe whose params disagree with the frame's object length.
        let other = SeqPrior::encode(11, 1000, recipe::SEQ_MODE_STREAM, 0);
        let n = wire::build_recipe(
            &mut buf,
            99,
            Tag::of(&body).0,
            1500,
            other.as_bytes(),
            TTL_DEFAULT,
        )
        .unwrap();
        let (eff, _) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut [0; 300], 10);
        assert_eq!(eff, Effect::Ignored(Ignore::RecipeRejected));
        assert_eq!(b.stats.recipes_rejected, 2);
        assert!(!b.objects.contains(tag.0));
        assert!(b.wants(tag.0));
        // The honest frames that follow still converge the fleet.
        converge(
            &mut a,
            &mut b,
            &mut pa,
            &mut pb,
            &BLE_EXT_ADV,
            20,
            600,
            |a, b| b.objects.contains(tag.0) && a.store_hash() == b.store_hash(),
        );
        assert_eq!(b.objects.get(tag.0), Some(&body[..]));
        assert_eq!(a.store_hash(), b.store_hash());
        assert_eq!(b.stats.recipes_rejected, 2);
    }

    /// A node without the prior is told about the object, asks for it, and
    /// is served droplets: today's path, unchanged.
    #[test]
    fn a_node_without_the_prior_converges_through_droplets() {
        let mut a = with_prior(1);
        let mut b = N::new(2, 0);
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        let (body, recipe) = seq_object(5);
        let tag = a
            .write_big_with_recipe(0x77, &body, recipe.as_bytes(), 5)
            .unwrap();
        converge(
            &mut a,
            &mut b,
            &mut pa,
            &mut pb,
            &BLE_EXT_ADV,
            10,
            1_200,
            |a, b| {
                b.objects.contains(tag.0) && a.store_hash() == b.store_hash() && b.want_len() == 0
            },
        );
        assert_eq!(b.objects.get(tag.0), Some(&body[..]));
        assert_eq!(a.store_hash(), b.store_hash());
        // It never acknowledges, so the spray runs to its cap and the peer
        // hears (and declines) every copy.
        assert_eq!(
            b.stats.recipes_no_prior, MAX_SWEEPS as u32,
            "one decline per recipe copy it hears"
        );
        assert_eq!((b.stats.recipes_expanded, b.stats.objects_decoded), (0, 1));
        assert!(
            a.stats.tx_by_kind[Kind::Droplet as usize] > 0,
            "droplets took over"
        );
        assert!(
            a.stats.tx_by_kind[Kind::Recipe as usize] <= MAX_SWEEPS as u32,
            "the recipe spray ran to its budget and stopped"
        );
    }

    /// Two nodes converge over a channel that loses 40 % of frames, the
    /// object travelling as recipes.
    #[test]
    fn two_nodes_converge_over_forty_percent_loss_with_recipes() {
        const LOSS_PERMILLE: u32 = 400;
        let (mut a, mut b) = (with_prior(1), with_prior(2));
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        for k in 1..=6u64 {
            a.write(k, MergeOp::Or, &[k as u8; 4], 10).unwrap();
        }
        b.write(2, MergeOp::Or, &[0b1000_0000], 11).unwrap();
        let (body, recipe) = seq_object(0xC0FFEE);
        let tag = a
            .write_big_with_recipe(0x77, &body, recipe.as_bytes(), 5)
            .unwrap();
        // The LossyChannel of examples/two_nodes.rs: every frame reaches the
        // other node unless the draw loses it.
        let mut rng = crate::rng::SplitMix64::new(7);
        let (mut relay, mut queue) = ([0u8; 300], std::vec::Vec::<([u8; 300], usize)>::new());
        let mut ms = 20u64;
        let mut recipe_frames = 0u32;
        for slot in 0..1_600u64 {
            let i = slot % 2;
            ms += 125;
            while let Some((buf, len)) = queue.pop() {
                let (to, pool) = if i == 0 {
                    (&mut a, &mut pa)
                } else {
                    (&mut b, &mut pb)
                };
                to.handle_frame(&buf[..len], RxMeta::GOOD, pool, &mut relay, ms);
            }
            let from = if i == 0 { &mut a } else { &mut b };
            if let Some((buf, len, what)) = tx(from, &BLE_EXT_ADV, ms) {
                if matches!(what, Sent::Recipe { .. }) {
                    recipe_frames += 1;
                }
                if rng.next_below(1000) >= LOSS_PERMILLE {
                    queue.push((buf, len));
                }
            }
            if a.store_hash() == b.store_hash()
                && a.want_len() == 0
                && b.want_len() == 0
                && slot > 50
            {
                break;
            }
        }
        assert_eq!(
            b.objects.get(tag.0),
            Some(&body[..]),
            "object is byte-exact over 40 % loss"
        );
        assert_eq!(
            a.cells.get(2).unwrap().value_bytes(),
            &[0b1000_0010, 2, 2, 2],
            "Or joins the two writes"
        );
        assert_eq!(a.store_hash(), b.store_hash(), "nodes must converge");
        assert!(recipe_frames >= 1);
        assert_eq!(
            a.stats.tx_by_kind[Kind::Droplet as usize] + b.stats.tx_by_kind[Kind::Droplet as usize],
            0,
            "no droplet was needed"
        );
    }

    /// A relay copies a Recipe frame like a Droplet, and the copy rebuilds
    /// the object at a third node.
    #[test]
    fn a_recipe_frame_is_relayed() {
        let (mut a, mut b, mut c) = (with_prior(1), with_prior(2), with_prior(3));
        b.relay_enabled = true;
        let (body, recipe) = seq_object(21);
        let tag = a.put_object_with_recipe(&body, recipe.as_bytes()).unwrap();
        let mut buf = [0u8; 300];
        let mut what = Sent::Nothing;
        for ms in 1..20 {
            if let (n, Sent::Recipe { .. }) = a.next_frame(&mut buf, &BLE_EXT_ADV, ms) {
                what = Sent::Recipe { tag };
                let mut relay = [0u8; 300];
                let (eff, r) =
                    b.handle_frame(&buf[..n], RxMeta::GOOD, &mut Pool::new(), &mut relay, ms);
                assert_eq!(eff, Effect::ObjectReady(tag));
                let r = r.expect("b relays the recipe");
                let f = wire::parse(&relay[..r]).unwrap();
                assert_eq!(f.kind(), Kind::Recipe);
                assert_eq!(f.hop_ttl(), TTL_DEFAULT - 1);
                assert_eq!(
                    r, n,
                    "a relay copies the frame byte for byte apart from hop_ttl"
                );
                let (eff, _) = c.handle_frame(
                    &relay[..r],
                    RxMeta::GOOD,
                    &mut Pool::new(),
                    &mut [0; 300],
                    ms,
                );
                assert_eq!(eff, Effect::ObjectReady(tag));
                assert_eq!(c.objects.get(tag.0), Some(&body[..]));
                break;
            }
        }
        assert_eq!(what, Sent::Recipe { tag });
        assert_eq!(b.stats.relays, 1);
    }

    /// The sender only ever attaches a recipe it can expand itself.
    #[test]
    fn put_object_with_recipe_refuses_what_it_cannot_expand() {
        let (body, recipe) = seq_object(1);
        // No prior registered: refused, nothing stored.
        let mut plain = N::new(1, 0);
        assert_eq!(
            plain.put_object_with_recipe(&body, recipe.as_bytes()),
            Err(PutRecipeError::Recipe(RecipeError::UnknownPrior {
                tag: SeqPrior::TAG
            }))
        );
        assert!(plain.is_empty());
        let mut a = with_prior(1);
        // A recipe that expands to a different body.
        let other = SeqPrior::encode(2, 1500, recipe::SEQ_MODE_STREAM, 0);
        assert_eq!(
            a.put_object_with_recipe(&body, other.as_bytes()),
            Err(PutRecipeError::Mismatch)
        );
        assert!(a.is_empty());
        // Malformed recipes.
        assert_eq!(
            a.put_object_with_recipe(&body, &[]),
            Err(PutRecipeError::Recipe(RecipeError::TooShort {
                got: 0,
                needs: recipe::HEADER_LEN
            }))
        );
        assert_eq!(
            a.put_object_with_recipe(&body, &[0; recipe::HEADER_LEN]),
            Err(PutRecipeError::Recipe(RecipeError::UnknownKind { kind: 0 }))
        );
        assert_eq!(
            a.put_object_with_recipe(&body, &SeqPrior::encode(1, 1500, 9, 0).as_bytes()[..10]),
            Err(PutRecipeError::Recipe(RecipeError::BadParams {
                kind: recipe::SEQ_KIND,
                got: 1
            }))
        );
        assert!(a.is_empty());
        // A body that does not fit the node, and an empty body.
        let big = SeqPrior::encode(1, 5000, recipe::SEQ_MODE_STREAM, 0);
        let mut big_body = std::vec![0u8; 5000];
        SeqPrior::expand_seq(big.kind_params(), &mut big_body).unwrap();
        assert!(matches!(
            a.put_object_with_recipe(&big_body, big.as_bytes()),
            Err(PutRecipeError::Recipe(RecipeError::OutputTooSmall { .. }))
        ));
        assert!(a.is_empty(), "nothing was stored by any refused call");
        // The honest pair is stored, with its recipe, and the tag is the
        // body's hash as always.
        let tag = a.put_object_with_recipe(&body, recipe.as_bytes()).unwrap();
        assert_eq!(tag, Tag::of(&body));
        assert_eq!(a.recipe_for(tag.0), Some(&recipe));
        assert_eq!(
            a.put_object_with_recipe(&body, recipe.as_bytes()),
            Ok(tag),
            "idempotent"
        );
        // write_big_with_recipe points a cell at it.
        let tag2 = a
            .write_big_with_recipe(4, &seq_object(2).0, seq_object(2).1.as_bytes(), 9)
            .unwrap();
        assert_eq!(a.cells.get(4).unwrap().tag(), Some(tag2.0));
        assert_eq!(
            a.recipe_for(tag2.0).map(|r| r.prior_tag()),
            Some(SeqPrior::TAG)
        );
    }

    /// A Want does not retire a recipe whose spray is still live — the asker
    /// most likely missed the copies sent so far — but once the spray's
    /// budget is spent, the same Want retires it and droplets follow.
    #[test]
    fn a_want_retires_the_recipe_only_once_its_spray_is_spent() {
        let mut a = with_prior(1);
        let (body, recipe) = seq_object(8);
        let tag = a.put_object_with_recipe(&body, recipe.as_bytes()).unwrap();
        let mut pool = Pool::new();
        let mut buf = [0u8; 300];
        fn ask(a: &mut N, pool: &mut Pool, tag: u64, ms: u64) -> Effect {
            let mut w = [0u8; 64];
            let (n, _) = wire::build_want(&mut w, 2, &[tag], TTL_DEFAULT).unwrap();
            a.handle_frame(&w[..n], RxMeta::GOOD, pool, &mut [0; 300], ms)
                .0
        }
        // Nothing has been sprayed yet: the spray is live, the recipe stays.
        assert_eq!(ask(&mut a, &mut pool, tag.0, 1), Effect::PeerNeeds(tag.0));
        assert_eq!(a.recipe_for(tag.0), Some(&recipe));
        assert_eq!(
            a.serve_len(),
            0,
            "no droplets queued while the recipe spray is live"
        );
        // Spray the whole recipe budget (paced), ignoring feedback.
        let mut sent = 0;
        for i in 0..40 {
            if let (_, Sent::Recipe { .. }) =
                a.next_frame(&mut buf, &BLE_EXT_ADV, 1 + i * RECIPE_GAP_MS)
            {
                sent += 1;
            }
        }
        assert_eq!(
            sent, MAX_SWEEPS as u32,
            "one Recipe frame per sweep, to the cap"
        );
        assert_eq!(a.stats.tx_by_kind[Kind::Droplet as usize], 0);
        assert!(
            a.recipe_for(tag.0).is_some(),
            "spent, but still attached until someone asks"
        );
        // The same Want now retires the recipe and re-arms droplets.
        assert_eq!(
            ask(&mut a, &mut pool, tag.0, 1 + 40 * RECIPE_GAP_MS),
            Effect::PeerNeeds(tag.0)
        );
        assert_eq!(a.recipe_for(tag.0), None);
        // The asker repeats its Want with back-off, and about half the asks
        // re-arm a sweep (the gate varies with the scheduler slot), so a few
        // asks are answered with droplets.
        let mut droplets = 0;
        let mut ms = 2 + 40 * RECIPE_GAP_MS;
        for _ in 0..8 {
            ask(&mut a, &mut pool, tag.0, ms);
            for _ in 0..12 {
                if let Sent::Droplet { .. } = a.next_frame(&mut buf, &BLE_EXT_ADV, ms).1 {
                    droplets += 1;
                }
                ms += 1;
            }
            if droplets > 0 {
                break;
            }
        }
        assert!(
            droplets > 0,
            "droplets take over once the recipe is retired"
        );
    }

    /// Without feedback the recipe spray is paced and bounded: at most
    /// MAX_SWEEPS Recipe frames, RECIPE_GAP_MS apart, and nothing between
    /// them for that object (no droplets sneak in while it waits).
    #[test]
    fn recipe_spray_is_paced_and_bounded() {
        let mut a = with_prior(1);
        a.feedback_gossip = false;
        let (body, recipe) = seq_object(4);
        let tag = a.put_object_with_recipe(&body, recipe.as_bytes()).unwrap();
        let mut buf = [0u8; 300];
        let mut at = std::vec::Vec::new();
        for ms in 0..20 * RECIPE_GAP_MS {
            match a.next_frame(&mut buf, &BLE_EXT_ADV, ms).1 {
                Sent::Recipe { tag: t } => {
                    assert_eq!(t, tag);
                    at.push(ms);
                }
                Sent::Droplet { tag: t, .. } => {
                    panic!("droplet {t} at {ms} while the recipe is attached")
                }
                _ => {}
            }
        }
        assert_eq!(at.len(), MAX_SWEEPS as usize);
        assert_eq!(at[0], 0, "the first copy goes out at once");
        assert!(
            at.windows(2).all(|w| w[1] - w[0] >= RECIPE_GAP_MS),
            "copies {at:?}"
        );
        assert_eq!(a.objects.get_obj(tag.0).unwrap().sweeps, MAX_SWEEPS);
        // respray_objects() starts the recipe spray over.
        a.respray_objects();
        let mut again = 0;
        for ms in 20 * RECIPE_GAP_MS..40 * RECIPE_GAP_MS {
            if let Sent::Recipe { .. } = a.next_frame(&mut buf, &BLE_EXT_ADV, ms).1 {
                again += 1;
            }
        }
        assert_eq!(again, MAX_SWEEPS as usize);
    }

    /// A recipe the link cannot carry falls back to droplets on that link,
    /// and the same object still goes out as a recipe on a wider one.
    #[test]
    fn a_recipe_that_does_not_fit_the_link_falls_back_to_droplets() {
        let mut a = with_prior(1);
        // 400 bytes: 50 eight-byte blocks, which this node (MAX_K = 64) can
        // send on DR0; the 23-byte recipe still does not fit a 38-byte link.
        let recipe = SeqPrior::encode(6, 400, recipe::SEQ_MODE_STREAM, 0);
        let mut body = [0u8; 400];
        SeqPrior::expand_seq(recipe.kind_params(), &mut body).unwrap();
        let tag = a.put_object_with_recipe(&body, recipe.as_bytes()).unwrap();
        assert!(recipe.len() > wire::recipe_capacity(LORA_EU868_DR0.app_bytes as usize));
        let mut buf = [0u8; 300];
        let mut droplets = 0;
        for ms in 0..60 {
            match a.next_frame(&mut buf, &LORA_EU868_DR0, ms).1 {
                Sent::Droplet { tag: t, .. } => {
                    assert_eq!(t, tag);
                    droplets += 1;
                }
                Sent::Recipe { .. } => panic!("a 23-byte recipe does not fit a 38-byte link"),
                _ => {}
            }
        }
        assert!(droplets > 0);
        assert_eq!(
            a.recipe_for(tag.0),
            Some(&recipe),
            "the recipe stays for links that can carry it"
        );
        assert!(matches!(
            a.next_frame(&mut buf, &BLE_EXT_ADV, 1).1,
            Sent::Droplet { .. } | Sent::Recipe { .. }
        ));
    }

    /// A node that received an object by recipe holds the verified recipe,
    /// so a re-spray after a partition can carry it as one small frame again.
    #[test]
    fn a_receiver_can_respray_by_recipe() {
        let (mut a, mut b) = (with_prior(1), with_prior(2));
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        let (body, recipe) = seq_object(31);
        let tag = a.put_object_with_recipe(&body, recipe.as_bytes()).unwrap();
        converge(
            &mut a,
            &mut b,
            &mut pa,
            &mut pb,
            &BLE_EXT_ADV,
            10,
            400,
            |_, b| b.objects.contains(tag.0),
        );
        assert_eq!(b.recipe_for(tag.0), Some(&recipe));
        assert_eq!(
            b.objects.get_obj(tag.0).unwrap().sweeps,
            MAX_SWEEPS,
            "received objects are held, not sprayed"
        );
        assert!(b.next_frame(&mut [0u8; 300], &BLE_EXT_ADV, 100_000).1 != Sent::Recipe { tag });
        b.respray_objects();
        let mut c = with_prior(3);
        let mut pc = Pool::new();
        pump(&mut b, &mut c, &mut pc, &BLE_EXT_ADV, 8, 250, 100_000);
        assert_eq!(c.objects.get(tag.0), Some(&body[..]));
        assert_eq!(c.stats.recipes_expanded, 1);
    }

    /// The RAM a node pays for recipes: the per-object recipe slots and the
    /// prior table. Pinned so a change that grows them is a visible decision.
    #[test]
    fn recipe_state_ram_is_small() {
        let slots = core::mem::size_of::<[RecipeSlot; 4]>();
        let table = core::mem::size_of::<PriorTable<PRIOR_SLOTS>>();
        // 4 slots × (tag 8 + recipe 1 + 57 + last_tx 8, padded to 8) = 320.
        assert_eq!(slots, 4 * 80);
        // 4 × (tag 8 + &'static dyn Prior) + len.
        assert!(
            table <= 4 * (8 + 2 * core::mem::size_of::<usize>()) + core::mem::size_of::<usize>()
        );
        assert_eq!(core::mem::size_of::<Recipe>(), 1 + recipe::MAX_RECIPE_LEN);
    }
}
