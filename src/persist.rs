//! Snapshot and restore of a node's whole persistent state.
//!
//! A node that loses power must come back with its cells and objects, at a
//! clock that is ahead of everything it ever stamped, and keep converging with
//! its peers as if nothing had happened. This module writes that state down in
//! a fixed, little-endian, CRC-protected format and reads it back **without
//! touching the node unless the whole image is valid**.
//!
//! # What is persisted
//!
//! * every **cell**: key, HLC stamp (`wall` and writer `node`), merge rule,
//!   `indirect` flag, value length, value bytes, and the acknowledgement mask;
//! * every **object**: content tag, body length, body, completed sweeps, next
//!   droplet id, and the acknowledgement mask;
//! * the **peer table**: peer id and when it was last heard;
//! * the node's **id**, its **HLC wall**, and its **store hash** (see the
//!   header in `docs/PERSISTENCE.md`).
//!
//! # What is not persisted
//!
//! * **Authentication keys** (`Node::auth`). A snapshot is plain bytes that an
//!   operator may dump over a serial port; fleet keys never belong in it. Set
//!   `auth` again after a reboot.
//! * **Configuration**: `relay_enabled`, `feedback_gossip`, `ack_target`. These
//!   are the firmware's choices, not the fleet's state, and restore leaves them
//!   as the caller set them.
//! * **Counters** (`Node::stats`): they answer "since boot".
//! * **Scheduler state**: the want set, the serve set, the relay de-duplication
//!   cache, the Index sweep cursor and the per-cell broadcast counters. All of
//!   it is rebuilt by anti-entropy — peers re-ask for what they lack, Index
//!   heartbeats re-advertise the whole store, and a restored cell is gossip-
//!   worthy again (see below). Persisting it would only replay decisions that
//!   were right before the power loss and may be wrong after it.
//! * **Peers and acknowledgements** are written down but [`read_from`] does
//!   not reinstate them: a peer's `last_heard` is a time in the caller's
//!   `phys_ms` epoch, which a reboot may reset, and a stale "peer holds this"
//!   bit would silence gossip towards a peer that no longer holds it. Both are
//!   re-learned from the first frame each peer sends. [`restore_peers`] opts
//!   back in, stamped with the caller's current time so the table expires
//!   normally.
//!
//! # Safety
//!
//! [`read_from`] validates the *entire* image — structure, bounds, reserved
//! bits, duplicate keys, object content tags, then the CRC-32 — before it
//! mutates the node. Any defect leaves the node exactly as it was and returns
//! a specific [`PersistError`]. Restore needs an empty node
//! ([`PersistError::NotEmpty`]): a lattice has no "remove", so state can only
//! be joined in, and joining into a node that already holds cells would
//! produce something other than the snapshot.
//!
//! # Restore policy
//!
//! * **Clock.** The node's HLC is advanced past the saved clock *and* past
//!   every saved cell stamp with [`Hlc::observe`], so the next local stamp is
//!   strictly greater than anything the fleet has seen from this node — even
//!   when the physical clock restarted at zero. Without this, a write to a key
//!   the node already holds would compare older than the stored stamp and be
//!   silently dropped as stale.
//! * **Identity.** The node keeps the id the caller gave it. The saved id is
//!   informational ([`peek`]); cells keep their writers' ids whatever they are.
//! * **Gossip.** Cells are restored as freshly received (one broadcast pass)
//!   and the node's own cells as freshly written (the full redundancy cap),
//!   exactly as [`Node::refresh`] arranges, and an Index sweep is scheduled so
//!   peers can diff against the restored store at once. Objects resume their
//!   spray at the saved sweep and droplet id.
//! * **Eviction order.** Objects are written oldest-inserted first, so the
//!   restored store evicts in the same order the saved one would have.
//!
//! # Example
//!
//! ```
//! use csfl_sync::node::NodeSmall;
//! use csfl_sync::persist;
//! use csfl_sync::store::MergeOp;
//!
//! let mut node = NodeSmall::new(7, 1_000);
//! node.write(0x1001, MergeOp::Or, &[0b0001], 1_000).unwrap();
//! node.write_big(0x2002, b"a plan too long for one frame on a slow link", 1_001).unwrap();
//!
//! // Into a buffer you sized yourself ...
//! let needed = persist::snapshot_len(&node).unwrap();
//! let mut out = vec![0u8; needed];
//! assert_eq!(persist::to_bytes(&node, &mut out).unwrap(), needed);
//!
//! // ... or streamed, chunk by chunk, straight into a flash writer.
//! let mut streamed = Vec::new();
//! let n = persist::write_into(&node, &mut |chunk| streamed.extend_from_slice(chunk)).unwrap();
//! assert_eq!(&streamed[..n], &out[..]);
//!
//! // After a power loss: a fresh node, a clock that restarted at zero.
//! let mut restored = NodeSmall::new(7, 0);
//! persist::read_from(&out, &mut restored).unwrap();
//! assert_eq!(restored.store_hash(), node.store_hash());
//! ```
//!
//! The byte layout, the version policy and a flash double-buffering recipe
//! are documented in `docs/PERSISTENCE.md`.

use crate::bytes::Reader;
use crate::clock::Hlc;
use crate::hal::RxMeta;
use crate::hash::Tag;
use crate::node::{DropletOutcome, DropletSink, Node};
use crate::peers::{ack_bit, AckMask, MAX_PEERS};
use crate::store::{counter_is_valid, Merge, MergeOp, MAX_SWEEPS};
use crate::wire;

/// The first eight bytes of every snapshot.
pub const MAGIC: &[u8; 8] = b"CSFLSNAP";

/// The only format version this build writes and reads.
pub const FORMAT_VERSION: u8 = 1;

/// Length of the fixed header: magic, version, flags, the three counts, the
/// node id, the clock wall and the store hash.
pub const HEADER_LEN: usize = 36;

/// Length of the CRC-32 trailer.
pub const CRC_LEN: usize = 4;

/// What erased flash reads. Any number of these may follow the CRC.
pub const ERASED: u8 = 0xFF;

/// Key, stamp, attributes, length and ack mask: the part of a cell record that
/// does not vary.
const CELL_FIXED: usize = 8 + 8 + 4 + 1 + 1 + 4;
/// Tag, length, sweeps, next id and ack mask: the part of an object record
/// that does not vary.
const OBJ_FIXED: usize = 8 + 2 + 1 + 4 + 4;
/// One peer record: id and last-heard time.
const PEER_LEN: usize = 4 + 8;
/// A Beacon is 25 bytes; sealed with a MAC trailer, 45.
const FRAME_BUF: usize = 64;

/// Why a snapshot could not be written or restored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistError {
    /// The input is shorter than the fixed header.
    TooShort,
    /// The first eight bytes are not [`MAGIC`].
    BadMagic,
    /// The format version is not one this build reads. Readers accept exactly
    /// [`FORMAT_VERSION`]; see the version policy in `docs/PERSISTENCE.md`.
    UnsupportedVersion(u8),
    /// Reserved bits are set: in the header's flags byte, or in a cell's
    /// attribute byte.
    ReservedBits,
    /// The records a count announces are not all there, or the CRC trailer is
    /// missing. A snapshot cut short by a power loss during writing looks
    /// like this.
    Truncated,
    /// Bytes other than erased-flash padding ([`ERASED`]) follow the CRC.
    TrailingBytes,
    /// The CRC-32 trailer does not match the bytes it covers.
    CrcMismatch {
        /// The trailer as stored.
        stored: u32,
        /// The CRC-32 of the bytes before the trailer.
        computed: u32,
    },
    /// A record count or a value length exceeds what this node can hold — for
    /// example a `NodeMedium` image restored into a `NodeSmall`.
    CapacityExceeded,
    /// A record is not one the stores could have produced: an unknown merge
    /// rule, an empty value, an indirect value that is not 8 bytes, an
    /// indirect cell under a rule other than `LastWriterWins`, or more sweeps
    /// than [`MAX_SWEEPS`].
    Malformed(&'static str),
    /// The same cell key, object tag or peer id appears twice.
    Duplicate(u64),
    /// An object body does not hash to its tag. The CRC passed, so the image
    /// was assembled rather than corrupted.
    TagMismatch(u64),
    /// The node already holds cells or objects. Restore into a fresh
    /// `Node::new`.
    NotEmpty,
    /// The output buffer is smaller than the snapshot.
    BufferTooSmall {
        /// Bytes the snapshot needs.
        needed: usize,
        /// Bytes the buffer has.
        have: usize,
    },
    /// A cell holds a value the format cannot write down: an empty value, one
    /// longer than the cell width, or an indirect value that is not an 8-byte
    /// tag under `LastWriterWins`. Only reachable by writing through
    /// [`crate::store::LatticeStore::get_mut`].
    InvalidCell {
        /// The offending cell's key.
        key: u64,
    },
    /// An object holds a body the format cannot write down: an empty body, one
    /// longer than the object width, or more sweeps than [`MAX_SWEEPS`]. Only
    /// reachable by writing through [`crate::store::ObjectStore::get_mut`].
    InvalidObject {
        /// The offending object's tag.
        tag: u64,
    },
    /// A guarantee that validation established did not hold while applying.
    /// This is a bug in this crate; the node may hold part of the snapshot and
    /// must be discarded.
    Internal,
}

impl core::fmt::Display for PersistError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PersistError::TooShort => {
                write!(f, "snapshot is shorter than the {HEADER_LEN}-byte header")
            }
            PersistError::BadMagic => write!(f, "not a csfl-sync snapshot (bad magic)"),
            PersistError::UnsupportedVersion(v) => {
                write!(f, "snapshot format version {v} is not supported (this build reads {FORMAT_VERSION})")
            }
            PersistError::ReservedBits => write!(f, "reserved bits are set"),
            PersistError::Truncated => write!(f, "snapshot is truncated"),
            PersistError::TrailingBytes => write!(f, "unexpected bytes follow the snapshot"),
            PersistError::CrcMismatch { stored, computed } => {
                write!(
                    f,
                    "CRC-32 mismatch: trailer {stored:08x}, computed {computed:08x}"
                )
            }
            PersistError::CapacityExceeded => write!(
                f,
                "snapshot holds more, or longer, entries than this node can hold"
            ),
            PersistError::Malformed(why) => write!(f, "malformed snapshot: {why}"),
            PersistError::Duplicate(id) => write!(f, "entry {id:#x} appears twice"),
            PersistError::TagMismatch(tag) => {
                write!(f, "object {tag:#018x} does not hash to its tag")
            }
            PersistError::NotEmpty => {
                write!(f, "node already holds state; restore into a fresh node")
            }
            PersistError::BufferTooSmall { needed, have } => {
                write!(
                    f,
                    "buffer of {have} bytes is too small; the snapshot needs {needed}"
                )
            }
            PersistError::InvalidCell { key } => {
                write!(f, "cell {key:#x} holds a value that cannot be saved")
            }
            PersistError::InvalidObject { tag } => write!(f, "object {tag:#018x} cannot be saved"),
            PersistError::Internal => {
                write!(f, "internal error while applying a validated snapshot")
            }
        }
    }
}

/// CRC-32/ISO-HDLC of `data`: the reflected polynomial `0xEDB88320`, initial
/// value `0xFFFFFFFF`, result XORed with `0xFFFFFFFF` — the CRC of Ethernet,
/// PNG and zip. Check value for `"123456789"` is `0xCBF43926`.
///
/// The snapshot trailer uses a 32-bit CRC rather than the frames' CRC-16
/// because a snapshot is thousands of bytes read back from flash after an
/// uncontrolled power loss, not a couple hundred bytes off a radio.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = Crc32::new();
    crc.update(data);
    crc.finish()
}

/// Incremental CRC-32/ISO-HDLC.
struct Crc32(u32);

impl Crc32 {
    fn new() -> Self {
        Self(0xFFFF_FFFF)
    }

    fn update(&mut self, data: &[u8]) {
        let mut crc = self.0;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        self.0 = crc;
    }

    fn finish(self) -> u32 {
        self.0 ^ 0xFFFF_FFFF
    }
}

/// What the header of a valid snapshot says, without restoring it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotInfo {
    /// Format version the image was written with.
    pub version: u8,
    /// Header flags (zero in version 1).
    pub flags: u8,
    /// Id of the node that wrote the image. Informational: restore keeps the
    /// caller's id.
    pub node_id: u32,
    /// The writer's HLC wall at save time.
    pub clock_wall: u64,
    /// The writer's [`Node::store_hash`] at save time. A restored node hashes
    /// to exactly this.
    pub store_hash: u64,
    /// Cells in the image.
    pub cells: u16,
    /// Objects in the image.
    pub objects: u16,
    /// Peers in the image.
    pub peers: u16,
    /// Bytes from the magic to the end of the CRC, padding excluded. Exactly
    /// this many bytes are CRC-protected.
    pub len: usize,
}

/// What a reader accepts, given the node it restores into.
struct Limits {
    cells: usize,
    /// Widest inline cell value.
    cell_len: usize,
    objects: usize,
    /// Longest object body.
    obj_len: usize,
}

impl Limits {
    /// The format's own maxima: what [`peek`] accepts.
    const FORMAT: Limits = Limits {
        cells: u16::MAX as usize,
        cell_len: u8::MAX as usize,
        objects: u16::MAX as usize,
        obj_len: u16::MAX as usize,
    };
}

/// Section offsets produced by a successful walk.
struct Layout {
    info: SnapshotInfo,
    cells_at: usize,
    objects_at: usize,
    peers_at: usize,
}

/// One cell record as it lies in the image.
struct CellRec {
    key: u64,
    wall: u64,
    node: u32,
    op: MergeOp,
    indirect: bool,
    len: usize,
    /// Offset of the value bytes within the reader's slice.
    value_at: usize,
    ack: AckMask,
}

/// One object record as it lies in the image.
struct ObjRec {
    tag: u64,
    len: usize,
    /// Offset of the body within the reader's slice.
    body_at: usize,
    sweeps: u8,
    next_id: u32,
    ack: AckMask,
}

fn read_cell(r: &mut Reader<'_>, lim: &Limits) -> Result<CellRec, PersistError> {
    let key = r.u64().ok_or(PersistError::Truncated)?;
    let wall = r.u64().ok_or(PersistError::Truncated)?;
    let node = r.u32().ok_or(PersistError::Truncated)?;
    let attrs = r.u8().ok_or(PersistError::Truncated)?;
    let len = r.u8().ok_or(PersistError::Truncated)? as usize;
    let value_at = r.position();
    r.take(len).ok_or(PersistError::Truncated)?;
    let ack = r.u32().ok_or(PersistError::Truncated)?;
    if attrs >> 4 != 0 {
        return Err(PersistError::ReservedBits);
    }
    let op = MergeOp::from_u8(attrs & 0x07).ok_or(PersistError::Malformed("unknown merge rule"))?;
    let indirect = attrs & 0x08 != 0;
    if indirect && op != MergeOp::LastWriterWins {
        return Err(PersistError::Malformed(
            "indirect cell under a merge rule other than LastWriterWins",
        ));
    }
    if len == 0 {
        return Err(PersistError::Malformed("empty cell value"));
    }
    if len > lim.cell_len {
        return Err(PersistError::CapacityExceeded);
    }
    if indirect && len != 8 {
        return Err(PersistError::Malformed(
            "indirect cell value is not an 8-byte tag",
        ));
    }
    Ok(CellRec {
        key,
        wall,
        node,
        op,
        indirect,
        len,
        value_at,
        ack,
    })
}

fn read_obj(r: &mut Reader<'_>, lim: &Limits) -> Result<ObjRec, PersistError> {
    let tag = r.u64().ok_or(PersistError::Truncated)?;
    let len = r.u16().ok_or(PersistError::Truncated)? as usize;
    let body_at = r.position();
    r.take(len).ok_or(PersistError::Truncated)?;
    let sweeps = r.u8().ok_or(PersistError::Truncated)?;
    let next_id = r.u32().ok_or(PersistError::Truncated)?;
    let ack = r.u32().ok_or(PersistError::Truncated)?;
    if len == 0 {
        return Err(PersistError::Malformed("empty object body"));
    }
    if len > lim.obj_len {
        return Err(PersistError::CapacityExceeded);
    }
    if sweeps > MAX_SWEEPS {
        return Err(PersistError::Malformed("more sweeps than MAX_SWEEPS"));
    }
    Ok(ObjRec {
        tag,
        len,
        body_at,
        sweeps,
        next_id,
        ack,
    })
}

fn read_peer(r: &mut Reader<'_>) -> Result<(u32, u64), PersistError> {
    let id = r.u32().ok_or(PersistError::Truncated)?;
    let last_heard = r.u64().ok_or(PersistError::Truncated)?;
    Ok((id, last_heard))
}

/// Walk and check the whole image. On `Ok` every byte is accounted for, the
/// CRC matches, keys and tags are unique and every object hashes to its tag.
fn validate(bytes: &[u8], lim: &Limits) -> Result<Layout, PersistError> {
    if bytes.len() < HEADER_LEN {
        return Err(PersistError::TooShort);
    }
    if &bytes[..8] != MAGIC {
        return Err(PersistError::BadMagic);
    }
    let version = bytes[8];
    if version != FORMAT_VERSION {
        return Err(PersistError::UnsupportedVersion(version));
    }
    let flags = bytes[9];
    if flags != 0 {
        return Err(PersistError::ReservedBits);
    }
    let u16_at = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
    let info = SnapshotInfo {
        version,
        flags,
        cells: u16_at(10),
        objects: u16_at(12),
        peers: u16_at(14),
        node_id: u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
        clock_wall: u64::from_le_bytes(bytes[20..28].try_into().unwrap()),
        store_hash: u64::from_le_bytes(bytes[28..36].try_into().unwrap()),
        len: 0,
    };
    if info.cells as usize > lim.cells
        || info.objects as usize > lim.objects
        || info.peers as usize > MAX_PEERS
    {
        return Err(PersistError::CapacityExceeded);
    }
    let cells_at = HEADER_LEN;
    let mut r = Reader::new(&bytes[cells_at..]);
    for _ in 0..info.cells {
        let c = read_cell(&mut r, lim)?;
        // A Counter cell must hold a canonical (node, count) list: the store
        // would refuse anything else, and a snapshot must never reach the
        // store with a value it will reject.
        if c.op == MergeOp::Counter {
            let value = bytes
                .get(cells_at + c.value_at..cells_at + c.value_at + c.len)
                .ok_or(PersistError::Truncated)?;
            if !counter_is_valid(value) {
                return Err(PersistError::Malformed(
                    "counter value is not a canonical (node, count) list",
                ));
            }
        }
    }
    let objects_at = cells_at + r.position();
    let mut r = Reader::new(&bytes[objects_at..]);
    for _ in 0..info.objects {
        read_obj(&mut r, lim)?;
    }
    let peers_at = objects_at + r.position();
    let mut r = Reader::new(&bytes[peers_at..]);
    let mut peers = [(0u32, 0u64); MAX_PEERS];
    for p in peers.iter_mut().take(info.peers as usize) {
        *p = read_peer(&mut r)?;
    }
    let body_len = peers_at + r.position();
    let mut r = Reader::new(&bytes[body_len..]);
    let stored = r.u32().ok_or(PersistError::Truncated)?;
    if r.rest().iter().any(|&b| b != ERASED) {
        return Err(PersistError::TrailingBytes);
    }
    let computed = crc32(&bytes[..body_len]);
    if computed != stored {
        return Err(PersistError::CrcMismatch { stored, computed });
    }
    // Past the CRC, every byte was written by this format, so the checks below
    // can only fail for an image that was assembled by hand.
    let cells = &bytes[cells_at..objects_at];
    let mut ri = Reader::new(cells);
    for i in 0..info.cells as usize {
        let key = read_cell(&mut ri, lim)?.key;
        let mut rj = Reader::new(cells);
        for _ in 0..i {
            if read_cell(&mut rj, lim)?.key == key {
                return Err(PersistError::Duplicate(key));
            }
        }
    }
    let objects = &bytes[objects_at..peers_at];
    let mut ri = Reader::new(objects);
    for i in 0..info.objects as usize {
        let o = read_obj(&mut ri, lim)?;
        if Tag::of(&objects[o.body_at..o.body_at + o.len]).0 != o.tag {
            return Err(PersistError::TagMismatch(o.tag));
        }
        let mut rj = Reader::new(objects);
        for _ in 0..i {
            if read_obj(&mut rj, lim)?.tag == o.tag {
                return Err(PersistError::Duplicate(o.tag));
            }
        }
    }
    for i in 0..info.peers as usize {
        if peers[..i].iter().any(|&(id, _)| id == peers[i].0) {
            return Err(PersistError::Duplicate(peers[i].0 as u64));
        }
    }
    Ok(Layout {
        info: SnapshotInfo {
            len: body_len + CRC_LEN,
            ..info
        },
        cells_at,
        objects_at,
        peers_at,
    })
}

/// Describe a snapshot without restoring it: the header, validated in full
/// (structure, CRC, unique keys, object tags). Accepts any node size's image,
/// so a field tool can inspect a `NodeLarge` snapshot before deciding what to
/// do with it.
///
/// ```
/// use csfl_sync::node::NodeSmall;
/// use csfl_sync::persist;
///
/// let node = NodeSmall::new(7, 0);
/// let mut out = [0u8; 64];
/// let n = persist::to_bytes(&node, &mut out).unwrap();
/// let info = persist::peek(&out[..n]).unwrap();
/// assert_eq!((info.version, info.node_id, info.cells, info.objects, info.peers), (1, 7, 0, 0, 0));
/// assert_eq!(info.len, n);
/// ```
pub fn peek(bytes: &[u8]) -> Result<SnapshotInfo, PersistError> {
    validate(bytes, &Limits::FORMAT).map(|l| l.info)
}

/// Hands every byte of the image to `sink`, in order, updating the CRC as it
/// goes.
struct Emitter<'a, F: FnMut(&[u8]) -> Result<(), PersistError>> {
    crc: Crc32,
    total: usize,
    sink: &'a mut F,
}

impl<F: FnMut(&[u8]) -> Result<(), PersistError>> Emitter<'_, F> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), PersistError> {
        self.crc.update(bytes);
        self.total += bytes.len();
        (self.sink)(bytes)
    }
}

/// Check that every cell and object of `node` can be written down. Runs before
/// anything is emitted — and before [`Node::store_hash`], which would already
/// panic on such a cell — so an invalid node is reported, never half-written.
fn check_node<
    const SLOTS: usize,
    const B: usize,
    const OBJ_SLOTS: usize,
    const OBJ_LEN: usize,
    const MAX_K: usize,
>(
    node: &Node<SLOTS, B, OBJ_SLOTS, OBJ_LEN, MAX_K>,
) -> Result<(), PersistError> {
    for c in node.cells.iter() {
        let len = c.len as usize;
        if len == 0 || len > B || (c.indirect && (len != 8 || c.op != MergeOp::LastWriterWins)) {
            return Err(PersistError::InvalidCell { key: c.key });
        }
    }
    for o in node.objects.iter() {
        if o.len == 0 || o.len as usize > OBJ_LEN || o.sweeps > MAX_SWEEPS {
            return Err(PersistError::InvalidObject { tag: o.tag });
        }
    }
    Ok(())
}

/// Encode `node`, handing every chunk to `emit` before moving on. The node is
/// checked first ([`check_node`]); callers that need "nothing written on
/// error" pre-validate with [`snapshot_len`].
fn encode<
    const SLOTS: usize,
    const B: usize,
    const OBJ_SLOTS: usize,
    const OBJ_LEN: usize,
    const MAX_K: usize,
>(
    node: &Node<SLOTS, B, OBJ_SLOTS, OBJ_LEN, MAX_K>,
    emit: &mut impl FnMut(&[u8]) -> Result<(), PersistError>,
) -> Result<usize, PersistError> {
    let cells = node.cells.len();
    let objects = node.objects.len();
    let peers = node.peer_table().len();
    check_node(node)?;
    if cells > u16::MAX as usize || objects > u16::MAX as usize {
        return Err(PersistError::CapacityExceeded);
    }
    let mut e = Emitter {
        crc: Crc32::new(),
        total: 0,
        sink: emit,
    };

    let mut h = [0u8; HEADER_LEN];
    h[..8].copy_from_slice(MAGIC);
    h[8] = FORMAT_VERSION;
    h[10..12].copy_from_slice(&(cells as u16).to_le_bytes());
    h[12..14].copy_from_slice(&(objects as u16).to_le_bytes());
    h[14..16].copy_from_slice(&(peers as u16).to_le_bytes());
    h[16..20].copy_from_slice(&node.id.to_le_bytes());
    h[20..28].copy_from_slice(&node.clock.wall.to_le_bytes());
    h[28..36].copy_from_slice(&node.store_hash().to_le_bytes());
    e.put(&h)?;

    // Cells in slot order: the store fills its lowest free slot first, so an
    // empty store refilled in this order ends up with the same layout.
    for i in 0..SLOTS {
        let Some(c) = node.cells.at(i) else { continue };
        let len = c.len as usize;
        let mut fixed = [0u8; CELL_FIXED - 4];
        fixed[..8].copy_from_slice(&c.key.to_le_bytes());
        fixed[8..16].copy_from_slice(&c.hlc.wall.to_le_bytes());
        fixed[16..20].copy_from_slice(&c.hlc.node.to_le_bytes());
        fixed[20] = (c.op as u8) | ((c.indirect as u8) << 3);
        fixed[21] = c.len;
        e.put(&fixed)?;
        e.put(&c.value[..len])?;
        e.put(&node.cells.acked(c.key).to_le_bytes())?;
    }

    // Objects oldest-inserted first, so eviction order survives the restore.
    let mut tags = [0u64; OBJ_SLOTS];
    let mut seqs = [0u32; OBJ_SLOTS];
    let mut n = 0;
    for o in node.objects.iter() {
        tags[n] = o.tag;
        seqs[n] = o.seq;
        n += 1;
    }
    let mut order = [0usize; OBJ_SLOTS];
    for (i, o) in order.iter_mut().enumerate() {
        *o = i;
    }
    for i in 0..n {
        let mut best = i;
        for j in (i + 1)..n {
            if (seqs[order[j]], order[j]) < (seqs[order[best]], order[best]) {
                best = j;
            }
        }
        order.swap(i, best);
    }
    for &idx in &order[..n] {
        let tag = tags[idx];
        let Some(o) = node.objects.get_obj(tag) else {
            continue;
        };
        let mut head = [0u8; 10];
        head[..8].copy_from_slice(&tag.to_le_bytes());
        head[8..10].copy_from_slice(&o.len.to_le_bytes());
        e.put(&head)?;
        e.put(&o.body[..o.len as usize])?;
        let mut tail = [0u8; OBJ_FIXED - 10];
        tail[0] = o.sweeps;
        tail[1..5].copy_from_slice(&o.next_id.to_le_bytes());
        tail[5..9].copy_from_slice(&node.objects.acked(tag).to_le_bytes());
        e.put(&tail)?;
    }

    // Peers in slot order.
    let pt = node.peer_table();
    for slot in 0..MAX_PEERS {
        if let (Some(id), Some(last_heard)) = (pt.id(slot), pt.last_heard(slot)) {
            let mut p = [0u8; PEER_LEN];
            p[..4].copy_from_slice(&id.to_le_bytes());
            p[4..].copy_from_slice(&last_heard.to_le_bytes());
            e.put(&p)?;
        }
    }

    let crc = e.crc.finish().to_le_bytes();
    e.total += CRC_LEN;
    (e.sink)(&crc)?;
    Ok(e.total)
}

/// Length in bytes of `node`'s snapshot: header, records and CRC, without
/// flash padding. Call it first to size a buffer or a flash region, and to
/// learn whether the node can be written down at all.
pub fn snapshot_len<
    const SLOTS: usize,
    const B: usize,
    const OBJ_SLOTS: usize,
    const OBJ_LEN: usize,
    const MAX_K: usize,
>(
    node: &Node<SLOTS, B, OBJ_SLOTS, OBJ_LEN, MAX_K>,
) -> Result<usize, PersistError> {
    encode(node, &mut |_| Ok(()))
}

/// Write `node`'s snapshot, handing it to `sink` chunk by chunk: the header,
/// then each cell, each object (head, body, tail) and each peer, then the CRC
/// trailer. No chunk is longer than `max(OBJ_LEN, B)` bytes.
///
/// The node is validated before the first chunk, so `Err` means `sink` was
/// never called. `sink` cannot fail: a flash writer that runs out of space
/// must handle that itself, which is why the double-buffering recipe in
/// `docs/PERSISTENCE.md` writes to the spare region first and verifies before
/// switching.
///
/// ```
/// use csfl_sync::node::NodeSmall;
/// use csfl_sync::persist;
///
/// let node = NodeSmall::new(7, 0);
/// let mut bytes = Vec::new();
/// let n = persist::write_into(&node, &mut |chunk| bytes.extend_from_slice(chunk)).unwrap();
/// assert_eq!(n, bytes.len());
/// ```
pub fn write_into<
    const SLOTS: usize,
    const B: usize,
    const OBJ_SLOTS: usize,
    const OBJ_LEN: usize,
    const MAX_K: usize,
>(
    node: &Node<SLOTS, B, OBJ_SLOTS, OBJ_LEN, MAX_K>,
    sink: &mut impl FnMut(&[u8]),
) -> Result<usize, PersistError> {
    snapshot_len(node)?;
    encode(node, &mut |chunk| {
        sink(chunk);
        Ok(())
    })
}

/// Write `node`'s snapshot into `out` and return its length. Fails with
/// [`PersistError::BufferTooSmall`] — writing nothing — when `out` is shorter
/// than [`snapshot_len`] says.
pub fn to_bytes<
    const SLOTS: usize,
    const B: usize,
    const OBJ_SLOTS: usize,
    const OBJ_LEN: usize,
    const MAX_K: usize,
>(
    node: &Node<SLOTS, B, OBJ_SLOTS, OBJ_LEN, MAX_K>,
    out: &mut [u8],
) -> Result<usize, PersistError> {
    let needed = snapshot_len(node)?;
    if out.len() < needed {
        return Err(PersistError::BufferTooSmall {
            needed,
            have: out.len(),
        });
    }
    let (mut pos, have) = (0, out.len());
    let n = encode(node, &mut |chunk| {
        let end = pos + chunk.len();
        let dst = out
            .get_mut(pos..end)
            .ok_or(PersistError::BufferTooSmall { needed, have })?;
        dst.copy_from_slice(chunk);
        pos = end;
        Ok(())
    })?;
    debug_assert_eq!(n, needed);
    Ok(n)
}

/// Restore `bytes` into `node`: every cell with its stamp, merge rule and
/// value, every object with its spray position, and the clock advanced past
/// everything the snapshot ever stamped. See the module docs for what is left
/// out and why.
///
/// `node` must hold no cells or objects. Nothing is written until the whole
/// image has been validated, so every error leaves `node` exactly as it was.
pub fn read_from<
    const SLOTS: usize,
    const B: usize,
    const OBJ_SLOTS: usize,
    const OBJ_LEN: usize,
    const MAX_K: usize,
>(
    bytes: &[u8],
    node: &mut Node<SLOTS, B, OBJ_SLOTS, OBJ_LEN, MAX_K>,
) -> Result<(), PersistError> {
    if !node.is_empty() {
        return Err(PersistError::NotEmpty);
    }
    let lay = validate(
        bytes,
        &Limits {
            cells: SLOTS,
            cell_len: B,
            objects: OBJ_SLOTS,
            obj_len: OBJ_LEN,
        },
    )?;
    // Everything below is guaranteed to succeed by `validate`.
    node.clock.observe(Hlc {
        wall: lay.info.clock_wall,
        node: lay.info.node_id,
    });
    let cells = &bytes[lay.cells_at..lay.objects_at];
    let mut r = Reader::new(cells);
    for _ in 0..lay.info.cells {
        let c = read_cell(&mut r, &Limits::FORMAT).map_err(|_| PersistError::Internal)?;
        let stamp = Hlc {
            wall: c.wall,
            node: c.node,
        };
        node.clock.observe(stamp);
        let value = cells
            .get(c.value_at..c.value_at + c.len)
            .ok_or(PersistError::Internal)?;
        if node
            .cells
            .merge(c.key, stamp, c.op, value, c.indirect, &mut node.clock, 0)
            != Merge::Applied
        {
            return Err(PersistError::Internal);
        }
    }
    let objects = &bytes[lay.objects_at..lay.peers_at];
    let mut r = Reader::new(objects);
    for _ in 0..lay.info.objects {
        let o = read_obj(&mut r, &Limits::FORMAT).map_err(|_| PersistError::Internal)?;
        let body = objects
            .get(o.body_at..o.body_at + o.len)
            .ok_or(PersistError::Internal)?;
        match node.objects.insert(body) {
            Ok(t) if t.0 == o.tag => {}
            _ => return Err(PersistError::Internal),
        }
        match node.objects.get_mut(o.tag) {
            Some(obj) => {
                obj.sweeps = o.sweeps;
                obj.next_id = o.next_id;
            }
            None => return Err(PersistError::Internal),
        }
    }
    node.refresh();
    Ok(())
}

/// Restore `bytes` into `node`. The same as [`read_from`]; the name pairs
/// with [`to_bytes`].
pub fn from_bytes<
    const SLOTS: usize,
    const B: usize,
    const OBJ_SLOTS: usize,
    const OBJ_LEN: usize,
    const MAX_K: usize,
>(
    bytes: &[u8],
    node: &mut Node<SLOTS, B, OBJ_SLOTS, OBJ_LEN, MAX_K>,
) -> Result<(), PersistError> {
    read_from(bytes, node)
}

/// A decoder that decodes nothing: the peer replay in [`restore_peers`] only
/// ever feeds Beacons to the node.
struct NoSink;

impl DropletSink for NoSink {
    fn ingest(&mut self, _: Tag, _: u32, _: usize, _: usize, _: &[u8]) -> DropletOutcome {
        DropletOutcome::Malformed
    }

    fn take_body(&mut self, _: &mut [u8]) -> Result<Option<(Tag, usize)>, Tag> {
        Ok(None)
    }
}

/// Reinstate the peer table and the acknowledgement masks recorded in
/// `bytes`, as they were when the snapshot was taken, and return how many
/// peers were reinstated. Run it right after [`read_from`] on a node that is
/// otherwise fresh.
///
/// Each saved peer is noted as heard at `now_ms` — *not* at its saved time,
/// which belongs to a clock the reboot may have reset — so it is forgotten
/// again after [`crate::peers::PEER_TTL_MS`] of silence and its
/// acknowledgements go with it. Until then the node does not re-gossip cells
/// and objects those peers already held, which saves one full pass of
/// broadcasts after a short outage. The saving is only ever that: an
/// acknowledgement stops gossip *early*, and the Index heartbeat and the
/// Want path repair a wrong one, so a stale image costs latency, never
/// convergence.
///
/// Peers the node has already heard since boot keep their slot; a saved peer
/// that is new gets one the way any newly heard peer does, and its saved
/// acknowledgements are credited to that slot. Counters are left untouched by
/// the replay. Nothing is changed unless `bytes` validates in full.
pub fn restore_peers<
    const SLOTS: usize,
    const B: usize,
    const OBJ_SLOTS: usize,
    const OBJ_LEN: usize,
    const MAX_K: usize,
>(
    bytes: &[u8],
    node: &mut Node<SLOTS, B, OBJ_SLOTS, OBJ_LEN, MAX_K>,
    now_ms: u64,
) -> Result<usize, PersistError> {
    let lay = validate(
        bytes,
        &Limits {
            cells: SLOTS,
            cell_len: B,
            objects: OBJ_SLOTS,
            obj_len: OBJ_LEN,
        },
    )?;
    let stats = node.stats;
    let mut sink = NoSink;
    let mut relay = [0u8; FRAME_BUF];
    let mut frame = [0u8; FRAME_BUF];
    let cells = &bytes[lay.cells_at..lay.objects_at];
    let objects = &bytes[lay.objects_at..lay.peers_at];
    let mut r = Reader::new(&bytes[lay.peers_at..]);
    let mut restored = 0;
    for saved_slot in 0..lay.info.peers as usize {
        let (id, _) = read_peer(&mut r).map_err(|_| PersistError::Internal)?;
        if node.peer_table().slot(id).is_none() && id != node.id {
            replay_beacon(node, id, now_ms, &mut frame, &mut relay, &mut sink)?;
        }
        let Some(slot) = node.peer_table().slot(id) else {
            continue;
        };
        let bit = ack_bit(saved_slot);
        if bit != 0 {
            let mut rc = Reader::new(cells);
            for _ in 0..lay.info.cells {
                let c = read_cell(&mut rc, &Limits::FORMAT).map_err(|_| PersistError::Internal)?;
                if c.ack & bit != 0 {
                    node.cells.ack(c.key, slot);
                }
            }
            let mut ro = Reader::new(objects);
            for _ in 0..lay.info.objects {
                let o = read_obj(&mut ro, &Limits::FORMAT).map_err(|_| PersistError::Internal)?;
                if o.ack & bit != 0 {
                    node.objects.ack(o.tag, slot);
                }
            }
        }
        restored += 1;
    }
    node.stats = stats;
    Ok(restored)
}

/// Make `node` hear from `id` at `now_ms` by handing it a Beacon as if `id`
/// had sent one. Goes through `handle_frame` and the node's authentication
/// mode, sealed when the node expects sealed frames, so the peer table is
/// updated exactly as it would be by a real frame — the one public path that
/// reaches it.
fn replay_beacon<
    const SLOTS: usize,
    const B: usize,
    const OBJ_SLOTS: usize,
    const OBJ_LEN: usize,
    const MAX_K: usize,
    D: DropletSink,
>(
    node: &mut Node<SLOTS, B, OBJ_SLOTS, OBJ_LEN, MAX_K>,
    id: u32,
    now_ms: u64,
    frame: &mut [u8; FRAME_BUF],
    relay: &mut [u8],
    sink: &mut D,
) -> Result<(), PersistError> {
    // Our own store hash: the least eventful beacon, "we are in sync".
    let n = wire::build_beacon(frame, id, node.clock.wall, node.store_hash())
        .map_err(|_| PersistError::Internal)?;
    let n = match &node.auth {
        Some(auth) => {
            let (key_id, key) = auth.active();
            wire::seal(frame, n, key_id, &key).map_err(|_| PersistError::Internal)?
        }
        None => n,
    };
    let (effect, relayed) = node.handle_frame(&frame[..n], RxMeta::GOOD, sink, relay, now_ms);
    debug_assert!(relayed.is_none(), "a Beacon is never relayed");
    let _ = effect;
    Ok(())
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{Auth, Key, KeyId};
    use crate::fountain::DecoderPool;
    use crate::link::BLE_EXT_ADV;
    use crate::node::NodeMedium;
    use crate::peers::PEER_TTL_MS;
    use crate::rng::SplitMix64;
    use crate::store::{MergeOp, REDUNDANCY};

    /// Compact enough to flip every byte of its snapshot, wide enough to hold
    /// every kind of cell and a multi-block object.
    type N = Node<12, 32, 3, 512, 8>;
    type Pool = DecoderPool<8, 1, 192, 2>;

    fn populated(id: u32, ms: u64) -> N {
        let mut n = N::new(id, ms);
        n.write(1, MergeOp::Or, &[0b0001_0101], ms).unwrap();
        n.write(2, MergeOp::Max, &9u64.to_be_bytes(), ms).unwrap();
        n.write(3, MergeOp::LastWriterWins, b"status: nominal", ms)
            .unwrap();
        n.write(4, MergeOp::LastWriterWins, &[0xff; 32], ms)
            .unwrap();
        n.write(5, MergeOp::LastWriterWins, b"x", ms).unwrap();
        let body: std::vec::Vec<u8> = (0..450).map(|i| (i * 13 % 251) as u8).collect();
        n.write_big(6, &body, ms).unwrap();
        let mut r = SplitMix64::new(id as u64 + 7);
        let filler: std::vec::Vec<u8> = (0..200).map(|_| r.next_u64() as u8).collect();
        n.put_object(&filler).unwrap();
        n
    }

    /// Alternate one frame each way per round, a quarter of a second apart, so
    /// sweeps and beacons come due as they would on a running node.
    fn exchange(a: &mut N, b: &mut N, pa: &mut Pool, pb: &mut Pool, rounds: usize, t0: u64) {
        let (mut buf, mut rel) = ([0u8; 300], [0u8; 300]);
        for i in 0..rounds {
            let ms = t0 + i as u64 * 250;
            let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, ms);
            if n > 0 {
                b.handle_frame(&buf[..n], RxMeta::GOOD, pb, &mut rel, ms);
            }
            let (n, _) = b.next_frame(&mut buf, &BLE_EXT_ADV, ms);
            if n > 0 {
                a.handle_frame(&buf[..n], RxMeta::GOOD, pa, &mut rel, ms);
            }
        }
    }

    fn save<const S: usize, const B: usize, const OS: usize, const OL: usize, const MK: usize>(
        node: &Node<S, B, OS, OL, MK>,
    ) -> std::vec::Vec<u8> {
        let mut out = std::vec::Vec::new();
        let n = write_into(node, &mut |c| out.extend_from_slice(c)).unwrap();
        assert_eq!(n, out.len());
        out
    }

    fn restored(bytes: &[u8], id: u32, ms: u64) -> N {
        let mut n = N::new(id, ms);
        read_from(bytes, &mut n).unwrap_or_else(|e| panic!("restore: {e}"));
        n
    }

    #[test]
    fn crc32_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        // Incremental feeding matches one shot.
        let mut c = Crc32::new();
        c.update(b"1234");
        c.update(b"56789");
        assert_eq!(c.finish(), 0xCBF4_3926);
        // A single flipped bit always changes the CRC.
        let data = b"csfl-sync snapshot trailer";
        let want = crc32(data);
        for i in 0..data.len() * 8 {
            let mut d = data.to_vec();
            d[i / 8] ^= 1 << (i % 8);
            assert_ne!(crc32(&d), want, "bit {i} undetected");
        }
    }

    #[test]
    fn round_trip_reproduces_the_store_hash_and_every_record() {
        let node = populated(7, 1_000);
        let bytes = save(&node);
        let info = peek(&bytes).unwrap();
        assert_eq!((info.version, info.flags, info.node_id), (1, 0, 7));
        assert_eq!((info.cells, info.objects, info.peers), (6, 2, 0));
        assert_eq!(info.clock_wall, node.clock.wall);
        assert_eq!(info.store_hash, node.store_hash());
        assert_eq!(info.len, bytes.len());
        assert_eq!(bytes.len(), snapshot_len(&node).unwrap());
        assert_eq!(&bytes[..8], b"CSFLSNAP");

        let back = restored(&bytes, 7, 0);
        assert_eq!(back.store_hash(), node.store_hash());
        assert_eq!(
            back.clock.wall,
            node.clock.wall + 1,
            "one tick past the saved clock"
        );
        assert_eq!(back.cells.len(), 6);
        assert_eq!(back.objects.len(), 2);
        for c in node.cells.iter() {
            let b = back.cells.get(c.key).unwrap();
            assert_eq!(
                (b.hlc, b.op, b.indirect, b.len),
                (c.hlc, c.op, c.indirect, c.len),
                "key {:x}",
                c.key
            );
            assert_eq!(b.value_bytes(), c.value_bytes(), "key {:x}", c.key);
            assert_eq!(
                b.value, c.value,
                "key {:x}: padding is zero on both sides",
                c.key
            );
        }
        for o in node.objects.iter() {
            let b = back.objects.get_obj(o.tag).unwrap();
            assert_eq!(b.body, o.body);
            assert_eq!((b.len, b.sweeps, b.next_id), (o.len, o.sweeps, o.next_id));
        }
        // Cell 6 points at the object it was written with.
        let tag = node.cells.get(6).unwrap().tag().unwrap();
        assert!(back.objects.contains(tag));
        // Same slots, same layout.
        for i in 0..12 {
            assert_eq!(
                node.cells.at(i).map(|c| c.key),
                back.cells.at(i).map(|c| c.key)
            );
        }
        // Restored cells are gossip-worthy: ours fully, received ones one pass.
        for c in back.cells.iter() {
            let want = if c.hlc.node == 7 { 0 } else { REDUNDANCY - 1 };
            assert_eq!(c.tx, want, "key {:x}", c.key);
        }
    }

    #[test]
    fn objects_are_written_oldest_first_so_eviction_order_survives() {
        // Fill the store, then evict twice so slot order and insertion order
        // part company.
        let mut node = N::new(1, 0);
        let t1 = node.put_object(b"first object").unwrap();
        let t2 = node.put_object(b"second object").unwrap();
        let t3 = node.put_object(b"third object").unwrap();
        let t4 = node
            .put_object(b"fourth object, evicting the first")
            .unwrap();
        let t5 = node
            .put_object(b"fifth object, evicting the second")
            .unwrap();
        assert!(!node.objects.contains(t1.0) && !node.objects.contains(t2.0));
        let seqs: std::vec::Vec<(u64, u32)> = node.objects.iter().map(|o| (o.tag, o.seq)).collect();
        let back = restored(&save(&node), 1, 0);
        let back_seqs: std::vec::Vec<(u64, u32)> =
            back.objects.iter().map(|o| (o.tag, o.seq)).collect();
        assert_eq!(back.store_hash(), node.store_hash());
        let order = |tags: &[(u64, u32)]| {
            let mut v = tags.to_vec();
            v.sort_by_key(|s| s.1);
            v.iter().map(|s| s.0).collect::<std::vec::Vec<_>>()
        };
        assert_eq!(order(&seqs), [t3.0, t4.0, t5.0]);
        assert_eq!(
            order(&back_seqs),
            [t3.0, t4.0, t5.0],
            "eviction order is preserved"
        );
        // The next eviction after a restore removes the same object it would
        // have removed before.
        let mut before = node;
        let mut after = back;
        let t6 = before.put_object(b"sixth").unwrap();
        assert_eq!(after.put_object(b"sixth").unwrap(), t6);
        let tags = |n: &N| {
            let mut v = n
                .objects
                .iter()
                .map(|o| o.tag)
                .collect::<std::vec::Vec<_>>();
            v.sort_unstable();
            v
        };
        assert_eq!(tags(&before), tags(&after));
        assert!(
            !after.objects.contains(t3.0),
            "the oldest was evicted on both"
        );
        assert_eq!(after.objects.len(), 3);
    }

    #[test]
    fn every_single_byte_flip_is_rejected_and_leaves_the_node_alone() {
        let bytes = save(&populated(7, 1_000));
        let mut rejected_by = std::collections::BTreeMap::new();
        for i in 0..bytes.len() {
            for mask in [0x01u8, 0x80, 0xFF] {
                let mut bad = bytes.clone();
                bad[i] ^= mask;
                let mut node = N::new(7, 5);
                let before = (node.clock, node.stats);
                let err = read_from(&bad, &mut node).unwrap_err();
                assert!(node.is_empty(), "offset {i} mask {mask:#x}: {err}");
                assert_eq!(
                    (node.clock, node.stats),
                    before,
                    "offset {i} mask {mask:#x}: {err}"
                );
                assert_eq!(
                    err,
                    read_from(&bad, &mut node).unwrap_err(),
                    "same error twice"
                );
                *rejected_by.entry(std::format!("{err}")).or_insert(0usize) += 1;
            }
        }
        // The flip loop must have exercised the specific errors, not just the CRC.
        let seen: std::vec::Vec<std::string::String> = rejected_by.keys().cloned().collect();
        assert!(seen.iter().any(|s| s.contains("bad magic")), "{seen:?}");
        assert!(seen.iter().any(|s| s.contains("not supported")), "{seen:?}");
        assert!(seen.iter().any(|s| s.contains("reserved bits")), "{seen:?}");
        assert!(seen.iter().any(|s| s.contains("truncated")), "{seen:?}");
        assert!(
            seen.iter().any(|s| s.contains("CRC-32 mismatch")),
            "{seen:?}"
        );
    }

    #[test]
    fn every_truncation_is_rejected() {
        let bytes = save(&populated(7, 1_000));
        let mut saw_truncated = false;
        for n in 0..bytes.len() {
            let mut node = N::new(7, 5);
            let err = read_from(&bytes[..n], &mut node).unwrap_err();
            assert!(
                matches!(err, PersistError::TooShort | PersistError::Truncated),
                "length {n}: {err}"
            );
            assert!(node.is_empty());
            saw_truncated |= err == PersistError::Truncated;
        }
        assert!(saw_truncated);
        assert_eq!(
            read_from(&bytes[..HEADER_LEN - 1], &mut N::new(7, 0)).unwrap_err(),
            PersistError::TooShort
        );
    }

    #[test]
    fn wrong_magic_and_unsupported_version_are_specific_errors() {
        let mut bytes = save(&populated(7, 1_000));
        bytes[3] = b'X';
        assert_eq!(
            read_from(&bytes, &mut N::new(7, 0)).unwrap_err(),
            PersistError::BadMagic
        );
        let mut bytes = save(&populated(7, 1_000));
        bytes[8] = 0;
        assert_eq!(
            read_from(&bytes, &mut N::new(7, 0)).unwrap_err(),
            PersistError::UnsupportedVersion(0)
        );
        bytes[8] = 2;
        assert_eq!(
            read_from(&bytes, &mut N::new(7, 0)).unwrap_err(),
            PersistError::UnsupportedVersion(2)
        );
        bytes[8] = 255;
        assert_eq!(
            read_from(&bytes, &mut N::new(7, 0)).unwrap_err(),
            PersistError::UnsupportedVersion(255)
        );
        let mut bytes = save(&populated(7, 1_000));
        bytes[9] = 1;
        assert_eq!(
            read_from(&bytes, &mut N::new(7, 0)).unwrap_err(),
            PersistError::ReservedBits
        );
        assert!(std::format!("{}", PersistError::UnsupportedVersion(2)).contains("version 2"));
    }

    #[test]
    fn a_rejected_restore_leaves_a_running_node_unchanged() {
        let (mut a, mut b) = (populated(1, 0), populated(2, 0));
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        exchange(&mut a, &mut b, &mut pa, &mut pb, 30, 10);
        let good = save(&b);
        let mut bad = good.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 0x40;
        let before = (
            a.store_hash(),
            a.clock,
            a.stats,
            a.want_len(),
            a.serve_len(),
            a.peer_table().len(),
        );
        assert_eq!(
            read_from(&good, &mut a).unwrap_err(),
            PersistError::NotEmpty
        );
        assert_eq!(
            read_from(&bad, &mut a).unwrap_err(),
            PersistError::NotEmpty,
            "emptiness is checked first, so a corrupt image never gets past it"
        );
        let after = (
            a.store_hash(),
            a.clock,
            a.stats,
            a.want_len(),
            a.serve_len(),
            a.peer_table().len(),
        );
        assert_eq!(before, after);
    }

    #[test]
    fn restore_then_converge_with_a_peer() {
        let (mut a, mut b) = (populated(1, 0), N::new(2, 0));
        b.write(1, MergeOp::Or, &[0b0010_0010], 5).unwrap();
        b.write(3, MergeOp::LastWriterWins, b"status: degraded", 6)
            .unwrap();
        b.write(9, MergeOp::Max, &3u64.to_be_bytes(), 7).unwrap();
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        // A dozen frames each way: enough to learn the peer, far from enough to
        // converge (the object alone needs several droplets).
        exchange(&mut a, &mut b, &mut pa, &mut pb, 12, 10);
        assert_ne!(a.store_hash(), b.store_hash());
        assert_eq!(a.peer_table().len(), 1);
        let bytes = save(&a);
        assert_eq!(peek(&bytes).unwrap().peers, 1, "the peer is in the image");

        // Power loss. The node comes back with the same id and a clock that
        // restarted at zero, restores, and keeps talking to the same peer.
        let mut a2 = N::new(1, 0);
        read_from(&bytes, &mut a2).unwrap();
        assert_eq!(a2.store_hash(), a.store_hash());
        assert_eq!(
            a2.peer_table().len(),
            0,
            "peers are re-learned, not restored"
        );
        assert_eq!(
            a2.cells.acked_count(1),
            0,
            "and neither are acknowledgements"
        );
        exchange(&mut a2, &mut b, &mut pa, &mut pb, 300, 4_000);
        assert_eq!(a2.store_hash(), b.store_hash(), "restored node converges");
        assert_eq!(
            a2.cells.get(1).unwrap().value_bytes(),
            &[0b0001_0101 | 0b0010_0010]
        );
        assert_eq!(a2.objects.len(), b.objects.len());
        assert_eq!(a2.peer_table().len(), 1);
        // ... and so does the node it replaced, from the same peer.
        exchange(&mut a, &mut b, &mut pa, &mut pb, 300, 100_000);
        assert_eq!(a.store_hash(), b.store_hash());
        assert_eq!(a2.store_hash(), a.store_hash());
    }

    #[test]
    fn a_restored_node_can_still_overwrite_its_own_cells_after_a_clock_reset() {
        let node = populated(1, 500_000);
        let mut back = restored(&save(&node), 1, 0);
        assert_eq!(back.clock.node, 1);
        assert!(back.clock.wall > node.clock.wall);
        for c in node.cells.iter() {
            assert!(
                back.clock.now(0) > c.hlc,
                "clock must be past key {:x}",
                c.key
            );
        }
        // The write that would have been dropped as stale without the clock restore.
        let h = back
            .write(3, MergeOp::LastWriterWins, b"status: recovered", 0)
            .unwrap();
        assert!(h > node.cells.get(3).unwrap().hlc);
        assert_eq!(
            back.cells.get(3).unwrap().value_bytes(),
            b"status: recovered"
        );
        assert_eq!(
            back.write(2, MergeOp::Max, &10u64.to_be_bytes(), 0)
                .unwrap()
                .wall,
            h.wall + 1
        );
    }

    #[test]
    fn an_empty_node_round_trips() {
        let node = N::new(42, 9_999);
        let bytes = save(&node);
        assert_eq!(bytes.len(), HEADER_LEN + CRC_LEN);
        let info = peek(&bytes).unwrap();
        assert_eq!(
            (
                info.cells,
                info.objects,
                info.peers,
                info.node_id,
                info.clock_wall
            ),
            (0, 0, 0, 42, node.clock.wall)
        );
        assert_eq!(info.store_hash, node.store_hash());
        let back = restored(&bytes, 42, 0);
        assert!(back.is_empty());
        assert_eq!(back.store_hash(), node.store_hash());
        assert_eq!(back.clock.wall, node.clock.wall + 1);
        assert_eq!(from_bytes(&bytes, &mut N::new(42, 0)), Ok(()));
    }

    #[test]
    fn every_preset_round_trips() {
        let mut small = crate::node::NodeSmall::new(1, 0);
        small.write(1, MergeOp::Or, &[1, 2, 3], 0).unwrap();
        small.write_big(2, &[7u8; 300], 0).unwrap();
        let mut back = crate::node::NodeSmall::new(1, 0);
        read_from(&save(&small), &mut back).unwrap();
        assert_eq!(back.store_hash(), small.store_hash());

        let mut large = crate::node::NodeLarge::new(1, 0);
        large
            .write(1, MergeOp::LastWriterWins, &[9u8; 128], 0)
            .unwrap();
        large.write_big(2, &[5u8; 7000], 0).unwrap();
        let mut back = crate::node::NodeLarge::new(1, 0);
        read_from(&save(&large), &mut back).unwrap();
        assert_eq!(back.store_hash(), large.store_hash());

        let mut medium = NodeMedium::new(1, 0);
        medium
            .write(1, MergeOp::Max, &1u64.to_be_bytes(), 0)
            .unwrap();
        let mut back = NodeMedium::new(1, 0);
        read_from(&save(&medium), &mut back).unwrap();
        assert_eq!(back.store_hash(), medium.store_hash());
    }

    #[test]
    fn a_full_node_medium_snapshot_is_22_644_bytes() {
        let mut node = NodeMedium::new(7, 0);
        for k in 1..=64u64 {
            node.write(k, MergeOp::LastWriterWins, &[k as u8; 64], k)
                .unwrap();
        }
        let mut r = SplitMix64::new(3);
        for _ in 0..4 {
            let body: std::vec::Vec<u8> = (0..4096).map(|_| r.next_u64() as u8).collect();
            node.put_object(&body).unwrap();
        }
        // Thirty-two distinct strangers send one beacon each.
        let mut pool = Pool::new();
        let mut buf = [0u8; 64];
        for id in 100..132u32 {
            let n = wire::build_beacon(&mut buf, id, 0, node.store_hash()).unwrap();
            node.handle_frame(&buf[..n], RxMeta::GOOD, &mut pool, &mut [0u8; 64], 1);
        }
        assert_eq!(node.peer_table().len(), MAX_PEERS);
        let bytes = save(&node);
        // header + 64 cells of 64 B + 4 objects of 4096 B + 32 peers + CRC
        let expected = HEADER_LEN
            + 64 * (CELL_FIXED + 64)
            + 4 * (OBJ_FIXED + 4096)
            + MAX_PEERS * PEER_LEN
            + CRC_LEN;
        assert_eq!(expected, 22_644);
        assert_eq!(bytes.len(), expected);
        let mut back = NodeMedium::new(7, 0);
        read_from(&bytes, &mut back).unwrap();
        assert_eq!(back.store_hash(), node.store_hash());
        assert_eq!(restore_peers(&bytes, &mut back, 5).unwrap(), MAX_PEERS);
        assert_eq!(back.peer_table().len(), MAX_PEERS);
    }

    #[test]
    fn full_presets_have_the_documented_snapshot_sizes() {
        // header + cells + objects + CRC, with no peers (each peer adds 12).
        let full = |slots: usize, width: usize, obj_slots: usize, obj_len: usize| {
            HEADER_LEN + slots * (CELL_FIXED + width) + obj_slots * (OBJ_FIXED + obj_len) + CRC_LEN
        };
        let mut small = crate::node::NodeSmall::new(1, 0);
        for k in 1..=32u64 {
            small
                .write(k, MergeOp::LastWriterWins, &[k as u8; 32], k)
                .unwrap();
        }
        small.put_object(&[1u8; 1024]).unwrap();
        small.put_object(&[2u8; 1024]).unwrap();
        assert_eq!(snapshot_len(&small).unwrap(), full(32, 32, 2, 1024));
        assert_eq!(full(32, 32, 2, 1024), 3_982);

        let mut large = crate::node::NodeLarge::new(1, 0);
        for k in 1..=128u64 {
            large
                .write(k, MergeOp::LastWriterWins, &[k as u8; 128], k)
                .unwrap();
        }
        for i in 0..8u8 {
            large.put_object(&[i + 1; 16_384]).unwrap();
        }
        assert_eq!(snapshot_len(&large).unwrap(), full(128, 128, 8, 16_384));
        assert_eq!(full(128, 128, 8, 16_384), 150_976);
        // NodeMedium with no peers: the 22,644 above less 32 peers of 12 bytes.
        assert_eq!(full(64, 64, 4, 4_096), 22_644 - MAX_PEERS * PEER_LEN);
    }

    #[test]
    fn images_larger_than_the_node_are_rejected_before_any_change() {
        let big = save(&populated(7, 0)); // 12 cells of 32 B, 3 objects of 512 B
        let mut small = Node::<4, 32, 3, 512, 8>::new(7, 0);
        assert_eq!(
            read_from(&big, &mut small).unwrap_err(),
            PersistError::CapacityExceeded
        );
        assert!(small.is_empty());
        let mut narrow = Node::<12, 16, 3, 512, 8>::new(7, 0);
        assert_eq!(
            read_from(&big, &mut narrow).unwrap_err(),
            PersistError::CapacityExceeded
        );
        let mut shallow = Node::<12, 32, 3, 256, 8>::new(7, 0);
        assert_eq!(
            read_from(&big, &mut shallow).unwrap_err(),
            PersistError::CapacityExceeded
        );
        let mut few = Node::<12, 32, 1, 512, 8>::new(7, 0);
        assert_eq!(
            read_from(&big, &mut few).unwrap_err(),
            PersistError::CapacityExceeded
        );
        // `peek` has no node and reads them all.
        assert_eq!(peek(&big).unwrap().cells, 6);
    }

    #[test]
    fn to_bytes_and_write_into_agree_and_respect_the_buffer() {
        let node = populated(7, 0);
        let needed = snapshot_len(&node).unwrap();
        let mut out = [0u8; 4096];
        assert_eq!(
            to_bytes(&node, &mut out[..needed - 1]),
            Err(PersistError::BufferTooSmall {
                needed,
                have: needed - 1
            })
        );
        assert_eq!(to_bytes(&node, &mut out).unwrap(), needed);
        let mut streamed = std::vec::Vec::new();
        assert_eq!(
            write_into(&node, &mut |c| streamed.extend_from_slice(c)).unwrap(),
            needed
        );
        assert_eq!(streamed, out[..needed]);
        assert_eq!(to_bytes(&node, &mut out).unwrap(), needed);
        assert_eq!(
            save(&node),
            out[..needed],
            "the same node always writes the same image"
        );
    }

    #[test]
    fn erased_flash_padding_after_the_crc_is_accepted_and_nothing_else_is() {
        let mut bytes = save(&populated(7, 0));
        let n = bytes.len();
        bytes.extend_from_slice(&[ERASED; 37]);
        assert!(restored(&bytes, 7, 0).cells.len() == 6);
        assert_eq!(peek(&bytes).unwrap().len, n);
        let mut bad = bytes.clone();
        bad[n + 5] = 0;
        assert_eq!(
            read_from(&bad, &mut N::new(7, 0)).unwrap_err(),
            PersistError::TrailingBytes
        );
        let mut bad = bytes.clone();
        bad.push(0);
        assert_eq!(
            read_from(&bad, &mut N::new(7, 0)).unwrap_err(),
            PersistError::TrailingBytes
        );
    }

    #[test]
    fn a_hand_sealed_image_with_a_wrong_object_body_is_rejected_by_its_tag() {
        // One object, no cells: the body starts right after the header + tag + len.
        let mut node = N::new(7, 0);
        let tag = node.put_object(b"the body this tag stands for").unwrap();
        let mut bytes = save(&node);
        let body_at = HEADER_LEN + 10;
        assert_eq!(
            &bytes[body_at..body_at + 28],
            b"the body this tag stands for"
        );
        bytes[body_at + 3] ^= 0x01;
        // Re-seal so the CRC passes and only the content tag can object.
        let body_len = bytes.len() - CRC_LEN;
        let crc = crc32(&bytes[..body_len]).to_le_bytes();
        bytes[body_len..].copy_from_slice(&crc);
        assert_eq!(
            read_from(&bytes, &mut N::new(7, 0)).unwrap_err(),
            PersistError::TagMismatch(tag.0)
        );
        let mut fresh = N::new(7, 0);
        assert!(read_from(&bytes, &mut fresh).is_err() && fresh.is_empty());
    }

    #[test]
    fn hand_sealed_duplicates_and_malformed_records_are_rejected() {
        fn reseal(b: &mut [u8]) {
            let n = b.len() - CRC_LEN;
            let crc = crc32(&b[..n]).to_le_bytes();
            b[n..].copy_from_slice(&crc);
        }
        // Two cells with one key.
        let mut node = N::new(7, 0);
        node.write(1, MergeOp::Or, &[1], 0).unwrap();
        node.write(2, MergeOp::Or, &[2], 0).unwrap();
        let mut bytes = save(&node);
        let second = HEADER_LEN + CELL_FIXED + 1;
        bytes.copy_within(HEADER_LEN..HEADER_LEN + 8, second);
        reseal(&mut bytes);
        assert_eq!(
            read_from(&bytes, &mut N::new(7, 0)).unwrap_err(),
            PersistError::Duplicate(1)
        );
        // A record whose tag is another object's: the body no longer hashes
        // to the tag it claims.
        let mut node = N::new(7, 0);
        node.put_object(b"one").unwrap();
        node.put_object(b"two").unwrap();
        let mut bytes = save(&node);
        // "one" (3 B) occupies 19 + 3 = 22 bytes; "two" starts after it.
        let first_tag: [u8; 8] = bytes[HEADER_LEN..HEADER_LEN + 8].try_into().unwrap();
        bytes[HEADER_LEN + 22..HEADER_LEN + 30].copy_from_slice(&first_tag);
        reseal(&mut bytes);
        assert_eq!(
            read_from(&bytes, &mut N::new(7, 0)).unwrap_err(),
            PersistError::TagMismatch(Tag::of(b"one").0)
        );
        // An indirect cell with the wrong length, an unknown merge rule, an
        // empty value and reserved attribute bits.
        for (patch, want) in [
            (
                (20usize, 0x08u8),
                PersistError::Malformed("indirect cell value is not an 8-byte tag"),
            ),
            ((20, 0x07), PersistError::Malformed("unknown merge rule")),
            (
                (20, 0x03),
                PersistError::Malformed("counter value is not a canonical (node, count) list"),
            ),
            ((21, 0x00), PersistError::Malformed("empty cell value")),
            ((20, 0x10), PersistError::ReservedBits),
        ] {
            let mut node = N::new(7, 0);
            node.write(1, MergeOp::LastWriterWins, b"abc", 0).unwrap();
            let mut bytes = save(&node);
            bytes[HEADER_LEN + patch.0] = patch.1;
            reseal(&mut bytes);
            assert_eq!(read_from(&bytes, &mut N::new(7, 0)).unwrap_err(), want);
        }
        // An indirect cell under Max.
        let mut node = N::new(7, 0);
        node.write_big(1, b"object body", 0).unwrap();
        let mut bytes = save(&node);
        bytes[HEADER_LEN + 20] = 0x08 | MergeOp::Max as u8;
        reseal(&mut bytes);
        assert_eq!(
            read_from(&bytes, &mut N::new(7, 0)).unwrap_err(),
            PersistError::Malformed("indirect cell under a merge rule other than LastWriterWins")
        );
        // An object with more sweeps than the cap.
        let mut node = N::new(7, 0);
        node.put_object(b"object").unwrap();
        let mut bytes = save(&node);
        let sweeps_at = HEADER_LEN + 10 + 6;
        bytes[sweeps_at] = MAX_SWEEPS + 1;
        reseal(&mut bytes);
        assert_eq!(
            read_from(&bytes, &mut N::new(7, 0)).unwrap_err(),
            PersistError::Malformed("more sweeps than MAX_SWEEPS")
        );
    }

    #[test]
    fn a_node_that_cannot_be_written_down_is_reported_not_panicking() {
        let mut node = N::new(7, 0);
        node.write(1, MergeOp::LastWriterWins, b"abc", 0).unwrap();
        node.cells.get_mut(1).unwrap().len = 40;
        assert_eq!(
            snapshot_len(&node),
            Err(PersistError::InvalidCell { key: 1 })
        );
        let mut out = [0u8; 256];
        assert_eq!(
            to_bytes(&node, &mut out),
            Err(PersistError::InvalidCell { key: 1 })
        );
        assert!(out.iter().all(|&b| b == 0), "nothing written");
        let mut written = false;
        assert_eq!(
            write_into(&node, &mut |_| written = true),
            Err(PersistError::InvalidCell { key: 1 })
        );
        assert!(!written, "the sink is never called for an invalid node");
        let mut node = N::new(7, 0);
        node.write(1, MergeOp::Or, b"abc", 0).unwrap();
        node.cells.get_mut(1).unwrap().indirect = true;
        assert_eq!(
            snapshot_len(&node),
            Err(PersistError::InvalidCell { key: 1 })
        );
        let mut node = N::new(7, 0);
        let tag = node.put_object(b"object").unwrap();
        node.objects.get_mut(tag.0).unwrap().len = 0;
        assert_eq!(
            snapshot_len(&node),
            Err(PersistError::InvalidObject { tag: tag.0 })
        );
    }

    #[test]
    fn restore_peers_reinstates_acknowledgements_that_then_expire() {
        for authenticated in [false, true] {
            let (mut a, mut b) = (populated(1, 0), N::new(2, 0));
            let (mut pa, mut pb) = (Pool::new(), Pool::new());
            if authenticated {
                a.auth = Some(Auth::new(KeyId(1), Key::new([0x11; 32])));
                b.auth = Some(Auth::new(KeyId(1), Key::new([0x11; 32])));
            }
            exchange(&mut a, &mut b, &mut pa, &mut pb, 200, 10);
            assert_eq!(a.store_hash(), b.store_hash());
            let acked_cells: std::vec::Vec<u64> = a
                .cells
                .iter()
                .filter(|c| a.cells.acked_count(c.key) > 0)
                .map(|c| c.key)
                .collect();
            assert_eq!(acked_cells.len(), 6, "the peer acknowledged every cell");
            let tag = a.cells.get(6).unwrap().tag().unwrap();
            assert_eq!(a.objects.acked_count(tag), 1);
            let bytes = save(&a);
            assert_eq!(peek(&bytes).unwrap().peers, 1);

            let mut a2 = N::new(1, 0);
            if authenticated {
                a2.auth = Some(Auth::new(KeyId(1), Key::new([0x11; 32])));
            }
            read_from(&bytes, &mut a2).unwrap();
            let stats = a2.stats;
            let now = 4_000_000u64;
            assert_eq!(restore_peers(&bytes, &mut a2, now).unwrap(), 1);
            assert_eq!(a2.stats, stats, "the replay is invisible in the counters");
            assert_eq!(a2.peer_table().len(), 1);
            let slot = a2.peer_table().slot(2).unwrap();
            assert_eq!(a2.peer_table().last_heard(slot), Some(now));
            for &k in &acked_cells {
                assert_eq!(a2.cells.acked_count(k), 1, "key {k:x}");
                assert!(
                    !a2.cells.is_due(k, a2.ack_goal()),
                    "nothing to re-gossip to a peer that holds it"
                );
            }
            assert_eq!(a2.objects.acked_count(tag), 1);
            // A silent peer is forgotten after its TTL, acknowledgements first.
            let mut buf = [0u8; 300];
            a2.next_frame(&mut buf, &BLE_EXT_ADV, now + PEER_TTL_MS - 1);
            assert_eq!(a2.peer_table().len(), 1);
            a2.next_frame(&mut buf, &BLE_EXT_ADV, now + PEER_TTL_MS);
            assert_eq!(a2.peer_table().len(), 0);
            assert!(acked_cells.iter().all(|&k| a2.cells.acked_count(k) == 0));
            assert_eq!(a2.objects.acked_count(tag), 0);
            // Running it again re-hears the peer in the lowest free slot ...
            assert_eq!(
                restore_peers(&bytes, &mut a2, now + PEER_TTL_MS + 1).unwrap(),
                1
            );
            let again = a2.peer_table().slot(2).unwrap();
            assert_eq!(a2.cells.acked_count(1), 1);
            // ... and once more on a node that already knows it keeps that slot.
            assert_eq!(
                restore_peers(&bytes, &mut a2, now + PEER_TTL_MS + 2).unwrap(),
                1
            );
            assert_eq!(a2.peer_table().slot(2), Some(again));
            assert_eq!(a2.cells.acked_count(1), 1);
            // A corrupt image changes nothing.
            let mut bad = bytes.clone();
            bad[40] ^= 1;
            let before = a2.peer_table().len();
            assert!(restore_peers(&bad, &mut a2, now).is_err());
            assert_eq!(a2.peer_table().len(), before);
        }
    }

    #[test]
    fn restore_peers_maps_saved_slots_onto_the_live_table() {
        // Two peers acknowledge different things; the node comes back and
        // hears the second one first, so its slot differs from the saved one.
        let (mut a, mut b, mut c) = (populated(1, 0), N::new(2, 0), N::new(3, 0));
        let (mut pa, mut pb, _pc) = (Pool::new(), Pool::new(), Pool::new());
        let (mut buf, mut rel) = ([0u8; 300], [0u8; 300]);
        exchange(&mut a, &mut b, &mut pa, &mut pb, 200, 10);
        // c sends only a beacon: known, but acknowledges nothing.
        let n = c.next_frame(&mut buf, &BLE_EXT_ADV, 10).0;
        a.handle_frame(&buf[..n], RxMeta::GOOD, &mut pa, &mut rel, 10);
        assert_eq!(a.peer_table().len(), 2);
        let (sb, sc) = (
            a.peer_table().slot(2).unwrap(),
            a.peer_table().slot(3).unwrap(),
        );
        assert_eq!(a.cells.acked(1), ack_bit(sb));
        assert_eq!(a.cells.acked(1) & ack_bit(sc), 0);
        let bytes = save(&a);

        let mut a2 = N::new(1, 0);
        read_from(&bytes, &mut a2).unwrap();
        // c is heard first after the reboot and takes the lowest slot.
        let n = wire::build_beacon(&mut buf, 3, 0, 0).unwrap();
        a2.handle_frame(&buf[..n], RxMeta::GOOD, &mut pa, &mut rel, 20);
        assert_eq!(a2.peer_table().slot(3), Some(0));
        assert_eq!(restore_peers(&bytes, &mut a2, 21).unwrap(), 2);
        let sb2 = a2.peer_table().slot(2).unwrap();
        assert_ne!(sb2, 0, "b landed in a different slot than it had");
        assert_eq!(
            a2.cells.acked(1),
            ack_bit(sb2),
            "and its acknowledgements followed it"
        );
        assert_eq!(
            a2.objects.acked(a2.cells.get(6).unwrap().tag().unwrap()),
            ack_bit(sb2)
        );
        assert_eq!(a2.store_hash(), a.store_hash());
    }
}
