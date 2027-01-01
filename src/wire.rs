//! The wire format: six frame types, one compact header, explicit little-endian.
//!
//! Every frame starts with the same 7-byte header and ends with a CRC-16.
//!
//! ```text
//! offset  size  field
//! 0       1     version (high nibble) | kind (low nibble)
//! 1       1     flags   (bit7 RELAY, bit6 INDIRECT, bit5 AUTH, bits 2..0 MergeOp
//!                       on Record; bits 4 and 3 are reserved and must be zero)
//! 2       1     hop_ttl (0 = do not relay)
//! 3       4     origin  (Records: the cell's writer, i.e. its HLC node id —
//!                       re-gossip keeps it so the write keeps its identity.
//!                       Other kinds: the sending node. Relays never change it.)
//! ...     ...   kind-specific body
//! n-2     2     crc16   (CRC-16/CCITT-FALSE over all preceding bytes)
//! ```
//!
//! | Kind    | Body                                                       | Total            |
//! |---------|------------------------------------------------------------|------------------|
//! | Beacon  | `epoch:u64, store_hash:u64`                                | 25 B             |
//! | Record  | `key:u64, wall:u64, len:u8, value[len]`                    | 26 + len         |
//! | Droplet | `tag:u64, id:u32, obj_len:u16, block_size:u8, data[bs]`     | 24 + block_size  |
//! | Index   | `count:u8, (key:u64, ver:u64)[count]`                       | 10 + 16·count    |
//! | Want    | `count:u8, key:u64[count]`                                 | 10 + 8·count     |
//! | Recipe  | `tag:u64, obj_len:u16, recipe_len:u8, recipe[n]`           | 20 + recipe_len  |
//!
//! Design notes:
//!
//! * **No struct casting.** Fields are written byte-by-byte, so padding and
//!   endianness can never leak onto the air.
//! * **Beacon fits legacy BLE advertising** (31-byte AdvData) so the cheapest
//!   radios can announce "I exist and my store hash is X" in 25 bytes.
//! * **Only Records, Droplets and Recipes are relayable.** Index and Want
//!   describe direct neighbours; relaying them would make nodes ask
//!   out-of-range holders for objects, and a data mule already advertises what
//!   it holds.
//! * **Index `ver == 0` means "content-addressed object"** (the key is the
//!   object's tag); `ver > 0` is a cell whose version is the HLC wall.
//! * **Origin is immutable across relays**, so it doubles as the HLC node id
//!   for Records and lets receivers order same-millisecond writes.
//! * **A Recipe stands in for a Droplet spray.** It names a prior both ends
//!   hold (`recipe` is `prior_tag | kind | params`, see [`crate::recipe`]) and
//!   the receiver rebuilds the body from it; the object's identity is still
//!   the SHA-256 tag of the full body, which the receiver checks before
//!   storing anything. `docs/RECIPES.md`.
//!
//! # Authentication
//!
//! A frame may be **sealed** ([`seal`]): the `AUTH` flag is set and a 20-byte
//! trailer is inserted before the CRC.
//!
//! ```text
//! offset        size  field
//! 0             7     header (flags byte has AUTH set)
//! 7             ...   body
//! n-22          4     key_id   little-endian u32
//! n-18          16    mac      HMAC-SHA256(key, header ‖ body ‖ key_id), truncated
//! n-2           2     crc16    over all preceding bytes, as for every frame
//! ```
//!
//! The MAC covers the whole header — including the flags byte — the body and
//! the key id, so the `AUTH` bit cannot be cleared or the trailer swapped
//! without invalidating it. [`open`] verifies a sealed frame against an
//! [`Auth`] key ring and returns the inner frame; [`parse`] accepts sealed
//! and unsealed frames alike (it skips the trailer) and never verifies
//! anything — a node in authenticated mode must route every received frame
//! through [`open`] and never fall back to [`parse`]. See `docs/AUTH.md`.
//!
//! Unauthenticated frames carry no integrity guarantee. The CRC is a
//! corruption filter; the SHA-256 tag on objects proves content integrity,
//! not origin.

use crate::auth::{ct_eq, mac, Auth, Key, KeyId, MAC_LEN};
use crate::bytes::{Reader, Writer};
use crate::crc::crc16;
use crate::recipe::MAX_RECIPE_LEN;
use crate::store::MergeOp;

/// Wire protocol version (high nibble of byte 0).
pub const VERSION: u8 = 1;
/// Common header length in bytes.
pub const HEADER_LEN: usize = 7;
/// CRC trailer length in bytes.
pub const CRC_LEN: usize = 2;
/// Value of `hop_ttl` that forbids relaying.
pub const TTL_NONE: u8 = 0;
/// Default relay budget for gossip frames.
pub const TTL_DEFAULT: u8 = 3;
/// Length of a key id on the wire (little-endian `u32`).
pub const KEY_ID_LEN: usize = 4;
/// Bytes a sealed frame adds before its CRC: `key_id(4) | mac(16)`.
pub const AUTH_TRAILER_LEN: usize = KEY_ID_LEN + MAC_LEN;

/// Frame kinds (low nibble of byte 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind {
    /// 25-byte "I am here; hash of my whole store is H" announcement.
    Beacon = 0,
    /// One lattice cell value.
    Record = 1,
    /// One fountain-coded slice of an object.
    Droplet = 2,
    /// A batch of `(key, version)` pairs describing what the sender holds.
    Index = 3,
    /// A batch of keys the sender is missing.
    Want = 4,
    /// A recipe from which a holder of the named prior rebuilds an object,
    /// instead of its droplets. Relayable like a Droplet.
    Recipe = 5,
}

impl Kind {
    /// All six kinds.
    pub const ALL: [Kind; 6] = [
        Kind::Beacon,
        Kind::Record,
        Kind::Droplet,
        Kind::Index,
        Kind::Want,
        Kind::Recipe,
    ];

    /// Decode a kind from its wire value.
    pub const fn from_u8(v: u8) -> Option<Kind> {
        Some(match v {
            0 => Kind::Beacon,
            1 => Kind::Record,
            2 => Kind::Droplet,
            3 => Kind::Index,
            4 => Kind::Want,
            5 => Kind::Recipe,
            _ => return None,
        })
    }

    /// Upper-case name for logs.
    pub const fn name(self) -> &'static str {
        match self {
            Kind::Beacon => "BEACON",
            Kind::Record => "RECORD",
            Kind::Droplet => "DROPLET",
            Kind::Index => "INDEX",
            Kind::Want => "WANT",
            Kind::Recipe => "RECIPE",
        }
    }
}

/// Flag bits (byte 1).
pub mod flags {
    /// Frame may be re-broadcast by relays (subject to `hop_ttl`).
    pub const RELAY: u8 = 1 << 7;
    /// Record value is an 8-byte object tag, not inline bytes.
    pub const INDIRECT: u8 = 1 << 6;
    /// Frame is sealed: `key_id | mac` precede the CRC (see [`seal`](super::seal)).
    pub const AUTH: u8 = 1 << 5;
    /// Mask of the MergeOp bits.
    pub const OP_MASK: u8 = 0b111;
    /// Bits still reserved (bits 4 and 3). They must be zero; bit 4 is the
    /// intended marker for a future signature trailer (`docs/AUTH.md`).
    pub const RESERVED: u8 = 0b011_000;
}

/// Minimum length of each frame kind. A Recipe's fixed part is
/// `tag(8) | obj_len(2) | recipe_len(1)`; a valid one carries at least one
/// recipe byte on top.
pub const fn min_len(kind: Kind) -> usize {
    HEADER_LEN
        + CRC_LEN
        + match kind {
            Kind::Beacon => 16,
            Kind::Record => 17,
            Kind::Droplet => 15,
            Kind::Index | Kind::Want => 1,
            Kind::Recipe => 11,
        }
}

/// Largest recipe (in bytes) that fits in `app_bytes`. The wire layer caps a
/// recipe at [`MAX_RECIPE_LEN`] whatever the link; [`build_recipe`] enforces it.
pub const fn recipe_capacity(app_bytes: usize) -> usize {
    if app_bytes <= min_len(Kind::Recipe) {
        0
    } else {
        app_bytes - min_len(Kind::Recipe)
    }
}

/// Largest index entry count that fits in `app_bytes`.
pub const fn index_capacity(app_bytes: usize) -> usize {
    if app_bytes <= min_len(Kind::Index) {
        0
    } else {
        (app_bytes - min_len(Kind::Index)) / 16
    }
}

/// Largest want-key count that fits in `app_bytes`.
pub const fn want_capacity(app_bytes: usize) -> usize {
    if app_bytes <= min_len(Kind::Want) {
        0
    } else {
        (app_bytes - min_len(Kind::Want)) / 8
    }
}

/// Largest droplet block size that fits in `app_bytes`.
pub const fn droplet_capacity(app_bytes: usize) -> usize {
    if app_bytes <= min_len(Kind::Droplet) {
        0
    } else {
        app_bytes - min_len(Kind::Droplet)
    }
}

/// Largest inline record value that fits in `app_bytes`.
pub const fn record_capacity(app_bytes: usize) -> usize {
    if app_bytes <= min_len(Kind::Record) {
        0
    } else {
        app_bytes - min_len(Kind::Record)
    }
}

// ---------------------------------------------------------------------------
// Sealed sizes
//
// A sealed frame is exactly `AUTH_TRAILER_LEN` (20) bytes longer than the
// same frame unsealed. The `sealed_*` helpers answer "what fits on a link of
// `app_bytes` bytes once the trailer is paid for", so a sender that sizes
// frames with them can never build something [`seal`] cannot finish.
// ---------------------------------------------------------------------------

/// Bytes of a link budget left for the inner (header + body) frame of a
/// sealed frame: `app_bytes - 20`, floored at zero.
pub const fn sealed_inner_budget(app_bytes: usize) -> usize {
    app_bytes.saturating_sub(AUTH_TRAILER_LEN)
}

/// Minimum length of each frame kind when sealed (a sealed Beacon is 45 B).
pub const fn sealed_min_len(kind: Kind) -> usize {
    min_len(kind) + AUTH_TRAILER_LEN
}

/// Largest index entry count that fits in a *sealed* frame on `app_bytes`.
pub const fn sealed_index_capacity(app_bytes: usize) -> usize {
    index_capacity(sealed_inner_budget(app_bytes))
}

/// Largest want-key count that fits in a *sealed* frame on `app_bytes`.
pub const fn sealed_want_capacity(app_bytes: usize) -> usize {
    want_capacity(sealed_inner_budget(app_bytes))
}

/// Largest droplet block size that fits in a *sealed* frame on `app_bytes`.
pub const fn sealed_droplet_capacity(app_bytes: usize) -> usize {
    droplet_capacity(sealed_inner_budget(app_bytes))
}

/// Largest inline record value that fits in a *sealed* frame on `app_bytes`.
pub const fn sealed_record_capacity(app_bytes: usize) -> usize {
    record_capacity(sealed_inner_budget(app_bytes))
}

/// Largest recipe that fits in a *sealed* frame on `app_bytes`.
pub const fn sealed_recipe_capacity(app_bytes: usize) -> usize {
    recipe_capacity(sealed_inner_budget(app_bytes))
}

/// Errors from parsing a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Fewer bytes than the shortest possible frame.
    TooShort {
        /// Bytes received.
        got: usize,
    },
    /// First byte's version nibble is not [`VERSION`].
    BadVersion {
        /// Version nibble that was received.
        got: u8,
    },
    /// Kind nibble is not one of the six known kinds.
    BadKind {
        /// Kind nibble that was received.
        got: u8,
    },
    /// Trailing CRC does not match.
    CrcMismatch,
    /// Body shorter than the kind's fixed part or declared lengths.
    Truncated {
        /// Kind of the frame that was truncated.
        kind: Kind,
    },
    /// Reserved flag bits are set (forward-compatibility guard).
    ReservedFlags {
        /// The offending flag byte.
        got: u8,
    },
    /// [`seal`] was given a frame that is already sealed.
    AlreadySealed,
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FrameError::TooShort { got } => write!(f, "frame too short ({got} bytes)"),
            FrameError::BadVersion { got } => write!(f, "unsupported protocol version {got}"),
            FrameError::BadKind { got } => write!(f, "unknown frame kind {got}"),
            FrameError::CrcMismatch => f.write_str("CRC mismatch"),
            FrameError::Truncated { kind } => write!(f, "{} frame truncated", kind.name()),
            FrameError::ReservedFlags { got } => write!(f, "reserved flag bits set ({got:#04x})"),
            FrameError::AlreadySealed => f.write_str("frame is already sealed"),
        }
    }
}

/// Everything a parsed frame tells you, borrowing from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame<'a> {
    /// A store-hash announcement.
    Beacon {
        /// Originating node.
        origin: u32,
        /// Sender's current HLC wall.
        epoch: u64,
        /// Order-independent hash of the sender's store.
        store_hash: u64,
        /// Raw flag byte.
        flags: u8,
        /// Remaining relay budget.
        hop_ttl: u8,
        /// Key id from the auth trailer; `None` when the frame is not sealed.
        key_id: Option<u32>,
    },
    /// A cell value.
    Record {
        /// Originating node (also the HLC tie-breaker for this write).
        origin: u32,
        /// Cell key.
        key: u64,
        /// HLC wall of the write.
        wall: u64,
        /// Inline value bytes, or the 8-byte object tag when `INDIRECT`.
        value: &'a [u8],
        /// Merge rule.
        op: MergeOp,
        /// Value is an object tag.
        indirect: bool,
        /// Raw flag byte.
        flags: u8,
        /// Remaining relay budget.
        hop_ttl: u8,
        /// Key id from the auth trailer; `None` when the frame is not sealed.
        key_id: Option<u32>,
    },
    /// A fountain droplet.
    Droplet {
        /// Originating node.
        origin: u32,
        /// Object content tag.
        tag: u64,
        /// Droplet id.
        id: u32,
        /// Object length in bytes.
        obj_len: u16,
        /// Block size in bytes.
        block_size: u8,
        /// Droplet payload (`block_size` bytes).
        data: &'a [u8],
        /// Raw flag byte.
        flags: u8,
        /// Remaining relay budget.
        hop_ttl: u8,
        /// Key id from the auth trailer; `None` when the frame is not sealed.
        key_id: Option<u32>,
    },
    /// A batch of `(key, version)` pairs.
    Index {
        /// Originating node.
        origin: u32,
        /// Entries in this frame.
        count: u8,
        /// Packed `(key:u64, ver:u64)` entries.
        entries: &'a [u8],
        /// Raw flag byte.
        flags: u8,
        /// Remaining relay budget.
        hop_ttl: u8,
        /// Key id from the auth trailer; `None` when the frame is not sealed.
        key_id: Option<u32>,
    },
    /// A batch of wanted keys.
    Want {
        /// Originating node.
        origin: u32,
        /// Keys in this frame.
        count: u8,
        /// Packed `key:u64` values.
        keys: &'a [u8],
        /// Raw flag byte.
        flags: u8,
        /// Remaining relay budget.
        hop_ttl: u8,
        /// Key id from the auth trailer; `None` when the frame is not sealed.
        key_id: Option<u32>,
    },
    /// A recipe: the receiver rebuilds the object from a shared prior instead
    /// of collecting droplets. `recipe` is `prior_tag | kind | params`
    /// ([`crate::recipe`]).
    Recipe {
        /// Originating node.
        origin: u32,
        /// Object content tag: the body rebuilt from the recipe must hash to it.
        tag: u64,
        /// Object length in bytes.
        obj_len: u16,
        /// Recipe bytes (`recipe_len` of them, at most [`MAX_RECIPE_LEN`]).
        recipe: &'a [u8],
        /// Raw flag byte.
        flags: u8,
        /// Remaining relay budget.
        hop_ttl: u8,
        /// Key id from the auth trailer; `None` when the frame is not sealed.
        key_id: Option<u32>,
    },
}

impl<'a> Frame<'a> {
    /// Which kind of frame this is.
    pub const fn kind(&self) -> Kind {
        match self {
            Frame::Beacon { .. } => Kind::Beacon,
            Frame::Record { .. } => Kind::Record,
            Frame::Droplet { .. } => Kind::Droplet,
            Frame::Index { .. } => Kind::Index,
            Frame::Want { .. } => Kind::Want,
            Frame::Recipe { .. } => Kind::Recipe,
        }
    }

    /// Originating node id.
    pub const fn origin(&self) -> u32 {
        match self {
            Frame::Beacon { origin, .. }
            | Frame::Record { origin, .. }
            | Frame::Droplet { origin, .. }
            | Frame::Index { origin, .. }
            | Frame::Want { origin, .. }
            | Frame::Recipe { origin, .. } => *origin,
        }
    }

    /// Raw flag byte.
    pub const fn flags(&self) -> u8 {
        match self {
            Frame::Beacon { flags, .. }
            | Frame::Record { flags, .. }
            | Frame::Droplet { flags, .. }
            | Frame::Index { flags, .. }
            | Frame::Want { flags, .. }
            | Frame::Recipe { flags, .. } => *flags,
        }
    }

    /// Remaining relay budget.
    pub const fn hop_ttl(&self) -> u8 {
        match self {
            Frame::Beacon { hop_ttl, .. }
            | Frame::Record { hop_ttl, .. }
            | Frame::Droplet { hop_ttl, .. }
            | Frame::Index { hop_ttl, .. }
            | Frame::Want { hop_ttl, .. }
            | Frame::Recipe { hop_ttl, .. } => *hop_ttl,
        }
    }

    /// True if flagged RELAY with TTL > 0.
    pub const fn is_relayable(&self) -> bool {
        self.flags() & flags::RELAY != 0 && self.hop_ttl() > 0
    }

    /// True if the frame carries the `AUTH` flag, i.e. it has a
    /// `key_id | mac` trailer that [`open`] can verify.
    ///
    /// This says nothing about whether the MAC is valid: [`parse`] never
    /// verifies it. A frame that parses with `authenticated() == false` has
    /// no MAC at all, which is exactly what a bit-stripped frame looks like.
    pub const fn authenticated(&self) -> bool {
        self.flags() & flags::AUTH != 0
    }

    /// Key id from the auth trailer; `None` when the frame is not sealed.
    pub const fn key_id(&self) -> Option<u32> {
        match self {
            Frame::Beacon { key_id, .. }
            | Frame::Record { key_id, .. }
            | Frame::Droplet { key_id, .. }
            | Frame::Index { key_id, .. }
            | Frame::Want { key_id, .. }
            | Frame::Recipe { key_id, .. } => *key_id,
        }
    }

    /// Iterate `(key, ver)` pairs of an Index frame.
    pub fn index_entries(&self) -> IndexIter<'a> {
        match self {
            Frame::Index { count, entries, .. } => IndexIter {
                entries,
                remaining: *count as usize,
            },
            _ => IndexIter {
                entries: &[],
                remaining: 0,
            },
        }
    }

    /// Iterate keys of a Want frame.
    pub fn want_keys(&self) -> WantIter<'a> {
        match self {
            Frame::Want { count, keys, .. } => WantIter {
                keys,
                remaining: *count as usize,
            },
            _ => WantIter {
                keys: &[],
                remaining: 0,
            },
        }
    }
}

/// Iterator over `(key, ver)` pairs of an Index frame.
pub struct IndexIter<'a> {
    entries: &'a [u8],
    remaining: usize,
}

impl<'a> Iterator for IndexIter<'a> {
    type Item = (u64, u64);
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 || self.entries.len() < 16 {
            return None;
        }
        let key = u64::from_le_bytes(self.entries[..8].try_into().unwrap());
        let ver = u64::from_le_bytes(self.entries[8..16].try_into().unwrap());
        self.entries = &self.entries[16..];
        self.remaining -= 1;
        Some((key, ver))
    }
}

/// Iterator over keys of a Want frame.
pub struct WantIter<'a> {
    keys: &'a [u8],
    remaining: usize,
}

impl<'a> Iterator for WantIter<'a> {
    type Item = u64;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 || self.keys.len() < 8 {
            return None;
        }
        let key = u64::from_le_bytes(self.keys[..8].try_into().unwrap());
        self.keys = &self.keys[8..];
        self.remaining -= 1;
        Some(key)
    }
}

// ---------------------------------------------------------------------------
// Building
// ---------------------------------------------------------------------------

fn start(
    w: &mut Writer,
    kind: Kind,
    flags: u8,
    hop_ttl: u8,
    origin: u32,
) -> Result<(), FrameError> {
    w.u8((VERSION << 4) | kind as u8).map_err(|_| too_short())?;
    w.u8(flags).map_err(|_| too_short())?;
    w.u8(hop_ttl).map_err(|_| too_short())?;
    w.u32(origin).map_err(|_| too_short())
}

const fn too_short() -> FrameError {
    FrameError::TooShort { got: 0 }
}

/// Append the CRC trailer and return the total length.
fn finish(buf: &mut [u8], body_len: usize) -> usize {
    let crc = crc16(&buf[..body_len]);
    buf[body_len..body_len + 2].copy_from_slice(&crc.to_le_bytes());
    body_len + CRC_LEN
}

/// Build a Beacon frame. Returns the frame length.
pub fn build_beacon(
    buf: &mut [u8],
    origin: u32,
    epoch: u64,
    store_hash: u64,
) -> Result<usize, FrameError> {
    if buf.len() < min_len(Kind::Beacon) {
        return Err(FrameError::TooShort { got: buf.len() });
    }
    let mut w = Writer::new(buf);
    start(&mut w, Kind::Beacon, 0, TTL_NONE, origin)?;
    w.u64(epoch).map_err(|_| too_short())?;
    w.u64(store_hash).map_err(|_| too_short())?;
    w.seal_crc16().map_err(|_| too_short())
}

/// Build a Record frame with an inline value.
pub fn build_record(
    buf: &mut [u8],
    origin: u32,
    key: u64,
    wall: u64,
    op: MergeOp,
    value: &[u8],
    hop_ttl: u8,
) -> Result<usize, FrameError> {
    if value.len() > 255 {
        return Err(FrameError::Truncated { kind: Kind::Record });
    }
    if buf.len() < min_len(Kind::Record) + value.len() {
        return Err(FrameError::TooShort { got: buf.len() });
    }
    let mut w = Writer::new(buf);
    let fl = flags::RELAY | (op as u8 & flags::OP_MASK);
    start(&mut w, Kind::Record, fl, hop_ttl, origin)?;
    w.u64(key).map_err(|_| too_short())?;
    w.u64(wall).map_err(|_| too_short())?;
    w.u8(value.len() as u8).map_err(|_| too_short())?;
    w.bytes(value).map_err(|_| too_short())?;
    w.seal_crc16().map_err(|_| too_short())
}

/// Build a Record whose value is an object tag (resolved via Droplets).
pub fn build_record_indirect(
    buf: &mut [u8],
    origin: u32,
    key: u64,
    wall: u64,
    tag: u64,
    hop_ttl: u8,
) -> Result<usize, FrameError> {
    if buf.len() < min_len(Kind::Record) + 8 {
        return Err(FrameError::TooShort { got: buf.len() });
    }
    let mut w = Writer::new(buf);
    let fl = flags::RELAY | flags::INDIRECT | (MergeOp::LastWriterWins as u8);
    start(&mut w, Kind::Record, fl, hop_ttl, origin)?;
    w.u64(key).map_err(|_| too_short())?;
    w.u64(wall).map_err(|_| too_short())?;
    w.u8(8).map_err(|_| too_short())?;
    w.u64(tag).map_err(|_| too_short())?;
    w.seal_crc16().map_err(|_| too_short())
}

/// Build a Droplet frame.
#[allow(clippy::too_many_arguments)]
pub fn build_droplet(
    buf: &mut [u8],
    origin: u32,
    tag: u64,
    id: u32,
    obj_len: u16,
    block_size: u8,
    data: &[u8],
    hop_ttl: u8,
) -> Result<usize, FrameError> {
    if data.len() < block_size as usize || block_size == 0 {
        return Err(FrameError::Truncated {
            kind: Kind::Droplet,
        });
    }
    if buf.len() < min_len(Kind::Droplet) + block_size as usize {
        return Err(FrameError::TooShort { got: buf.len() });
    }
    let mut w = Writer::new(buf);
    start(&mut w, Kind::Droplet, flags::RELAY, hop_ttl, origin)?;
    w.u64(tag).map_err(|_| too_short())?;
    w.u32(id).map_err(|_| too_short())?;
    w.u16(obj_len).map_err(|_| too_short())?;
    w.u8(block_size).map_err(|_| too_short())?;
    w.bytes(&data[..block_size as usize])
        .map_err(|_| too_short())?;
    w.seal_crc16().map_err(|_| too_short())
}

/// Build a Recipe frame: a whole Droplet spray replaced by `recipe`, for
/// receivers that hold the prior it names. Relayable like a Droplet.
///
/// `recipe` is the complete wire recipe (`prior_tag | kind | params`, see
/// [`crate::recipe`]), between 1 and [`MAX_RECIPE_LEN`] bytes; anything else
/// is [`FrameError::Truncated`], as is `obj_len == 0` (objects are never
/// empty).
pub fn build_recipe(
    buf: &mut [u8],
    origin: u32,
    tag: u64,
    obj_len: u16,
    recipe: &[u8],
    hop_ttl: u8,
) -> Result<usize, FrameError> {
    if recipe.is_empty() || recipe.len() > MAX_RECIPE_LEN || obj_len == 0 {
        return Err(FrameError::Truncated { kind: Kind::Recipe });
    }
    if buf.len() < min_len(Kind::Recipe) + recipe.len() {
        return Err(FrameError::TooShort { got: buf.len() });
    }
    let mut w = Writer::new(buf);
    start(&mut w, Kind::Recipe, flags::RELAY, hop_ttl, origin)?;
    w.u64(tag).map_err(|_| too_short())?;
    w.u16(obj_len).map_err(|_| too_short())?;
    w.u8(recipe.len() as u8).map_err(|_| too_short())?;
    w.bytes(recipe).map_err(|_| too_short())?;
    w.seal_crc16().map_err(|_| too_short())
}

/// Build an Index frame from as many `(key, ver)` pairs as fit.
/// Returns `(frame_len, entries_written)`.
pub fn build_index(
    buf: &mut [u8],
    origin: u32,
    entries: &[(u64, u64)],
    hop_ttl: u8,
) -> Result<(usize, usize), FrameError> {
    if buf.len() < min_len(Kind::Index) {
        return Err(FrameError::TooShort { got: buf.len() });
    }
    let cap = index_capacity(buf.len()).min(255);
    let n = entries.len().min(cap);
    let mut w = Writer::new(buf);
    start(&mut w, Kind::Index, 0, hop_ttl, origin)?;
    w.u8(n as u8).map_err(|_| too_short())?;
    for &(k, v) in &entries[..n] {
        w.u64(k).map_err(|_| too_short())?;
        w.u64(v).map_err(|_| too_short())?;
    }
    Ok((w.seal_crc16().map_err(|_| too_short())?, n))
}

/// Build a Want frame from as many keys as fit. Returns `(frame_len, keys_written)`.
pub fn build_want(
    buf: &mut [u8],
    origin: u32,
    keys: &[u64],
    hop_ttl: u8,
) -> Result<(usize, usize), FrameError> {
    if buf.len() < min_len(Kind::Want) {
        return Err(FrameError::TooShort { got: buf.len() });
    }
    let cap = want_capacity(buf.len()).min(255);
    let n = keys.len().min(cap);
    let mut w = Writer::new(buf);
    start(&mut w, Kind::Want, 0, hop_ttl, origin)?;
    w.u8(n as u8).map_err(|_| too_short())?;
    for &k in &keys[..n] {
        w.u64(k).map_err(|_| too_short())?;
    }
    Ok((w.seal_crc16().map_err(|_| too_short())?, n))
}

/// Parse and validate a frame's structure: length, version, kind, flags and
/// CRC. Sealed frames (AUTH flag set) are accepted and their trailer is
/// skipped, so every accessor sees the inner header and body. The MAC is
/// **not** verified here; that is [`open`]'s job.
pub fn parse(buf: &[u8]) -> Result<Frame<'_>, FrameError> {
    if buf.len() < HEADER_LEN + CRC_LEN {
        return Err(FrameError::TooShort { got: buf.len() });
    }
    let got_version = buf[0] >> 4;
    if got_version != VERSION {
        return Err(FrameError::BadVersion { got: got_version });
    }
    let kind = Kind::from_u8(buf[0] & 0x0F).ok_or(FrameError::BadKind { got: buf[0] & 0x0F })?;
    if buf.len() < min_len(kind) {
        return Err(FrameError::TooShort { got: buf.len() });
    }
    let fl = buf[1];
    // Reserved bits 4 and 3 are zero; INDIRECT and OP are only meaningful on Record.
    let allowed = flags::AUTH
        | if kind == Kind::Record {
            flags::RELAY | flags::INDIRECT | flags::OP_MASK
        } else {
            flags::RELAY
        };
    if fl & !allowed != 0 {
        return Err(FrameError::ReservedFlags { got: fl });
    }
    // The AUTH bit is a promise of a 20-byte trailer; a frame that sets it
    // without the bytes is truncated, exactly like a short body.
    let sealed = fl & flags::AUTH != 0;
    if sealed && buf.len() < min_len(kind) + AUTH_TRAILER_LEN {
        return Err(FrameError::Truncated { kind });
    }
    let crc_at = buf.len() - CRC_LEN;
    let body_len = crc_at - if sealed { AUTH_TRAILER_LEN } else { 0 };
    let want = u16::from_le_bytes([buf[crc_at], buf[crc_at + 1]]);
    if crc16(&buf[..crc_at]) != want {
        return Err(FrameError::CrcMismatch);
    }
    let key_id = if sealed {
        Some(u32::from_le_bytes([
            buf[body_len],
            buf[body_len + 1],
            buf[body_len + 2],
            buf[body_len + 3],
        ]))
    } else {
        None
    };
    // Bounded to the inner frame: the kind's own length checks below then
    // reject any body that runs into the trailer.
    let mut r = Reader::new(&buf[..body_len]);
    r.u8();
    let flags = r.u8().unwrap_or(0);
    let hop_ttl = r.u8().unwrap_or(0);
    let origin = r.u32().unwrap_or(0);
    match kind {
        Kind::Beacon => {
            let Some(epoch) = r.u64() else {
                return Err(FrameError::Truncated { kind });
            };
            let Some(store_hash) = r.u64() else {
                return Err(FrameError::Truncated { kind });
            };
            Ok(Frame::Beacon {
                origin,
                epoch,
                store_hash,
                flags,
                hop_ttl,
                key_id,
            })
        }
        Kind::Record => {
            let Some(key) = r.u64() else {
                return Err(FrameError::Truncated { kind });
            };
            let Some(wall) = r.u64() else {
                return Err(FrameError::Truncated { kind });
            };
            let Some(len) = r.u8() else {
                return Err(FrameError::Truncated { kind });
            };
            let indirect = flags & flags::INDIRECT != 0;
            if indirect && len != 8 {
                return Err(FrameError::Truncated { kind });
            }
            let Some(value) = r.take(len as usize) else {
                return Err(FrameError::Truncated { kind });
            };
            let op = MergeOp::from_u8(flags & flags::OP_MASK).unwrap_or(MergeOp::LastWriterWins);
            Ok(Frame::Record {
                origin,
                key,
                wall,
                value,
                op,
                indirect,
                flags,
                hop_ttl,
                key_id,
            })
        }
        Kind::Droplet => {
            let Some(tag) = r.u64() else {
                return Err(FrameError::Truncated { kind });
            };
            let Some(id) = r.u32() else {
                return Err(FrameError::Truncated { kind });
            };
            let Some(obj_len) = r.u16() else {
                return Err(FrameError::Truncated { kind });
            };
            let Some(block_size) = r.u8() else {
                return Err(FrameError::Truncated { kind });
            };
            if block_size == 0 {
                return Err(FrameError::Truncated { kind });
            }
            let Some(data) = r.take(block_size as usize) else {
                return Err(FrameError::Truncated { kind });
            };
            Ok(Frame::Droplet {
                origin,
                tag,
                id,
                obj_len,
                block_size,
                data,
                flags,
                hop_ttl,
                key_id,
            })
        }
        Kind::Index => {
            let Some(count) = r.u8() else {
                return Err(FrameError::Truncated { kind });
            };
            let need = count as usize * 16;
            if r.remaining() != need {
                return Err(FrameError::Truncated { kind });
            }
            Ok(Frame::Index {
                origin,
                count,
                entries: r.rest(),
                flags,
                hop_ttl,
                key_id,
            })
        }
        Kind::Want => {
            let Some(count) = r.u8() else {
                return Err(FrameError::Truncated { kind });
            };
            let need = count as usize * 8;
            if r.remaining() != need {
                return Err(FrameError::Truncated { kind });
            }
            Ok(Frame::Want {
                origin,
                count,
                keys: r.rest(),
                flags,
                hop_ttl,
                key_id,
            })
        }
        Kind::Recipe => {
            let Some(tag) = r.u64() else {
                return Err(FrameError::Truncated { kind });
            };
            let Some(obj_len) = r.u16() else {
                return Err(FrameError::Truncated { kind });
            };
            let Some(recipe_len) = r.u8() else {
                return Err(FrameError::Truncated { kind });
            };
            // A recipe is 1..=MAX_RECIPE_LEN bytes and an object is never
            // empty. A frame that says otherwise describes something this
            // version cannot carry: reject it rather than guess at it, so a
            // future longer recipe is dropped, not misparsed.
            if recipe_len == 0 || recipe_len as usize > MAX_RECIPE_LEN || obj_len == 0 {
                return Err(FrameError::Truncated { kind });
            }
            if r.remaining() != recipe_len as usize {
                return Err(FrameError::Truncated { kind });
            }
            Ok(Frame::Recipe {
                origin,
                tag,
                obj_len,
                recipe: r.rest(),
                flags,
                hop_ttl,
                key_id,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

/// Why [`open`] refused a frame. Every variant means "do not apply".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// The frame is not structurally valid (bad CRC, version or kind,
    /// truncation, reserved flags, or AUTH set without a full trailer).
    BadFrame(FrameError),
    /// The frame carries no AUTH flag and therefore no MAC. This is what a
    /// bit-stripped frame looks like, so an authenticated node must reject
    /// it exactly like a bad MAC.
    NotSealed,
    /// The trailer names a key id the [`Auth`] ring does not accept.
    UnknownKey {
        /// The key id found in the trailer.
        key_id: u32,
    },
    /// The trailer's MAC does not verify under the named key.
    BadMac,
}

impl From<FrameError> for AuthError {
    fn from(e: FrameError) -> Self {
        Self::BadFrame(e)
    }
}

impl core::fmt::Display for AuthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AuthError::BadFrame(e) => write!(f, "invalid frame: {e}"),
            AuthError::NotSealed => f.write_str("frame is not sealed (no MAC)"),
            AuthError::UnknownKey { key_id } => write!(f, "unknown key id {key_id}"),
            AuthError::BadMac => f.write_str("MAC mismatch"),
        }
    }
}

/// A verified sealed frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opened<'a> {
    /// The inner frame (header and body), exactly as [`parse`] sees it.
    pub frame: Frame<'a>,
    /// Key id from the trailer, under which the MAC verified.
    pub key_id: KeyId,
}

/// Seal a frame built by one of the `build_*` functions, in place.
///
/// `buf[..len]` must hold a valid frame that is not already sealed. Its CRC
/// is replaced by `key_id(4) | mac(16)`, the CRC is rewritten after the MAC,
/// and the AUTH flag is set *before* the MAC is computed so the flags byte is
/// covered by it. Returns the new length, `len + 20`.
///
/// Nothing is written on failure:
///
/// * [`FrameError::TooShort`] — `buf` has fewer than `len + 20` bytes, or
///   `len` exceeds `buf`. Size the frame with the `sealed_*` helpers and this
///   cannot happen.
/// * [`FrameError::AlreadySealed`] — the frame already carries AUTH.
/// * the frame's own parse error — it is not a valid frame.
pub fn seal(buf: &mut [u8], len: usize, key_id: KeyId, key: &Key) -> Result<usize, FrameError> {
    if len > buf.len() {
        return Err(FrameError::TooShort { got: buf.len() });
    }
    let frame = parse(&buf[..len])?;
    if frame.authenticated() {
        return Err(FrameError::AlreadySealed);
    }
    if buf.len() - len < AUTH_TRAILER_LEN {
        return Err(FrameError::TooShort { got: buf.len() });
    }
    let body_len = len - CRC_LEN;
    let tag_at = body_len + KEY_ID_LEN;
    // Covered by the MAC, so set before it is computed.
    buf[1] |= flags::AUTH;
    let tag = mac(key, key_id, &buf[..body_len]);
    buf[body_len..tag_at].copy_from_slice(&key_id.to_bytes());
    buf[tag_at..tag_at + MAC_LEN].copy_from_slice(&tag);
    Ok(finish(buf, tag_at + MAC_LEN))
}

/// Verify a sealed frame against `auth` and return its inner frame.
///
/// Every failure is an error. In particular a frame **without** the AUTH flag
/// is [`AuthError::NotSealed`]: a node in authenticated mode must treat any
/// error as "do not apply" and must never fall back to [`parse`], which is
/// what makes clearing the AUTH bit (bit-stripping) useless to an attacker.
/// Mode enforcement lives with the caller: [`open`] only ever speaks about
/// sealed frames.
///
/// The MAC is recomputed over `header ‖ body ‖ key_id` under the key the
/// trailer names and compared in constant time. Replay is not detected: a
/// captured valid frame opens again, by design (`docs/AUTH.md`).
pub fn open<'a>(buf: &'a [u8], auth: &Auth) -> Result<Opened<'a>, AuthError> {
    let frame = parse(buf)?;
    if !frame.authenticated() {
        return Err(AuthError::NotSealed);
    }
    // `parse` guarantees the trailer is present and that the CRC covers it.
    let key_id = frame.key_id().ok_or(AuthError::NotSealed)?;
    let key = auth.get(key_id).ok_or(AuthError::UnknownKey { key_id })?;
    // `mac` appends the key id itself, so it is given header and body only:
    // exactly the bytes `seal` hashed.
    let mac_at = buf.len() - CRC_LEN - MAC_LEN;
    let want = mac(key, KeyId(key_id), &buf[..mac_at - KEY_ID_LEN]);
    if !ct_eq(&want, &buf[mac_at..mac_at + MAC_LEN]) {
        return Err(AuthError::BadMac);
    }
    Ok(Opened {
        frame,
        key_id: KeyId(key_id),
    })
}

/// Re-emit a relayable frame with `hop_ttl` decremented and the CRC fixed up.
/// Returns `None` if the frame may not be relayed or the buffer is too small.
///
/// A sealed frame cannot be relayed this way: `hop_ttl` is inside the MAC, so
/// decrementing it would leave a frame no receiver can open. Use
/// [`relay_sealed`] instead.
pub fn relay(buf: &mut [u8], frame: &[u8]) -> Option<usize> {
    let parsed = parse(frame).ok()?;
    if !parsed.is_relayable() || parsed.authenticated() {
        return None;
    }
    if buf.len() < frame.len() {
        return None;
    }
    buf[..frame.len()].copy_from_slice(frame);
    buf[2] = parsed.hop_ttl() - 1;
    Some(finish(buf, frame.len() - CRC_LEN))
}

/// Re-emit a sealed relayable frame: `hop_ttl − 1`, re-sealed under `key_id`
/// (the relay's own active key). Returns `None` if the frame may not be
/// relayed, is not sealed, or the buffer is too small.
///
/// A relay is a fleet member and vouches for what it forwards: the copy
/// carries the relay's key id and a MAC over its own header, so a receiver
/// verifies the relay rather than the original sender. With one shared key
/// that is the strongest guarantee available in any case.
pub fn relay_sealed(buf: &mut [u8], frame: &[u8], key_id: KeyId, key: &Key) -> Option<usize> {
    let parsed = parse(frame).ok()?;
    if !parsed.is_relayable() || !parsed.authenticated() || buf.len() < frame.len() {
        return None;
    }
    let inner = frame.len() - AUTH_TRAILER_LEN;
    buf[..inner - CRC_LEN].copy_from_slice(&frame[..inner - CRC_LEN]);
    buf[2] = parsed.hop_ttl() - 1;
    // The copy is an ordinary unsealed frame again; `seal` re-sets the flag.
    buf[1] &= !flags::AUTH;
    let inner = finish(buf, inner - CRC_LEN);
    seal(buf, inner, key_id, key).ok()
}

/// Write a hex dump with byte offsets, for logs and the CLI.
pub fn hexdump(frame: &[u8], out: &mut [u8]) -> usize {
    let mut n = 0;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in frame.iter().enumerate() {
        if n + 3 > out.len() {
            break;
        }
        out[n] = HEX[(b >> 4) as usize];
        out[n + 1] = HEX[(b & 15) as usize];
        n += 2;
        if i + 1 < frame.len() {
            out[n] = b' ';
            n += 1;
        }
    }
    n
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(buf: &mut [u8; 300], n: usize) -> Frame<'_> {
        parse(&buf[..n]).expect("parse")
    }

    #[test]
    fn beacon_is_25_bytes_and_roundtrips() {
        let mut buf = [0u8; 300];
        let n = build_beacon(&mut buf, 42, 0x1122_3344_5566_7788, 0xDEAD_BEEF_CAFE_BABE).unwrap();
        assert_eq!(n, 25);
        match roundtrip(&mut buf, n) {
            Frame::Beacon {
                origin,
                epoch,
                store_hash,
                ..
            } => {
                assert_eq!(origin, 42);
                assert_eq!(epoch, 0x1122_3344_5566_7788);
                assert_eq!(store_hash, 0xDEAD_BEEF_CAFE_BABE);
            }
            other => panic!("{other:?}"),
        }
        // Fits the smallest useful advertising payload.
        assert!(n <= 31);
    }

    #[test]
    fn record_inline_and_indirect() {
        let mut buf = [0u8; 300];
        let n = build_record(
            &mut buf,
            7,
            0x1000,
            0x5000_0001_0000,
            MergeOp::Or,
            &[1, 2, 3, 4, 5],
            TTL_DEFAULT,
        )
        .unwrap();
        assert_eq!(n, 26 + 5);
        match roundtrip(&mut buf, n) {
            Frame::Record {
                origin,
                key,
                wall,
                value,
                op,
                indirect,
                hop_ttl,
                ..
            } => {
                assert_eq!((origin, key, wall), (7, 0x1000, 0x5000_0001_0000));
                assert_eq!(value, &[1, 2, 3, 4, 5]);
                assert_eq!(op, MergeOp::Or);
                assert!(!indirect);
                assert_eq!(hop_ttl, TTL_DEFAULT);
            }
            other => panic!("{other:?}"),
        }
        let n = build_record_indirect(&mut buf, 7, 0x1000, 0x5000_0001_0000, 0xABCD, TTL_DEFAULT)
            .unwrap();
        assert_eq!(n, 26 + 8);
        match roundtrip(&mut buf, n) {
            Frame::Record {
                value,
                indirect,
                op,
                ..
            } => {
                assert!(indirect);
                assert_eq!(op, MergeOp::LastWriterWins);
                assert_eq!(u64::from_le_bytes(value.try_into().unwrap()), 0xABCD);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn droplet_roundtrip() {
        let mut buf = [0u8; 300];
        let data = [0x5Au8; 64];
        let n = build_droplet(&mut buf, 9, 0x7A6, 1234, 4096, 64, &data, TTL_DEFAULT).unwrap();
        assert_eq!(n, 24 + 64);
        match roundtrip(&mut buf, n) {
            Frame::Droplet {
                origin,
                tag,
                id,
                obj_len,
                block_size,
                data,
                ..
            } => {
                assert_eq!(origin, 9);
                assert_eq!(tag, 0x7A6);
                assert_eq!(id, 1234);
                assert_eq!(obj_len, 4096);
                assert_eq!(block_size, 64);
                assert_eq!(data, data);
            }
            other => panic!("{other:?}"),
        }
        // Block size larger than the supplied data is rejected.
        assert_eq!(
            build_droplet(&mut buf, 9, 1, 0, 10, 65, &data, 1),
            Err(FrameError::Truncated {
                kind: Kind::Droplet
            })
        );
    }

    #[test]
    fn index_and_want_pack_to_capacity() {
        let mut buf = [0u8; 60];
        let entries = [(1u64, 10u64), (2, 20), (3, 30), (4, 40)];
        let (n, written) = build_index(&mut buf, 5, &entries, TTL_DEFAULT).unwrap();
        assert_eq!(written, 3); // 10 + 16*3 = 58 <= 60
        assert_eq!(n, 58);
        let f = parse(&buf[..n]).unwrap();
        assert_eq!(f.kind(), Kind::Index);
        let got: std::vec::Vec<_> = f.index_entries().collect();
        assert_eq!(got, entries[..3]);

        let keys = [10u64, 20, 30, 40, 50, 60, 70];
        let (n, written) = build_want(&mut buf, 5, &keys, TTL_DEFAULT).unwrap();
        assert_eq!(written, 6); // 10 + 8*6 = 58
        assert_eq!(n, 58);
        let f = parse(&buf[..n]).unwrap();
        assert_eq!(f.want_keys().collect::<std::vec::Vec<_>>(), keys[..6]);
    }

    #[test]
    fn crc_rejects_any_single_bit_flip() {
        let mut buf = [0u8; 64];
        let n = build_record(&mut buf, 1, 2, 3, MergeOp::Max, &[9, 9, 9], 2).unwrap();
        for i in 0..n * 8 {
            let mut bad = buf;
            bad[i / 8] ^= 1 << (i % 8);
            assert!(parse(&bad[..n]).is_err(), "flip at bit {i} accepted");
        }
    }

    #[test]
    fn rejects_bad_version_kind_flags_and_truncation() {
        let mut buf = [0u8; 64];
        let n = build_beacon(&mut buf, 1, 2, 3).unwrap();
        let mut bad = buf;
        bad[0] = 2 << 4;
        assert_eq!(parse(&bad[..n]), Err(FrameError::BadVersion { got: 2 }));
        let mut bad = buf;
        bad[0] = (1 << 4) | 7;
        assert_eq!(parse(&bad[..n]), Err(FrameError::BadKind { got: 7 }));
        assert_eq!(
            parse(&buf[..n - 1]),
            Err(FrameError::TooShort { got: n - 1 })
        );
        // Reserved flag bit set on a Beacon. (Bit 5 is no longer reserved —
        // it is AUTH — so bit 3 stands in; `auth_flag_without_trailer...`
        // below covers bit 5.)
        let mut bad = buf;
        bad[1] = 0x08;
        let body = n - 2;
        let crc = crc16(&bad[..body]);
        bad[body..body + 2].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(
            parse(&bad[..n]),
            Err(FrameError::ReservedFlags { got: 0x08 })
        );
    }

    #[test]
    fn relay_decrements_ttl_and_fixes_crc() {
        let mut buf = [0u8; 64];
        let n = build_record(&mut buf, 1, 2, 3, MergeOp::LastWriterWins, &[1], 3).unwrap();
        let mut out = [0u8; 64];
        let m = relay(&mut out, &buf[..n]).unwrap();
        assert_eq!(m, n);
        assert_eq!(out[2], 2);
        assert_eq!(parse(&out[..m]).unwrap().hop_ttl(), 2);
        // TTL 0 cannot be relayed.
        let n0 = build_record(&mut buf, 1, 2, 3, MergeOp::LastWriterWins, &[1], TTL_NONE).unwrap();
        assert!(relay(&mut out, &buf[..n0]).is_none());
        // Beacon is never relayable (no RELAY flag).
        let nb = build_beacon(&mut buf, 1, 2, 3).unwrap();
        assert!(relay(&mut out, &buf[..nb]).is_none());
    }

    #[test]
    fn capacities_match_layout() {
        assert_eq!(index_capacity(58), 3);
        assert_eq!(want_capacity(58), 6);
        assert_eq!(droplet_capacity(51), 27);
        assert_eq!(record_capacity(51), 25);
        assert_eq!(droplet_capacity(229), 205);
        assert_eq!(recipe_capacity(44), 24);
        assert_eq!(recipe_capacity(29), 9);
        assert_eq!(recipe_capacity(21), 1);
        assert_eq!(recipe_capacity(20), 0);
        assert_eq!(
            recipe_capacity(usize::MAX),
            usize::MAX - min_len(Kind::Recipe),
            "no overflow at the top end"
        );
    }

    #[test]
    fn hexdump_format() {
        let mut buf = [0u8; 64];
        let n = build_beacon(&mut buf, 1, 0, 0).unwrap();
        let mut out = [0u8; 128];
        let m = hexdump(&buf[..n], &mut out);
        let s = core::str::from_utf8(&out[..m]).unwrap();
        assert_eq!(&s[..5], "10 00");
        assert_eq!(s.matches(' ').count(), n - 1);
    }

    // -----------------------------------------------------------------------
    // Authentication
    // -----------------------------------------------------------------------

    use crate::auth::{Auth, Key, KeyId};
    use crate::fountain::DecoderPool;
    use crate::hal::RxMeta;
    use crate::link::{
        LinkProfile, BLE_EXT_ADV, BLE_GATT_LR, BLE_LEGACY_ADV, LORA_EU868_DR0, LORA_EU868_DR3,
        LORA_EU868_DR5, LORA_US915_DR2, PROFILES,
    };
    use crate::node::{Effect, Ignore, Node};
    use crate::recipe;

    const K1: Key = Key::new([0x11; 32]);
    const K2: Key = Key::new([0x22; 32]);

    /// Recompute the CRC of the `n`-byte frame in `buf` (what an attacker who
    /// knows the format but not the key can always do).
    fn fix_crc(buf: &mut [u8], n: usize) {
        let crc = crc16(&buf[..n - 2]);
        buf[n - 2..n].copy_from_slice(&crc.to_le_bytes());
    }

    /// The unsealed frame inside a sealed one: header and body, AUTH bit
    /// cleared, fresh CRC. This is what `open` hands back, rebuilt as bytes.
    fn inner_frame(sealed: &[u8], n: usize) -> ([u8; 300], usize) {
        let mut out = [0u8; 300];
        out[..n - CRC_LEN].copy_from_slice(&sealed[..n - CRC_LEN]);
        out[1] &= !flags::AUTH;
        fix_crc(&mut out, n);
        (out, n)
    }

    /// What the node does with `bytes`, per the integration in `docs/AUTH.md`:
    /// in authenticated mode the *only* path to `apply` is a successful
    /// `open`; a node without authentication parses and applies as before.
    #[derive(Debug, PartialEq, Eq)]
    enum Verdict {
        Apply,
        BadFrame,
        Unauthenticated,
    }

    fn node_verdict(bytes: &[u8], auth: Option<&Auth>) -> Verdict {
        match auth {
            Some(auth) => match open(bytes, auth) {
                Ok(_) => Verdict::Apply,
                Err(AuthError::BadFrame(_)) => Verdict::BadFrame,
                Err(_) => Verdict::Unauthenticated,
            },
            None => match parse(bytes) {
                Ok(_) => Verdict::Apply,
                Err(_) => Verdict::BadFrame,
            },
        }
    }

    /// One frame of every kind, as a member would build it.
    fn sample_frames() -> std::vec::Vec<(&'static str, [u8; 300], usize)> {
        let mut out = std::vec::Vec::new();
        let mut b = [0u8; 300];
        let n = build_beacon(&mut b, 42, 7, 0xABCD).unwrap();
        out.push(("beacon", b, n));
        let mut b = [0u8; 300];
        let n = build_record(&mut b, 7, 0x1000, 5, MergeOp::Or, &[1, 2, 3], TTL_DEFAULT).unwrap();
        out.push(("record", b, n));
        let mut b = [0u8; 300];
        let n = build_record_indirect(&mut b, 7, 0x1001, 5, 0x1234, TTL_DEFAULT).unwrap();
        out.push(("indirect record", b, n));
        let mut b = [0u8; 300];
        let n = build_droplet(&mut b, 9, 0x7A6, 3, 512, 64, &[0x5A; 64], TTL_DEFAULT).unwrap();
        out.push(("droplet", b, n));
        let mut b = [0u8; 300];
        let (n, _) = build_index(&mut b, 5, &[(1, 10), (2, 20)], TTL_DEFAULT).unwrap();
        out.push(("index", b, n));
        let mut b = [0u8; 300];
        let (n, _) = build_want(&mut b, 5, &[10, 20, 30], TTL_DEFAULT).unwrap();
        out.push(("want", b, n));
        let mut b = [0u8; 300];
        let n = build_recipe(
            &mut b,
            9,
            0x7A6,
            4096,
            recipe::SeqPrior::encode(7, 4096, 0, 0).as_bytes(),
            TTL_DEFAULT,
        )
        .unwrap();
        out.push(("recipe", b, n));
        out
    }

    #[test]
    fn recipe_roundtrips_and_is_relayable() {
        let r = recipe::SeqPrior::encode(7, 4096, recipe::SEQ_MODE_MODULO, 10);
        let mut buf = [0u8; 300];
        let n = build_recipe(&mut buf, 9, 0x7A6, 4096, r.as_bytes(), TTL_DEFAULT).unwrap();
        assert_eq!(n, min_len(Kind::Recipe) + r.len());
        assert_eq!(
            (r.len(), n),
            (recipe::HEADER_LEN + recipe::SEQ_PARAMS_LEN, 43)
        );
        let f = parse(&buf[..n]).unwrap();
        assert_eq!(f.kind(), Kind::Recipe);
        assert_eq!(Kind::Recipe.name(), "RECIPE");
        assert_eq!(Kind::from_u8(5), Some(Kind::Recipe));
        assert_eq!(Kind::from_u8(6), None);
        assert_eq!(Kind::ALL.len(), 6);
        assert!(f.is_relayable(), "a Recipe is relayed like a Droplet");
        match f {
            Frame::Recipe {
                origin,
                tag,
                obj_len,
                recipe,
                hop_ttl,
                ..
            } => {
                assert_eq!(
                    (origin, tag, obj_len, hop_ttl),
                    (9, 0x7A6, 4096, TTL_DEFAULT)
                );
                assert_eq!(recipe, r.as_bytes());
                let (prior, kind, _) = recipe::split(recipe).unwrap();
                assert_eq!((prior, kind), (recipe::SeqPrior::TAG, recipe::SEQ_KIND));
            }
            other => panic!("{other:?}"),
        }
        // Layout, byte for byte: header | tag(8) | obj_len(2) | len(1) | recipe | crc.
        assert_eq!(&buf[..7], &[0x15, flags::RELAY, TTL_DEFAULT, 9, 0, 0, 0]);
        assert_eq!(&buf[7..15], &0x7A6u64.to_le_bytes());
        assert_eq!(&buf[15..17], &4096u16.to_le_bytes());
        assert_eq!(buf[17] as usize, r.len());
        assert_eq!(&buf[18..18 + r.len()], r.as_bytes());
        // A relay copies it with `hop_ttl - 1`.
        let mut out = [0u8; 64];
        let m = relay(&mut out, &buf[..n]).unwrap();
        assert_eq!(m, n);
        assert_eq!(parse(&out[..m]).unwrap().hop_ttl(), TTL_DEFAULT - 1);
        assert!(
            relay(&mut out, &buf[..n - 10]).is_none(),
            "a corrupt frame is not relayed"
        );
        // Builders refuse what the parser would reject.
        assert_eq!(
            build_recipe(&mut buf, 9, 1, 10, &[], TTL_DEFAULT),
            Err(FrameError::Truncated { kind: Kind::Recipe })
        );
        assert_eq!(
            build_recipe(&mut buf, 9, 1, 0, r.as_bytes(), TTL_DEFAULT),
            Err(FrameError::Truncated { kind: Kind::Recipe })
        );
        let long = [1u8; MAX_RECIPE_LEN + 1];
        assert_eq!(
            build_recipe(&mut buf, 9, 1, 10, &long, TTL_DEFAULT),
            Err(FrameError::Truncated { kind: Kind::Recipe })
        );
        let mut small = [0u8; 64];
        assert_eq!(
            build_recipe(&mut small[..n - 1], 9, 1, 10, r.as_bytes(), TTL_DEFAULT),
            Err(FrameError::TooShort { got: n - 1 })
        );
        // The longest recipe builds and parses.
        let n2 = build_recipe(&mut buf, 9, 1, 10, &[3u8; MAX_RECIPE_LEN], TTL_DEFAULT).unwrap();
        assert_eq!(n2, min_len(Kind::Recipe) + MAX_RECIPE_LEN);
        assert!(parse(&buf[..n2]).is_ok());
    }

    /// A frame whose declared recipe is longer than this version carries —
    /// or empty, or with a declared empty object, or with bytes trailing the
    /// recipe — fails to parse even with a valid CRC, so a future longer
    /// recipe is dropped by old nodes instead of misparsed.
    #[test]
    fn recipe_len_beyond_capacity_fails_to_parse() {
        let r = recipe::SeqPrior::encode(7, 4096, 0, 0);
        let mut buf = [0u8; 300];
        let n = build_recipe(&mut buf, 9, 0x7A6, 4096, r.as_bytes(), TTL_DEFAULT).unwrap();
        let truncated = Err(FrameError::Truncated { kind: Kind::Recipe });
        // recipe_len one past the cap, CRC fixed (what a newer node would send).
        let mut bad = buf;
        bad[17] = (MAX_RECIPE_LEN + 1) as u8;
        fix_crc(&mut bad, n);
        assert_eq!(parse(&bad[..n]), truncated);
        bad[17] = 0;
        fix_crc(&mut bad, n);
        assert_eq!(parse(&bad[..n]), truncated);
        // An empty object cannot exist.
        let mut bad = buf;
        bad[15] = 0;
        bad[16] = 0;
        fix_crc(&mut bad, n);
        assert_eq!(parse(&bad[..n]), truncated);
        // Trailing bytes after the recipe: the length field no longer holds.
        let mut longer = [0u8; 300];
        longer[..n].copy_from_slice(&buf[..n]);
        longer[n] = 0;
        fix_crc(&mut longer, n + 1);
        assert_eq!(parse(&longer[..n + 1]), truncated);
        // The recipe cut short inside the frame.
        let mut bad = buf;
        bad[17] = r.len() as u8 + 1;
        fix_crc(&mut bad, n);
        assert_eq!(parse(&bad[..n]), truncated);
        // Sanity: the untouched frame still parses.
        assert!(parse(&buf[..n]).is_ok());
        // A recipe of exactly the cap parses.
        let mut full = [0u8; 300];
        let n2 = build_recipe(&mut full, 9, 1, 10, &[3u8; MAX_RECIPE_LEN], TTL_DEFAULT).unwrap();
        assert!(parse(&full[..n2]).is_ok());
        // Node-level: the node counts it as a bad frame and applies nothing.
        type N = Node<8, 32, 1, 64, 4>;
        let mut node = N::new(3, 100);
        let mut pool = DecoderPool::<4, 1, 64, 1>::new();
        let mut bad = buf;
        bad[17] = 0;
        fix_crc(&mut bad, n);
        let (eff, relayed) =
            node.handle_frame(&bad[..n], RxMeta::GOOD, &mut pool, &mut [0; 64], 100);
        assert!(matches!(
            eff,
            Effect::Ignored(Ignore::BadFrame(FrameError::Truncated {
                kind: Kind::Recipe
            }))
        ));
        assert!(relayed.is_none());
    }

    #[test]
    fn seal_adds_20_bytes_and_open_roundtrips_every_kind() {
        let auth = Auth::new(KeyId(1), K1);
        for (name, plain, n) in sample_frames() {
            let before = parse(&plain[..n]).unwrap();
            assert!(!before.authenticated(), "{name}");
            assert_eq!(before.key_id(), None, "{name}");

            let mut buf = plain;
            let m = seal(&mut buf, n, KeyId(1), &K1).unwrap();
            assert_eq!(m, n + AUTH_TRAILER_LEN, "{name}");

            // Layout: header | body | key_id(4) | mac(16) | crc(2).
            let (key_id_at, mac_at) = (m - CRC_LEN - MAC_LEN - KEY_ID_LEN, m - CRC_LEN - MAC_LEN);
            assert_eq!(
                key_id_at,
                n - CRC_LEN,
                "{name}: trailer starts where the CRC was"
            );
            assert_eq!(
                &buf[key_id_at..key_id_at + 4][..],
                &1u32.to_le_bytes()[..],
                "{name}"
            );
            assert_eq!(
                &buf[mac_at..mac_at + MAC_LEN][..],
                &mac(&K1, KeyId(1), &buf[..key_id_at])[..],
                "{name}"
            );
            // The inner frame is byte-identical apart from the AUTH bit,
            // which was set before the MAC was taken.
            let mut want = plain[..n - CRC_LEN].to_vec();
            want[1] |= flags::AUTH;
            assert_eq!(&buf[..key_id_at], &want[..], "{name}");

            // parse() skips the trailer and reports the key id.
            let sealed = parse(&buf[..m]).unwrap();
            assert!(sealed.authenticated(), "{name}");
            assert_eq!(sealed.key_id(), Some(1), "{name}");
            assert_eq!(sealed.kind(), before.kind(), "{name}");
            assert_eq!(sealed.origin(), before.origin(), "{name}");
            assert_eq!(sealed.hop_ttl(), before.hop_ttl(), "{name}");
            match (&sealed, &before) {
                (
                    Frame::Record {
                        value: a,
                        op: oa,
                        indirect: ia,
                        ..
                    },
                    Frame::Record {
                        value: b,
                        op: ob,
                        indirect: ib,
                        ..
                    },
                ) => {
                    assert_eq!((a, oa, ia), (b, ob, ib), "{name}");
                }
                (Frame::Droplet { data: a, .. }, Frame::Droplet { data: b, .. }) => {
                    assert_eq!(a, b, "{name}")
                }
                (
                    Frame::Recipe {
                        recipe: a,
                        tag: ta,
                        obj_len: la,
                        ..
                    },
                    Frame::Recipe {
                        recipe: b,
                        tag: tb,
                        obj_len: lb,
                        ..
                    },
                ) => {
                    assert_eq!((a, ta, la), (b, tb, lb), "{name}");
                }
                (
                    Frame::Index {
                        count: a,
                        entries: ea,
                        ..
                    },
                    Frame::Index {
                        count: b,
                        entries: eb,
                        ..
                    },
                ) => {
                    assert_eq!((a, ea), (b, eb), "{name}");
                    assert_eq!(
                        sealed.index_entries().collect::<std::vec::Vec<_>>(),
                        before.index_entries().collect::<std::vec::Vec<_>>()
                    );
                }
                (
                    Frame::Want {
                        count: a, keys: ka, ..
                    },
                    Frame::Want {
                        count: b, keys: kb, ..
                    },
                ) => {
                    assert_eq!((a, ka), (b, kb), "{name}");
                    assert_eq!(
                        sealed.want_keys().collect::<std::vec::Vec<_>>(),
                        before.want_keys().collect::<std::vec::Vec<_>>()
                    );
                }
                (
                    Frame::Beacon {
                        epoch: ea,
                        store_hash: ha,
                        ..
                    },
                    Frame::Beacon {
                        epoch: eb,
                        store_hash: hb,
                        ..
                    },
                ) => {
                    assert_eq!((ea, ha), (eb, hb), "{name}");
                }
                _ => panic!("{name}: kind mismatch"),
            }

            // open() verifies and hands back that inner frame.
            let opened = open(&buf[..m], &auth).unwrap();
            assert_eq!(opened.key_id, KeyId(1), "{name}");
            assert_eq!(opened.frame.key_id(), Some(1), "{name}");
            assert_eq!(opened.frame.kind(), before.kind(), "{name}");
            assert_eq!(
                node_verdict(&buf[..m], Some(&auth)),
                Verdict::Apply,
                "{name}"
            );
        }
    }

    #[test]
    fn beacon_fits_legacy_advertising_only_unsealed() {
        let mut buf = [0u8; 64];
        let n = build_beacon(&mut buf, 1, 2, 3).unwrap();
        assert_eq!(n, 25);
        assert!(
            n <= BLE_LEGACY_ADV.app_bytes as usize,
            "unsealed Beacon fits 29-byte legacy advertising"
        );
        let m = seal(&mut buf, n, KeyId(1), &K1).unwrap();
        assert_eq!(m, 45);
        assert!(
            m > BLE_LEGACY_ADV.app_bytes as usize,
            "sealed Beacon needs 45 app bytes"
        );
        assert!(m <= BLE_EXT_ADV.app_bytes as usize);
        assert_eq!(sealed_min_len(Kind::Beacon), 45);
    }

    #[test]
    fn auth_flag_without_trailer_fails_to_parse() {
        let auth = Auth::new(KeyId(1), K1);
        let (_, mut buf, n) = sample_frames().remove(0);
        // The AUTH bit alone, with a CRC an attacker can recompute.
        buf[1] |= flags::AUTH;
        fix_crc(&mut buf, n);
        assert_eq!(
            parse(&buf[..n]),
            Err(FrameError::Truncated { kind: Kind::Beacon })
        );
        assert_eq!(node_verdict(&buf[..n], Some(&auth)), Verdict::BadFrame);
        assert_eq!(node_verdict(&buf[..n], None), Verdict::BadFrame);

        // A sealed frame cut anywhere inside its trailer.
        let (_, mut buf, n) = sample_frames().remove(0);
        let m = seal(&mut buf, n, KeyId(1), &K1).unwrap();
        for cut in 1..AUTH_TRAILER_LEN {
            assert!(parse(&buf[..m - cut]).is_err(), "cut {cut} parsed");
            assert_eq!(
                node_verdict(&buf[..m - cut], Some(&auth)),
                Verdict::BadFrame,
                "cut {cut}"
            );
        }
        // Extra bytes after a sealed frame do not parse either.
        let mut longer = [0u8; 64];
        longer[..m + 1].copy_from_slice(&buf[..m + 1]);
        assert!(parse(&longer[..m + 1]).is_err());
    }

    /// Threat (1): a non-member injects a frame of any kind. Nothing they can
    /// build without the key gets past an authenticated node.
    #[test]
    fn injected_frames_are_rejected_in_authenticated_mode() {
        let auth = Auth::new(KeyId(1), K1);
        for (name, plain, n) in sample_frames() {
            // Unsealed: no MAC at all.
            assert_eq!(
                open(&plain[..n], &auth),
                Err(AuthError::NotSealed),
                "{name}"
            );
            assert_eq!(
                node_verdict(&plain[..n], Some(&auth)),
                Verdict::Unauthenticated,
                "{name}"
            );
            // Sealed under a key the attacker does not have, with a valid CRC.
            let mut forged = plain;
            let m = seal(&mut forged, n, KeyId(1), &K2).unwrap();
            assert_eq!(open(&forged[..m], &auth), Err(AuthError::BadMac), "{name}");
            assert_eq!(
                node_verdict(&forged[..m], Some(&auth)),
                Verdict::Unauthenticated,
                "{name}"
            );
            // Today's behaviour, for contrast: without authentication every
            // well-formed frame applies.
            assert_eq!(node_verdict(&plain[..n], None), Verdict::Apply, "{name}");
        }

        // The concrete damage an injected Record does today: a value nobody
        // wrote, under a stamp from the future, is applied by the real node.
        type N = Node<8, 32, 1, 64, 4>;
        let mut victim = N::new(1, 100);
        let mut pool = DecoderPool::<4, 1, 64, 1>::new();
        let mut buf = [0u8; 64];
        let future = victim.clock.wall + 10_000;
        let n = build_record(
            &mut buf,
            99,
            5,
            future,
            MergeOp::LastWriterWins,
            b"pwned",
            TTL_DEFAULT,
        )
        .unwrap();
        let (eff, _) = victim.handle_frame(&buf[..n], RxMeta::GOOD, &mut pool, &mut [0; 64], 100);
        assert_eq!(eff, Effect::CellApplied(5));
        assert_eq!(victim.cells.get(5).unwrap().value_bytes(), b"pwned");
        // With the rule the node integration applies, the same bytes never
        // reach the store.
        let auth = Auth::new(KeyId(1), K1);
        assert_eq!(
            node_verdict(&buf[..n], Some(&auth)),
            Verdict::Unauthenticated
        );
    }

    /// Threat (2): clear the AUTH bit and recompute the CRC. The result is a
    /// perfectly valid frame with no MAC, which only mode enforcement in the
    /// node can reject — hence `open` must be the sole entry point.
    #[test]
    fn bit_stripping_leaves_a_valid_frame_without_a_mac() {
        let auth = Auth::new(KeyId(1), K1);
        let (_, mut buf, n) = sample_frames().remove(1);
        let m = seal(&mut buf, n, KeyId(1), &K1).unwrap();
        assert_eq!(node_verdict(&buf[..m], Some(&auth)), Verdict::Apply);

        // Strip: keep header and body, drop the flag and the trailer.
        let mut stripped = [0u8; 64];
        stripped[..n - CRC_LEN].copy_from_slice(&buf[..n - CRC_LEN]);
        stripped[1] &= !flags::AUTH;
        fix_crc(&mut stripped, n);

        let f = parse(&stripped[..n]).unwrap();
        assert!(!f.authenticated());
        assert_eq!(f.key_id(), None);
        assert_eq!(open(&stripped[..n], &auth), Err(AuthError::NotSealed));
        assert_eq!(
            node_verdict(&stripped[..n], Some(&auth)),
            Verdict::Unauthenticated
        );

        // And why the node must enforce the mode: a node without
        // authentication applies the stripped frame, MAC and all gone.
        type N = Node<8, 32, 1, 64, 4>;
        let mut victim = N::new(2, 100);
        let mut pool = DecoderPool::<4, 1, 64, 1>::new();
        let (eff, _) =
            victim.handle_frame(&stripped[..n], RxMeta::GOOD, &mut pool, &mut [0; 64], 100);
        assert_eq!(eff, Effect::CellApplied(0x1000));
    }

    /// An attacker who can fix the CRC still cannot move a single bit of a
    /// sealed frame. A flipped key-id bit names a key the ring does not
    /// accept; a flipped MAC bit is a mismatch; any other bit is either a
    /// mismatch or, where it changes the frame's structure (kind, count,
    /// length fields, reserved flags), no longer a parseable frame. Either
    /// way an authenticated node rejects it.
    #[test]
    fn every_bit_flip_with_a_fixed_crc_is_rejected() {
        let auth = Auth::new(KeyId(1), K1);
        let (_, mut buf, n) = sample_frames().remove(4); // Index: structured body
        let m = seal(&mut buf, n, KeyId(1), &K1).unwrap();
        let (key_id_at, mac_at) = (m - CRC_LEN - MAC_LEN - KEY_ID_LEN, m - CRC_LEN - MAC_LEN);
        let mut mismatches = 0;
        // Every bit before the CRC (a flipped CRC bit is simply recomputed).
        for i in 0..(m - CRC_LEN) * 8 {
            let mut bad = buf;
            bad[i / 8] ^= 1 << (i % 8);
            // Without touching the CRC, the frame is rejected by the header
            // checks or the CRC, before any MAC work.
            assert!(
                matches!(open(&bad[..m], &auth), Err(AuthError::BadFrame(_))),
                "bit {i}"
            );
            fix_crc(&mut bad, m);
            let got = open(&bad[..m], &auth);
            if (key_id_at * 8..mac_at * 8).contains(&i) {
                let flipped = 1u32 ^ ((1u32 << (i % 8)) << ((i / 8 - key_id_at) * 8));
                assert_eq!(
                    got,
                    Err(AuthError::UnknownKey { key_id: flipped }),
                    "bit {i}"
                );
            } else if (mac_at * 8..(mac_at + MAC_LEN) * 8).contains(&i) {
                assert_eq!(got, Err(AuthError::BadMac), "bit {i}");
                mismatches += 1;
            } else {
                assert!(
                    matches!(got, Err(AuthError::BadMac) | Err(AuthError::BadFrame(_))),
                    "bit {i}: {got:?}"
                );
                if got == Err(AuthError::BadMac) {
                    mismatches += 1;
                }
            }
            // Whatever the reason, an authenticated node never applies it.
            assert_ne!(
                node_verdict(&bad[..m], Some(&auth)),
                Verdict::Apply,
                "bit {i}"
            );
        }
        // Every MAC bit, and every bit whose flip leaves the structure
        // intact (hop_ttl, origin, both 16-byte entries), is a plain mismatch.
        assert!(
            mismatches >= MAC_LEN * 8 + 8 + 32 + 2 * 16 * 8,
            "{mismatches}"
        );
        // Sanity: the untouched frame still opens.
        assert!(open(&buf[..m], &auth).is_ok());
    }

    /// Threat (4): a key id the node does not accept (wrong fleet, retired
    /// key) is rejected before any MAC work, and reports which id it saw.
    #[test]
    fn unknown_key_id_is_rejected() {
        let mut auth = Auth::new(KeyId(1), K1);
        let (_, mut buf, n) = sample_frames().remove(0);
        let m = seal(&mut buf, n, KeyId(7), &K2).unwrap();
        assert_eq!(
            open(&buf[..m], &auth),
            Err(AuthError::UnknownKey { key_id: 7 })
        );
        assert_eq!(
            node_verdict(&buf[..m], Some(&auth)),
            Verdict::Unauthenticated
        );
        // The same bytes become acceptable once the id is in the ring.
        assert!(auth.add(KeyId(7), K2));
        assert_eq!(open(&buf[..m], &auth).unwrap().key_id, KeyId(7));
    }

    /// Threat (6): rotation. Frames sealed under any of up to four accepted
    /// ids open; the active id only decides what this node seals with.
    #[test]
    fn key_rotation_accepts_any_of_four_ids() {
        let keys = [K1, K2, Key::new([0x33; 32]), Key::new([0x44; 32])];
        let mut auth = Auth::new(KeyId(1), keys[0]);
        for (i, k) in keys.iter().enumerate().skip(1) {
            assert!(auth.add(KeyId(i as u32 + 1), *k));
        }
        let (_, plain, n) = sample_frames().remove(3);
        for (i, k) in keys.iter().enumerate() {
            let id = KeyId(i as u32 + 1);
            let mut buf = plain;
            let m = seal(&mut buf, n, id, k).unwrap();
            let opened = open(&buf[..m], &auth).unwrap();
            assert_eq!(opened.key_id, id);
            assert_eq!(opened.frame.key_id(), Some(id.0));
        }
        // Still sealing with key 1 until told otherwise.
        assert_eq!(auth.active(), (KeyId(1), keys[0]));
        assert!(auth.set_active(KeyId(4)));
        assert_eq!(auth.active(), (KeyId(4), keys[3]));
        // An id outside the ring is unknown even with a key the ring holds.
        let (_, mut buf, n) = sample_frames().remove(3);
        let m = seal(&mut buf, n, KeyId(5), &keys[0]).unwrap();
        assert_eq!(
            open(&buf[..m], &auth),
            Err(AuthError::UnknownKey { key_id: 5 })
        );
        // Retiring key 1 (no longer active) stops its frames opening.
        assert!(auth.remove(KeyId(1)));
        let (_, mut buf, n) = sample_frames().remove(3);
        let m = seal(&mut buf, n, KeyId(1), &keys[0]).unwrap();
        assert_eq!(
            open(&buf[..m], &auth),
            Err(AuthError::UnknownKey { key_id: 1 })
        );
    }

    /// Threat (3): replay. A captured valid frame opens again every time —
    /// there is no freshness check — and that is harmless because applying a
    /// frame is idempotent.
    #[test]
    fn replay_of_a_valid_frame_is_harmless_by_idempotence() {
        let auth = Auth::new(KeyId(1), K1);
        let (_, mut buf, n) = sample_frames().remove(1);
        let m = seal(&mut buf, n, KeyId(1), &K1).unwrap();
        for _ in 0..5 {
            assert!(
                open(&buf[..m], &auth).is_ok(),
                "a replayed frame is still a valid frame"
            );
        }
        // Applying the inner frame to a real node: first time it changes the
        // cell, every replay after that is stale and changes nothing.
        type N = Node<8, 32, 1, 64, 4>;
        let mut node = N::new(3, 100);
        let mut pool = DecoderPool::<4, 1, 64, 1>::new();
        let (inner, inner_len) = inner_frame(&buf, n);
        assert_eq!(
            open(&buf[..m], &auth).unwrap().frame.kind(),
            parse(&inner[..inner_len]).unwrap().kind()
        );
        let (first, _) = node.handle_frame(
            &inner[..inner_len],
            RxMeta::GOOD,
            &mut pool,
            &mut [0; 64],
            100,
        );
        assert_eq!(first, Effect::CellApplied(0x1000));
        let before = node.store_hash();
        for _ in 0..5 {
            let (eff, _) = node.handle_frame(
                &inner[..inner_len],
                RxMeta::GOOD,
                &mut pool,
                &mut [0; 64],
                100,
            );
            assert_eq!(eff, Effect::Ignored(Ignore::Stale));
        }
        assert_eq!(node.store_hash(), before);
    }

    /// `seal` can never overflow: it refuses, without writing, whenever the
    /// buffer cannot hold the sealed frame — including the 260-byte buffers
    /// the rest of the project uses for a full 244-byte link frame.
    #[test]
    fn seal_fails_without_writing_when_it_cannot_fit() {
        let (_, plain, n) = sample_frames().remove(1);
        // Exactly enough room.
        let mut buf = [0u8; 60];
        buf[..n].copy_from_slice(&plain[..n]);
        assert_eq!(
            seal(&mut buf[..n + AUTH_TRAILER_LEN], n, KeyId(1), &K1),
            Ok(n + AUTH_TRAILER_LEN)
        );
        // One byte short: refused, and the buffer is untouched.
        let mut short = [0u8; 60];
        short[..n].copy_from_slice(&plain[..n]);
        let snapshot = short;
        assert_eq!(
            seal(&mut short[..n + AUTH_TRAILER_LEN - 1], n, KeyId(1), &K1),
            Err(FrameError::TooShort {
                got: n + AUTH_TRAILER_LEN - 1
            })
        );
        assert_eq!(short, snapshot);
        // A 244-byte frame (the largest any shipped link carries) in a
        // 260-byte buffer: 264 does not fit, so it is refused.
        let mut big = [0u8; 300];
        let big_n =
            build_record(&mut big, 1, 1, 1, MergeOp::Max, &[7; 244 - 26], TTL_DEFAULT).unwrap();
        assert_eq!(big_n, 244);
        let mut buf260 = [0u8; 260];
        buf260[..big_n].copy_from_slice(&big[..big_n]);
        assert_eq!(
            seal(&mut buf260, big_n, KeyId(1), &K1),
            Err(FrameError::TooShort { got: 260 })
        );
        // The largest inner frame a 260-byte buffer can seal is 240.
        let fit_n =
            build_record(&mut big, 1, 1, 1, MergeOp::Max, &[7; 240 - 26], TTL_DEFAULT).unwrap();
        assert_eq!(fit_n, 240);
        buf260 = [0u8; 260];
        buf260[..fit_n].copy_from_slice(&big[..fit_n]);
        assert_eq!(seal(&mut buf260, fit_n, KeyId(1), &K1), Ok(260));

        // Nonsense lengths never panic or write.
        let mut buf = [0u8; 60];
        buf[..n].copy_from_slice(&plain[..n]);
        let snapshot = buf;
        assert_eq!(
            seal(&mut buf, 61, KeyId(1), &K1),
            Err(FrameError::TooShort { got: 60 })
        );
        assert_eq!(
            seal(&mut buf, 3, KeyId(1), &K1),
            Err(FrameError::TooShort { got: 3 })
        );
        assert_eq!(buf, snapshot);
        // Sealing twice is refused.
        let m = seal(&mut buf, n, KeyId(1), &K1).unwrap();
        let snapshot = buf;
        assert_eq!(
            seal(&mut buf, m, KeyId(1), &K1),
            Err(FrameError::AlreadySealed)
        );
        assert_eq!(buf, snapshot);
        // A corrupt frame (bad CRC) is not sealed.
        let mut bad = plain;
        bad[10] ^= 1;
        assert_eq!(
            seal(&mut bad, n, KeyId(1), &K1),
            Err(FrameError::CrcMismatch)
        );
    }

    /// The `sealed_*` helpers report exactly what fits on each shipped link:
    /// a frame built at the reported capacity seals to the link budget, and
    /// one unit more does not.
    #[test]
    fn sealed_capacities_are_exact_on_every_shipped_link() {
        for p in PROFILES {
            let app = p.app_bytes as usize;
            let mut buf = [0u8; 300];
            let mut over = [0u8; 300];

            let cap = sealed_index_capacity(app);
            let entries: std::vec::Vec<_> = (0..=cap as u64).map(|i| (i, i + 1)).collect();
            let (n, written) =
                build_index(&mut buf, 1, &entries[..cap.min(255)], TTL_DEFAULT).unwrap();
            assert_eq!(written, cap, "{}", p.name);
            // Even an empty Index fits wherever its sealed minimum does.
            assert_eq!(
                n + AUTH_TRAILER_LEN <= app,
                sealed_min_len(Kind::Index) <= app,
                "{}",
                p.name
            );
            let (n2, _) = build_index(&mut over, 1, &entries, TTL_DEFAULT).unwrap();
            assert!(
                n2 + AUTH_TRAILER_LEN > app,
                "{}: one more index entry must not fit",
                p.name
            );

            let cap = sealed_want_capacity(app);
            let keys: std::vec::Vec<_> = (0..=cap as u64).collect();
            let (n, written) = build_want(&mut buf, 1, &keys[..cap.min(255)], TTL_DEFAULT).unwrap();
            assert_eq!(written, cap, "{}", p.name);
            assert_eq!(
                n + AUTH_TRAILER_LEN <= app,
                sealed_min_len(Kind::Want) <= app,
                "{}",
                p.name
            );
            let (n2, _) = build_want(&mut over, 1, &keys, TTL_DEFAULT).unwrap();
            assert!(
                n2 + AUTH_TRAILER_LEN > app,
                "{}: one more want key must not fit",
                p.name
            );

            let cap = sealed_droplet_capacity(app);
            let data = [0u8; 256];
            if cap > 0 {
                let n = build_droplet(&mut buf, 1, 1, 0, 1, cap as u8, &data, TTL_DEFAULT).unwrap();
                assert_eq!(
                    n + AUTH_TRAILER_LEN,
                    app,
                    "{}: droplet at capacity fills the link",
                    p.name
                );
                let n2 = build_droplet(&mut over, 1, 1, 0, 1, (cap + 1) as u8, &data, TTL_DEFAULT)
                    .unwrap();
                assert!(n2 + AUTH_TRAILER_LEN > app, "{}", p.name);
            }
            assert_eq!(cap > 0, app > sealed_min_len(Kind::Droplet), "{}", p.name);

            let cap = sealed_record_capacity(app);
            let value = [0u8; 255];
            if cap > 0 {
                let n = build_record(&mut buf, 1, 1, 1, MergeOp::Max, &value[..cap], TTL_DEFAULT)
                    .unwrap();
                assert_eq!(
                    n + AUTH_TRAILER_LEN,
                    app,
                    "{}: record at capacity fills the link",
                    p.name
                );
                let n2 = build_record(
                    &mut over,
                    1,
                    1,
                    1,
                    MergeOp::Max,
                    &value[..cap + 1],
                    TTL_DEFAULT,
                )
                .unwrap();
                assert!(n2 + AUTH_TRAILER_LEN > app, "{}", p.name);
            }
            // A Beacon (fixed 25 B) fits sealed iff 45 <= app.
            assert_eq!(sealed_min_len(Kind::Beacon) <= app, app >= 45, "{}", p.name);

            // A Recipe at capacity fills the link, unless the format's own
            // cap (MAX_RECIPE_LEN) binds first.
            let cap = sealed_recipe_capacity(app).min(MAX_RECIPE_LEN);
            assert_eq!(cap > 0, sealed_min_len(Kind::Recipe) < app, "{}", p.name);
            if cap > 0 {
                let zeros = [0u8; MAX_RECIPE_LEN + 1];
                let n = build_recipe(&mut buf, 1, 1, 1, &zeros[..cap], TTL_DEFAULT).unwrap();
                assert!(n + AUTH_TRAILER_LEN <= app, "{}", p.name);
                assert_eq!(
                    n + AUTH_TRAILER_LEN == app,
                    cap < MAX_RECIPE_LEN,
                    "{}: exact iff the link binds",
                    p.name
                );
                if cap < MAX_RECIPE_LEN {
                    let mut over_buf = [0u8; 300];
                    let n2 = build_recipe(&mut over_buf, 1, 1, 1, &zeros[..cap + 1], TTL_DEFAULT)
                        .unwrap();
                    assert!(
                        n2 + AUTH_TRAILER_LEN > app,
                        "{}: one more recipe byte must not fit",
                        p.name
                    );
                }
            }
        }

        // The recipe column, pinned: the link budget less the 20-byte sealed
        // trailer and the 20-byte frame minimum (the format caps at 57).
        let rcap = |p: &LinkProfile| sealed_recipe_capacity(p.app_bytes as usize);
        assert_eq!(rcap(&BLE_LEGACY_ADV), 0, "29 B: no sealed Recipe");
        assert_eq!(rcap(&LORA_EU868_DR0), 0, "38 B: no sealed Recipe");
        assert_eq!(rcap(&LORA_EU868_DR3), 62);
        assert_eq!(rcap(&LORA_EU868_DR5), 209 - 40);
        assert_eq!(rcap(&BLE_EXT_ADV), 227 - 40);
        assert_eq!(rcap(&BLE_GATT_LR), 244 - 40);
        // Unsealed, the thinnest links. A 23-byte SeqPrior recipe fits LoRa
        // DR3 (82) but neither DR0 (18) nor legacy advertising (9).
        assert_eq!(recipe_capacity(29), 9);
        assert_eq!(recipe_capacity(38), 18);
        assert_eq!(recipe_capacity(102), 82);

        // The table in docs/AUTH.md, pinned.
        let table = |p: &LinkProfile| {
            let app = p.app_bytes as usize;
            [
                sealed_index_capacity(app),
                sealed_want_capacity(app),
                sealed_droplet_capacity(app),
                sealed_record_capacity(app),
            ]
        };
        assert_eq!(
            table(&BLE_LEGACY_ADV),
            [0, 0, 0, 0],
            "29 B: nothing sealed fits"
        );
        assert_eq!(
            table(&LORA_EU868_DR0),
            [0, 1, 0, 0],
            "38 B: a one-key Want only"
        );
        assert_eq!(table(&LORA_EU868_DR3), [4, 9, 58, 56]);
        assert_eq!(table(&LORA_EU868_DR5), [11, 22, 165, 163]);
        assert_eq!(table(&LORA_US915_DR2), [5, 11, 76, 74]);
        assert_eq!(table(&BLE_EXT_ADV), [12, 24, 183, 181]);
        assert_eq!(table(&BLE_GATT_LR), [13, 26, 200, 198]);
        // Unsealed capacities are unchanged by all of this.
        assert_eq!(index_capacity(29), 1);
        assert_eq!(want_capacity(29), 2);
        assert_eq!(droplet_capacity(38), 14);
        assert_eq!(record_capacity(29), 3);
    }

    /// Relays re-seal: `hop_ttl` is inside the MAC, so a relayed copy must
    /// carry a fresh MAC under the relay's key.
    #[test]
    fn relays_reseal_under_the_relay_key() {
        let (_, mut buf, n) = sample_frames().remove(1);
        let m = seal(&mut buf, n, KeyId(1), &K1).unwrap();
        // The unauthenticated relay path refuses sealed frames.
        let mut out = [0u8; 300];
        assert!(relay(&mut out, &buf[..m]).is_none());

        let relay_auth = Auth::new(KeyId(2), K2);
        let r = relay_sealed(&mut out, &buf[..m], KeyId(2), &K2).expect("relayable sealed record");
        assert_eq!(r, m);
        let opened = open(&out[..r], &relay_auth).unwrap();
        assert_eq!(
            opened.key_id,
            KeyId(2),
            "re-sealed under the relay's key id"
        );
        assert_eq!(opened.frame.hop_ttl(), TTL_DEFAULT - 1);
        // The receiver of the original (key 1) rejects the relay's copy, and
        // vice versa: the key id really is inside the MAC.
        assert_eq!(
            open(&out[..r], &Auth::new(KeyId(1), K1)),
            Err(AuthError::UnknownKey { key_id: 2 })
        );

        // Not relayable, not sealed, or out of TTL: None, nothing written.
        let (_, mut beacon, nb) = sample_frames().remove(0);
        let mb = seal(&mut beacon, nb, KeyId(1), &K1).unwrap();
        assert!(relay_sealed(&mut out, &beacon[..mb], KeyId(2), &K2).is_none());
        let (_, plain, np) = sample_frames().remove(1);
        let snapshot = out;
        assert!(relay_sealed(&mut out, &plain[..np], KeyId(2), &K2).is_none());
        assert_eq!(out, snapshot);
        let mut dead = [0u8; 300];
        let nd = build_record(&mut dead, 1, 1, 1, MergeOp::Max, &[1], TTL_NONE).unwrap();
        let md = seal(&mut dead, nd, KeyId(1), &K1).unwrap();
        assert!(relay_sealed(&mut out, &dead[..md], KeyId(2), &K2).is_none());
        // A buffer too small for the sealed copy: None.
        let mut tiny = [0u8; 16];
        assert!(relay_sealed(&mut tiny, &buf[..m], KeyId(2), &K2).is_none());
    }

    /// Mixed fleets: a node without authentication (today's default) still
    /// consumes sealed frames through `parse`, because the trailer is skipped.
    #[test]
    fn an_unconfigured_node_still_consumes_sealed_frames() {
        type N = Node<8, 32, 1, 64, 4>;
        let mut a = N::new(1, 0);
        let mut b = N::new(2, 0);
        // Row width 192: BLE_EXT_ADV sends 192-byte blocks. Only `b` receives.
        let mut pb = DecoderPool::<4, 1, 192, 1>::new();
        a.write(1, MergeOp::LastWriterWins, b"hello", 1).unwrap();
        let tag = a.put_object(&[7u8; 40]).unwrap();
        let mut buf = [0u8; 300];
        let mut sealed_tx = 0;
        for i in 0..60u64 {
            let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, i);
            if n == 0 {
                continue;
            }
            let n = seal(&mut buf, n, KeyId(1), &K1).unwrap();
            sealed_tx += 1;
            b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut [0; 64], i);
        }
        assert!(sealed_tx > 0);
        assert_eq!(b.cells.get(1).unwrap().value_bytes(), b"hello");
        assert_eq!(b.objects.get(tag.0), Some(&[7u8; 40][..]));
    }
}
