# Persistence: snapshots, restore and diagnostics

A node that loses power must come back with its cells and objects, at a clock
ahead of everything it ever stamped, and keep converging as if nothing had
happened. `csfl-sync::persist` writes a node's state to a byte stream and reads
it back **without touching the node unless the whole image is valid**.
`csfl-sync::diag` reports what a node is doing, for a serial console or a
gateway log. Both are `no_std`, allocation-free and depend on nothing.

The reference implementation is `csfl-sync/src/persist.rs` and
`csfl-sync/src/diag.rs`; every claim about bytes and sizes below is checked by
their tests. A runnable walk-through is `examples/persist.rs`.

```bash
cargo run --release --example persist
```

## API

```rust
use csfl_sync::persist;

let needed = persist::snapshot_len(&node)?;            // size the buffer first
let mut out = vec![0u8; needed];
let n = persist::to_bytes(&node, &mut out)?;           // or:
let n = persist::write_into(&node, &mut |chunk| flash.write(chunk))?;

let info = persist::peek(&out[..n])?;                  // header, fully validated
let mut restored = NodeMedium::new(id, now_ms);        // fresh, same id
persist::read_from(&out, &mut restored)?;              // == from_bytes
persist::restore_peers(&out, &mut restored, now_ms)?;  // optional, see below
```

| Function | Role |
|---|---|
| `snapshot_len(node)` | Exact image length; also validates that the node can be written down at all. |
| `write_into(node, sink)` | Streams the image to `sink(&[u8])` chunk by chunk. Validates first: `Err` means the sink was never called. |
| `to_bytes(node, out)` | Writes into `out`; `BufferTooSmall { needed, have }` writes nothing. |
| `read_from(bytes, node)` / `from_bytes` | Restores into an **empty** node after validating the whole image. |
| `peek(bytes)` | The header of a valid image, for any node size. |
| `restore_peers(bytes, node, now_ms)` | Opt-in: reinstates the saved peer table and acknowledgements. |
| `crc32(bytes)` | CRC-32/ISO-HDLC, for callers who want the same check elsewhere. |

## Format, version 1

Explicit little-endian, byte by byte, no struct casting — the same rules as the
wire format. Every variable-length field is preceded by its length.

```
offset  size  field
0       8     magic           "CSFLSNAP"
8       1     version         1
9       1     flags           all zero in v1 (reserved, rejected otherwise)
10      2     cell count      u16 LE
12      2     object count    u16 LE
14      2     peer count      u16 LE
16      4     node id         u32 LE   informational: restore keeps the caller's id
20      8     clock wall      u64 LE   the node's HLC wall at save time
28      8     store hash      u64 LE   the node's store_hash() at save time
36      ...   cells, then objects, then peers
n-4     4     crc32           LE, over bytes [0, n-4)
```

The header is 36 bytes. `clock_wall` and `store_hash` are not needed to rebuild
the stores; they are there so a field tool can tell *what* an image holds
(`peek`) and so a caller can prove a restore was exact: after `read_from`,
`node.store_hash()` equals `peek(bytes).store_hash`.

### Cell record (26 + len bytes)

```
0       8     key             u64 LE
8       8     hlc wall        u64 LE
16      4     hlc node        u32 LE   the writer's id
20      1     attrs           bits 0..2 merge rule (0 LWW, 1 Max, 2 Or)
                                       bit 3    indirect (value is an 8-byte tag)
                                       bits 4..7 zero, rejected otherwise
21      1     len             1..=B; 8 when indirect
22      len   value
22+len  4     ack mask        u32 LE, bit i = peer in slot i holds this (version, value)
```

Cells are written in slot order. An empty store refills its lowest free slot
first, so a restored store ends up with the same layout as the saved one.

### Object record (19 + len bytes)

```
0       8     tag             u64 LE   first 8 bytes (LE) of SHA-256(body)
8       2     len             u16 LE, 1..=OBJ_LEN
10      len   body
10+len  1     sweeps          completed transmission sweeps, <= MAX_SWEEPS
11+len  4     next_id         u32 LE   next droplet id to transmit
15+len  4     ack mask        u32 LE
```

Objects are written **oldest inserted first**, so the restored store evicts in
the same order the saved one would have (the store evicts the oldest idle
object when it is full).

### Peer record (12 bytes)

```
0       4     id              u32 LE
4       8     last_heard      u64 LE   phys_ms at which the peer was last heard
```

Peers are written in slot order, so record *i* is saved slot *i*.

### Trailer

The CRC-32 covers the header and every record. Anything after it must be
`0xFF` — erased flash — or the image is refused (`TrailingBytes`), so a caller
may write an image into a freshly erased region without recording its length.

### Sizes

| Preset | Full store, no peers | Each peer adds | Full store, 32 peers |
|---|---:|---:|---:|
| `NodeSmall`  | 3,982 B  | 12 B | 4,366 B   |
| `NodeMedium` | 22,260 B | 12 B | 22,644 B  |
| `NodeLarge`  | 150,976 B | 12 B | 151,360 B |

A full `NodeMedium` image (22,644 bytes) spans several 4 KiB flash pages, which
is why `write_into` streams: chunks are at most `max(OBJ_LEN, B)` bytes and the
caller decides where each one lands.

## Integrity

A snapshot is read back from flash after an uncontrolled power loss, so it gets
more than the frames' CRC-16:

1. **CRC-32/ISO-HDLC** (reflected polynomial `0xEDB88320`, init and final XOR
   `0xFFFFFFFF`; check value for `"123456789"` is `0xCBF43926`) over everything
   before the trailer. Any single-bit flip, and any burst shorter than 32 bits,
   changes it.
2. **Content addressing.** Every object body is hashed on restore and must
   match its tag. A CRC passes one random corruption in 2^32; the tag check is
   an independent 64-bit check on the largest part of the image, and it also
   refuses an image that was *assembled* rather than corrupted.
3. **Structure.** Counts must fit the node (`CapacityExceeded`), every record
   must be wholly present (`Truncated`), reserved bits must be zero
   (`ReservedBits`), merge rules must be known, values non-empty, indirect
   values exactly 8 bytes under `LastWriterWins`, sweeps within `MAX_SWEEPS`
   (`Malformed`), keys, tags and peer ids unique (`Duplicate`).

Validation runs in that order — structure, CRC, uniqueness, tags — and **only
then** is the node mutated. Every error leaves the node exactly as it was:
same cells, same objects, same clock, same counters. The tests flip every
single byte of an image (three ways) and cut it at every length, and check
both the specific error and that the target node is untouched each time.

The errors an operator will actually see in the field:

| Error | What it usually means |
|---|---|
| `Truncated` | Power was lost while the image was being written: the page is incomplete. Use the other region. |
| `CrcMismatch { stored, computed }` | The bytes are damaged or the region was not erased before writing. |
| `BadMagic` / `TooShort` | The region is not a snapshot at all (never written, or the wrong offset). |
| `UnsupportedVersion(v)` | The image was written by a different release. See the version policy. |
| `CapacityExceeded` | The image is from a larger node type than this firmware instantiates. |
| `NotEmpty` | The target node was not fresh; restore into `Node::new`. |

`InvalidCell`/`InvalidObject` are the write-side counterparts: a node whose
cells or objects were changed through `get_mut` into a state the stores could
never produce is refused at save time, before anything is written — and before
`store_hash` would panic on it.

## Version policy

Version 1 is the only version. A reader accepts exactly `version == 1` and
refuses everything else with `UnsupportedVersion(v)`; it never guesses.

1. **Reserved bits stay zero in every version.** The header's `flags` byte and
   bits 4..7 of every cell's `attrs` are zero, and a reader refuses a set bit
   (`ReservedBits`) rather than skipping it. Silently skipping state is how a
   node ends up believing it restored something it did not.
2. **A change in meaning bumps the version.** Anything that changes what a
   field *means* — the merge rules, the stamp layout, the record contents, what
   `sweeps` counts, the acknowledgement mask width — is version 2. A reader
   for version 2 keeps refusing version 1 with `UnsupportedVersion(1)` until it
   ships a conversion; it must not half-apply an old image.
3. **The store-hash formula is not part of the format.** `read_from` never
   verifies the header's `store_hash`; it is there for `peek` and for the
   caller's own check. A release that changes `store_hash()` therefore still
   restores older images; only the caller's `peek(..).store_hash ==
   node.store_hash()` comparison would notice, and that comparison is only
   meaningful within one release.
4. **A newer *writer* is free to add optional data behind a `flags` bit.** An
   old reader refuses the image rather than misreading it; a new reader that
   understands the bit reads it, and one that does not refuses. No v1 flag is
   defined yet.

## Restore policy

`read_from(bytes, node)` requires an **empty** node. A lattice has no "remove":
state can only be joined in, and joining an image into a node that already
holds cells would produce a third state that is neither. Create the node with
`Node::new(id, now_ms)` and restore into it.

What restore does, exactly:

* **Cells** are inserted with their saved key, stamp, writer id, merge rule,
  `indirect` flag and value, through the same `merge` a received Record goes
  through. On an empty store that is an exact copy. Value bytes beyond `len`
  are zero, as in any store-produced cell.
* **Objects** are inserted from their bodies (which re-derives the tag the
  validation already checked) and then given back their saved `sweeps` and
  `next_id`, so an interrupted spray resumes instead of restarting.
* **Clock.** `node.clock` is advanced with `Hlc::observe` past the saved
  `clock_wall` **and past every saved cell stamp**, so the next local stamp is
  strictly greater than anything the fleet has ever seen from this node — even
  when the physical clock restarted at zero after the reboot. This is the one
  piece of state without which a restored node is broken: with a clock behind
  its own cells, a write to a key it already holds would compare stale and be
  dropped silently. The node's id is not changed.
* **Gossip.** Restored cells count as freshly received (one broadcast pass),
  the node's own cells as freshly written (the full redundancy cap), and an
  Index sweep is scheduled at once — exactly what `Node::refresh` arranges — so
  peers can diff against the restored store immediately.

### What is deliberately not persisted

| Not saved | Why |
|---|---|
| `Node::auth` — fleet keys | A snapshot is plain bytes an operator may dump over a serial port. Set `auth` again after the reboot. |
| `relay_enabled`, `feedback_gossip`, `ack_target` | Firmware configuration, not fleet state. Restore leaves what the caller set. |
| `Node::stats` | Counters answer "since boot". |
| Want set, serve set, relay de-duplication cache, Index cursor, per-cell `tx` | Scheduler decisions that were right before the power loss and may be wrong after it. Anti-entropy rebuilds all of it: peers re-ask for what they lack, the Index heartbeat re-advertises the whole store, and restored cells are gossip-worthy again. |
| Peer table and acknowledgement masks | Written down, but **not reinstated by `read_from`**; see the next section. |

### Peers and acknowledgements

The image records every peer and, per cell and object, which peers were known
to hold it at its current version. `read_from` leaves both empty on purpose:

* A peer's `last_heard` is a time in the caller's `phys_ms` epoch. A reboot may
  reset that clock (uptime-since-boot is the common bare-metal choice), and a
  peer "heard" at a time in the future would never expire.
* A stale *peer holds this* bit is safe — an acknowledgement only ever stops
  gossip **early**, and the Index heartbeat and the Want path repair a wrong
  one, so it costs latency, never convergence — but it buys nothing once the
  peer table is gone: with no peers tracked, `ack_goal` is 1 and stale bits
  would silence gossip for cells no known peer holds.

Both are re-learned from the first Beacon, Index or Want each peer sends.

`restore_peers(bytes, node, now_ms)` opts back in after `read_from`. It notes
each saved peer as heard **at `now_ms`** (not at its saved time), so the table
expires normally (`PEER_TTL_MS` of silence) and the acknowledgements go with
it. Saved masks are credited to the slot the peer now occupies, whatever it is.
The replay goes through `handle_frame` — sealed when the node expects sealed
frames — and leaves the counters untouched. It saves one full gossip pass
after a short outage; after a long one it costs a few seconds of latency on
cells a departed peer was believed to hold. Nothing is changed unless the image
validates in full.

## Flash double-buffering

A flash write cannot be made atomic in place: power lost mid-write leaves a
torn page. The standard remedy is two regions and a marker, and the library
provides exactly the two properties it needs — an image is either complete and
valid or refused with the node untouched, and the write is streamed so the
caller controls where each chunk lands — and leaves the rest to the firmware:

```
layout:   region A   region B   marker (active: A|B, generation: u32)

save:
  1. spare = the region the marker does not name
  2. erase spare
  3. n = write_into(&node, &mut |chunk| flash.write(spare, chunk))?
  4. verify: read spare back; peek(&spare) is Ok and its len == n
             (optionally compare the bytes with the ones written)
  5. flip the marker: active = spare, generation += 1

load:
  1. try the active region with read_from; on any error try the other
  2. both refused: boot with Node::new — and say so, with diagnostics()
```

Why the library does not do this itself:

* **Geometry is the chip's.** Page size, erase-before-write, write granularity
  and the erased value differ between parts; the crate has no flash driver for
  the same reason it has no radio driver. The only assumption it makes is the
  one every flash shares — erased bytes read `0xFF` — and it tolerates a tail
  of them so a caller need not store the image's length.
* **The marker's atomicity is the firmware's.** Step 5 is the one step that
  must be atomic, and how to make it so (a separate small page, two marker
  slots written in alternation, a chip-specific power-fail detector) depends on
  the part. If the marker is lost during the flip, both regions may validate;
  take the one whose header `clock_wall` is higher — the HLC never goes
  backwards, so it is a generation counter for free.
* **Wear and placement are the firmware's.** Where the regions live, how often
  to save, and whether to level wear across spare pages are deployment
  decisions; the library only guarantees that whatever region is handed to it
  is treated as a whole image.

Save as often as the application can afford to lose: a node that saves after
every local write and every applied frame never loses more than the last one,
and a node that saves every minute loses at most a minute — and converges again
either way.

## Diagnostics

`csfl_sync::diag::diagnostics(&node, now_ms)` returns a `Diagnostics`: a
`Copy` struct with the node id, store hash and HLC wall; cell and object counts
against capacity, bytes in use and cells still due for gossip; want and serve
counts; the peer count and the most recently heard peer with its age; the
acknowledgement goal; the configuration booleans; and `Node::stats` since boot
— frames and bytes sent and received, frames **transmitted per kind**, and
every receive outcome including **unauthenticated** frames, link CRC failures,
parse errors, duplicates, stale cells, redundant droplets, failed object hashes
and in-sync versus out-of-sync beacons.

Three forms, no allocation:

* `{}` — one line for a rolling log:
  `node=7 hash=… cells=5/64 objects=1/4 due=0 want=0 serve=0 peers=1 last=2+2150ms tx=12 rx=7 unauth=0`
* `{:#}` or `d.multiline()` — one fact per line for a `status` command.
* `d.to_json(&mut buf)` — the same facts as one JSON object (`null` for an
  absent peer). Under 900 bytes after a few hundred frames; 1152 bytes always
  suffice, even with every counter at its maximum.

Frames *received* per kind are not counted by `Node::stats`, so the diagnostics
report receive totals and per-outcome counters instead; adding an
`rx_by_kind: [u32; 5]` to `NodeStats` (incremented in `handle_frame` after
parsing) would be a two-line change in `node.rs` and a one-line change here.
