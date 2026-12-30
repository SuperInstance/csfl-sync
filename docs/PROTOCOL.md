# CSFL wire protocol, version 1

This document is normative for frame bytes. The reference implementation is
`csfl-sync/src/wire.rs`; every layout claim here is checked by its tests.

## Principles

1. **Explicit little-endian, byte-by-byte.** No `repr(C)` struct is ever cast
   onto the air. Padding, alignment and endianness cannot leak between an
   nRF52 and a 64-bit host.
2. **Every integer is as small as it can be.** Airtime is the scarce resource.
3. **Frames are independent.** No frame refers to another; any frame may be
   dropped, duplicated or reordered without affecting the final state.
4. **Reserved bits are zero and rejected otherwise**, so a future version can
   use them without old nodes misparsing new frames.

## Common header

```
offset  size  field
0       1     version (high nibble) | kind (low nibble)     version = 1
1       1     flags
2       1     hop_ttl          0 = do not relay
3       4     origin           little-endian u32
...
n-2     2     crc16            CRC-16/CCITT-FALSE over bytes [0, n-2)
```

### Flags (byte 1)

| Bit | Name | Meaning |
|---:|---|---|
| 7 | `RELAY` | Frame may be re-broadcast (subject to `hop_ttl`). Set on Record and Droplet only. |
| 6 | `INDIRECT` | Record only: the value is an 8-byte object tag, not inline bytes. |
| 2..0 | `OP` | Record only: merge rule (`0` LastWriterWins, `1` Max, `2` Or, `3` Counter). |
| 5..3 | — | Reserved, must be zero. |

### `origin`

- **Record:** the **writer** of the cell — its HLC node id — *not* the node
  sending the frame. A receiver reconstructs the write's stamp as
  `(wall, origin)`. Re-gossip must keep the writer's id or the write would
  change identity each hop and identical writes would look conflicting.
- **Other kinds:** the sending node.

Relays never modify `origin`.

### `hop_ttl`

Decremented by one on each relay. A frame with `hop_ttl <= 1` is not relayed.
Index, Want and Beacon frames are never relayable: they describe *direct
neighbours*. A data mule therefore advertises what it **holds**, not what its
previous cluster holds, which stops nodes from asking out-of-range holders for
objects.

## Frame kinds

### Beacon — kind 0 (25 bytes)

```
7..15   u64   epoch        sender's current HLC wall
15..23  u64   store_hash   order-independent hash of the sender's whole store
```

Fits legacy BLE advertising (31-byte AdvData) with room for the AD structure
header. A receiver whose own `store_hash` equals `store_hash` knows it is in
sync with the sender without any further exchange.

`store_hash` is an order-independent sum over every cell of a hash of the
cell's **full content** — key, version (`wall` and `node`), merge rule and
value bytes — plus a sum over every stored object tag (tags are SHA-256
content hashes, so they stand for the body). It is recomputed on demand rather
than cached, so no mutation can leave it stale. Two nodes hash equal only if
they hold the same keys at the same versions with the same values.

A receiver whose hash differs from the beacon's schedules an Index
announcement (paced by the scheduler's minimum index gap). The beacon is the
cheapest "we differ" signal in the protocol; the Index that follows lets
whichever node is behind ask for what it lacks.

### Record — kind 1 (26 + len bytes)

```
7..15   u64   key
15..23  u64   wall         HLC wall of the write: (physical_ms << 16) | logical
23      u8    len          value length; 8 when INDIRECT
24..    bytes value[len]   inline value, or the object tag (LE u64) when INDIRECT
```

The receiver merges `value` into cell `key` under the rule in `OP`, using the
stamp `(wall, origin)`. INDIRECT cells are always last-writer-wins on the tag.

### Droplet — kind 2 (24 + block_size bytes)

```
7..15   u64   tag          object content tag: first 8 bytes (LE) of SHA-256(body)
15..19  u32   id           droplet id; ids < k are the raw blocks
19..21  u16   obj_len      object length in bytes (max 65,535 -- a u16 field,
                           which is 65,535 B, not 64 KiB)
21      u8    block_size   bytes of payload in this frame
22..    bytes data[block_size]
```

`k = ceil(obj_len / block_size)`. The mask of blocks XORed into droplet `id`
is derived deterministically from `(tag, id, k)`; see *Fountain code*.

### Index — kind 3 (10 + 16·count bytes)

```
7       u8    count
8..     (u64 key, u64 ver)[count]
```

`ver == 0` means "content-addressed object; `key` is its tag". `ver > 0` is a
cell whose version is the HLC wall of its latest write.

### Want — kind 4 (10 + 8·count bytes)

```
7       u8    count
8..     u64 key[count]     cell keys or object tags
```

A holder serves the cell or object. Keys are matched against both stores.

## Capacities by link budget

With an application budget of `N` bytes per frame:

| Kind | Capacity |
|---|---|
| Record | `N − 26` inline value bytes |
| Droplet | `N − 24` block bytes; senders use the largest of {8, 16, 32, 64, 128, 192} that fits |
| Index | `⌊(N − 10) / 16⌋` entries |
| Recipe | `N − 20` recipe bytes (a recipe is at most 57 bytes) |
| Want | `⌊(N − 10) / 8⌋` keys |

## Merge semantics

A cell's merge rule is chosen by its writer and carried in every Record for
that cell. **Use one rule per key.** Mixing rules on one key is not a
join-semilattice and will not converge.

| Rule | Value is | Join | Version after merge |
|---|---|---|---|
| `LastWriterWins` | any bytes ≤ 255 | value of the higher `(wall, node)` stamp; equal stamps break on greater bytes | the winning stamp |
| `Max` | an unsigned number, stored **big-endian** so byte order equals numeric order | the greater value | `max(stamps)` |
| `Or` | a bit set | bitwise OR | `max(stamps)` |
| `Counter` | a list of `(node, count)` pairs (see below) | each node's greater count | `max(stamps)` |

All four are commutative, associative and idempotent. Local writes go through
the same join as remote writes, so a node writing an `Or` cell joins the bits it
already holds rather than discarding them.

### Counters

A `Counter` cell is a **grow-only counter**: every node adds to it, nothing is
ever subtracted, and no timestamp is needed for the values to agree. Its value
is a list of `(node: u32, count: u32)` pairs saying how much each contributing
node has counted. The counter's value is the sum of the counts.

```
(node: u32, count: u32)[n]     each pair 8 bytes, both fields little-endian
                              nodes unique and strictly increasing; no count is 0
```

Two counters merge by taking each node's **greater** count (a G-counter). The
rule is *per-node maxima, never sums*: a sum is not idempotent, so a frame
heard twice — a retransmission, a relay, an echo — would be counted twice, and
telling duplicates apart would need exactly the timestamps the rule exists to
avoid. A per-node maximum is idempotent because a node only ever raises its
own count, it is commutative and associative because maximum is, and it never
loses an increment because a count, once seen, is never lowered. The list is
kept in canonical order so that two equal counters are byte-identical; that is
what lets a receiver recognise "the sender's value" with a byte comparison in
the restamp rule below.

A node adds to a counter with `LatticeStore::increment(key, node, by, ..)`,
which raises its own pair (or inserts it) and writes the result through the
same merge path as every other write, so the stamp, restamp and
acknowledgement rules apply unchanged.

The cell is fixed-size, so it lists at most `width / 8` contributors: 4 in a
32-byte cell, 8 in 64 bytes, 16 in 128. A node that is not in a full list
cannot increment it — `increment` returns `CounterOverflow` and writes
nothing — and a merge whose union would exceed the cell is refused like a
malformed value, so neither side silently drops a contributor. Larger fleets
spread one counter over several keys and sum them on read, or keep it in an
object. On the air a Record costs `26 + 8·n` bytes: 29-byte legacy advertising
carries no pair at all, LoRa DR0 (38 bytes) carries exactly one, and DR3
(102 bytes) carries nine (seven in a sealed frame, which is 20 bytes longer).
A value that is not canonical — nodes out of order, a node listed twice, a
zero count, trailing bytes — is malformed: a merge receiving it changes
nothing. An empty list is the zero counter; cells are never empty, so a key
nobody has incremented is simply absent.

A node built before this rule existed reads `OP = 3` as `LastWriterWins` (it
falls back on any op it does not know), so Counter keys must not be shared
with such nodes.

### One stamp, one value

A cell's version is a promise: **every node holding version `v` of a key holds
the same value for it.** Index entries and the store hash are both keyed on
versions, so the promise is what makes anti-entropy sound.

`Max`, `Or` and `Counter` can produce a value no one has written — the join
of two disjoint writes. Such a value must not travel under either writer's
stamp, or two nodes could show the same `(key, version)` with different values
and neither Index nor Beacon would reveal it. So a merging node adopts an
incoming record's stamp **only if its resulting value equals that record's
value**. In every other case where the value changed, or where the local value
has more in it than the incoming record at a newer stamp, the node
**restamps**: the cell gets `max(local now, higher stamp + 1)`, strictly above
both the previous and the incoming stamp, and is queued for gossip again.
Concretely:

| Local | Incoming (newer stamp) | Result |
|---|---|---|
| `Or`: `0101` | `1010` | join `1111`, **restamp** above both |
| `Or`: `0111` | `0110` | unchanged `0111`, **restamp** above the incoming stamp and re-gossip (the sender lacks a bit) |
| `Or`: `0101` | `0111` | take `0111` with the incoming stamp (`Applied`) |
| `Max`: `9` | `3` | keep `9`, **restamp** above the incoming stamp and re-gossip |
| `Max`: `3` | `9` | take `9` with the incoming stamp |
| `Counter`: `{a: 5}` | `{b: 3}` | join `{a: 5, b: 3}`, **restamp** above both |
| `Counter`: `{a: 5}` | `{a: 3}` | keep `{a: 5}`, **restamp** above the incoming stamp and re-gossip |
| `Counter`: `{a: 5}` | `{a: 5, b: 3}` | take it with the incoming stamp |
| `LWW`: any | newer stamp | take it (the writer's value is the only value at that stamp) |

Versions only rise, so an old duplicate can never undo a merge, and the fleet
converges to one `(stamp, value)` pair per key — the highest stamp.

### Hybrid logical clock

`Hlc { wall, node }` orders by `(wall, node)`. `wall` packs 47 bits of
milliseconds and a 16-bit logical counter. `node` is the writer's id and exists
to break ties: two nodes writing in the same millisecond must have a total
order or last-writer-wins stops converging.

Nodes never synchronise physical clocks. A node whose clock runs ahead wins
every last-writer-wins conflict until the others catch up. Use `Max`, `Or` or
`Counter` where that matters.

## Fountain code

Objects are sent with a **systematic Luby-transform code** over GF(2).

- Droplet ids `0..k` are the raw blocks. On a clean link a receiver needs
  exactly `k` droplets.
- Ids `>= k` are XORs of a pseudo-random block subset. The subset size follows
  Luby's robust Soliton distribution with `c = 0.0625`, `δ ≈ 0.0078`
  (chosen by measurement; see `sweep_params` in `fountain.rs`). The subset is
  drawn from Xoshiro128++ seeded by `mix64(tag ^ id · 0x9E3779B97F4A7C15)`.
- The distribution's inverse CDF is computed in **Q32 fixed-point integer
  arithmetic** with an integer natural log. No floating point is used anywhere
  in the crate, so the result is bit-identical on every target. Encoder and
  decoder must agree on these parameters; they are part of this version.
- The decoder keeps one row per pivot column (lowest set bit), so `rank`
  always equals the number of independent rows held and a decoder can never
  fill with dependent rows and stall.
- After reconstruction the body is hashed and compared to `tag`. A mismatch
  (corruption, two objects' droplets mixed, a forged droplet) discards the
  object; it never corrupts state.

Measured overhead (received droplets per block, mean of 8 trials):

| blocks k | 50 % loss | 70 % loss | 90 % loss |
|---:|---:|---:|---:|
| 16 | 1.09 | 1.12 | 1.19 |
| 64 | 1.18 | 1.13 | 1.04 |
| 256 | 1.14 | 1.08 | 1.02 |
| 1024 | 1.14 | 1.08 | 1.02 |

One object holds at most 65,535 bytes (the `u16` field), and at most 1024
blocks -- so the real ceiling on a link is `min(65_535, 1024 × block_size)`
bytes: 8,192 B on `lora-eu868-dr0`, 65,535 B on any link with 64-byte blocks
or larger. Larger payloads are chunked by the application into several objects
listed in a manifest object.

## Scheduler

`Node::next_frame` builds one frame per call for a given link profile, in this
priority order:

1. **Serve set** — a peer asked for this key or tag, or was heard to hold an
   older version of it. Served once per request, with a 2 s per-key cooldown on
   the "older version" path so stale echoes cannot trigger serve storms. A Want
   for a cell is answered by its writer and, one slot in four, by other
   holders, so eight holders do not all answer at once.
2. **Want** — when at least four wants are due, or the oldest has waited
   6 s. Each want is announced with exponential backoff (1.5 s doubling to
   48 s). A want expires after 60 s; a later Index re-adds it if a holder is
   still in range. Backoff resets only when a *different* holder advertises it.
3. **Index** — after any local change, a sweep of the store in slices, at most
   one sweep per 2 s, plus a full heartbeat sweep every 120 s. A change-triggered
   sweep announces a newly held entry once and re-advertises it only while some
   heard peer has not acknowledged it (at most every third sweep).
4. **Record** — the cell least recently broadcast, until every cell has been
   sent 3 times since it last changed locally, *or* until every peer we have
   heard from has acknowledged holding it (see below).
5. **Droplet / Recipe** — the next droplet of any object still inside its sweep
   budget (4 sweeps of `k + 25 %` droplets), or until the acknowledgement goal is
   met. An object that has a recipe sends Recipe frames (~25 bytes) in its
   spray slots instead; droplets remain the fallback and are served on request.
   Objects a node *received* are held, not sprayed; they are served on request.
6. **Beacon** — at most every 10 s, as the idle fallback, and the only frame a
   29-byte link can carry besides short Index/Want frames. A Beacon whose
   `store_hash` differs from the receiver's own marks the receiver's index as
   dirty, so an Index announcement follows within the 2 s minimum gap: the
   cheapest "we differ" signal in the protocol leads directly to repair.

### Feedback-driven redundancy

Index frames are the acknowledgement channel. A peer's Index that lists key
`k` at a version ≥ ours tells us the peer holds our value (the "one stamp, one
value" rule makes equal version imply equal value), and a tag entry tells us it
holds that object. Each node keeps a table of up to 32 recently heard peers and
a per-cell, per-object bitmask of which of them have acknowledged it; the bits
reset whenever the cell or object changes.

The rule is an early stop, never an early finish: a cell is gossip-due while it
has been sent fewer than 3 times **and** fewer than `ack_goal` peers have
acknowledged it, where `ack_goal` is the number of peers heard from (so before
any Index arrives the behaviour is the original fixed redundancy). Loss makes
acks arrive slowly, so a lossy fleet simply falls back to the cap. A node that
receives a cell straight from a writer it can hear does not re-broadcast it
(the writer is pushing it); it re-arms one pass if the writer goes silent.
`Node::feedback_gossip = false` restores the fixed-redundancy policy
everywhere; `Node::ack_target` sets a fixed quorum instead of "all heard peers".

Measured on the static scenario (8 nodes, 30 % loss, five seeds): overhead
54.9× → 38.6×, convergence unchanged at 8/8 with 100 % final agreement, time to
full sync ~20 s faster.

All periods are wall-clock, so behaviour does not depend on how fast the link
runs. A node whose transports add random jitter per frame (BLE's `advDelay`)
avoids the fixed-phase collision trap; a simulator run without jitter showed
two nodes whose periodic transmissions overlapped *every* time and never heard
each other.

## Recipes

A Recipe frame (kind 5) says that an object can be rebuilt from a prior both
ends hold: `object_tag(8) | recipe_len(1) | recipe(n)`. The recipe names the
prior by the SHA-256 tag of its definition and carries up to 48 bytes of
parameters (for the built-in `SeqPrior`: a seed, a length and a mode). A
receiver that holds the prior expands the recipe, hashes the result, and
accepts it only if the hash equals `object_tag`; a receiver without the prior
asks for the object's droplets exactly as before. The object's identity, the
indirect cell that points at it and every merge rule are unchanged. See
[`RECIPES.md`](RECIPES.md).

## Relay

Only Record, Droplet and Recipe frames carry `RELAY`. A node with `relay_enabled`
re-broadcasts a relayable frame from another origin at most once (direct-mapped
cache of recent frame hashes) with `hop_ttl − 1`. Relaying is **off by
default**: on a single-hop broadcast channel every listener already heard the
origin, so blind relays only add traffic (the simulator measured 8×
amplification). Enable it on range extenders and data mules.

## Security

By default (`Node::auth = None`) there is none: the CRC-16 filters corruption
and SHA-256 tags prove content integrity, but neither proves origin, and an
attacker in range can inject cells, objects, indexes or wants.

With `Node::auth = Some(Auth::new(key_id, key))` the node enters
**authenticated mode**: it applies a frame only if it opens under one of up to
four accepted fleet keys, and it seals everything it sends. Flag bit 5
(`AUTH`) marks a sealed frame, whose trailer is `key_id(4) | mac(16)` before
the CRC; the MAC is HMAC-SHA256 truncated to 128 bits over header, body and
key id. See [`AUTH.md`](AUTH.md) for the threat model and
[`SIGNING.md`](SIGNING.md) for the optional Ed25519 module (a `signing`
feature) intended for a future per-node signature mode.
