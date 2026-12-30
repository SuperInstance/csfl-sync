# Recipes: rebuilding an object from a shared prior

A recipe replaces a spray of fountain droplets with **one small frame** when
the sender and the receiver both hold the same frozen **prior** — a planner,
a rule engine, a model, anything deterministic and content-addressed. The
prior is a function; a recipe is its arguments; the object is the result. The
air carries the arguments.

The object's identity does not change. It is still the SHA-256 tag of its
full body, so verification, indirect cells and every merge rule work exactly
as before. A node without the prior hears the recipe, cannot use it, asks for
the object, and is served droplets: today's path, unchanged.

**This only pays when the body really is a function of a shared prior.** A
body that is not — a sensor reading, a photograph, a signature — has no
recipe shorter than itself. There is no compression here: the bytes a recipe
saves are the bytes both ends can compute on their own. If your objects are
not like that, do not use recipes.

The reference implementation is `csfl-sync/src/recipe.rs` (priors, recipes,
the built-in prior) and the Recipe paths of `node.rs` and `wire.rs`. Every
claim about sizes and behaviour below is checked by their tests.

## The contract for a prior

```rust
pub trait Prior {
    /// Tag of this prior's definition bytes: `Tag::of(definition)`.
    fn tag(&self) -> Tag;
    /// Rebuild the body that `recipe` (a `kind | params` slice) describes
    /// into `out`. Returns the body length.
    fn expand(&self, recipe: &[u8], out: &mut [u8]) -> Result<usize, RecipeError>;
}
```

Three rules make the scheme safe:

1. **Deterministic.** `expand` is a pure function of `(prior, recipe)`: no
   clock, no randomness, no floating point, no platform-dependent arithmetic.
   Integer operations only, so an nRF52 and a 64-bit host rebuild bit-identical
   bodies. (`csfl_sync::rng::SplitMix64` is provided for exactly this: it is
   the crate's own wire-stable generator.)
2. **Content-addressed.** `tag()` is the SHA-256 tag of the prior's
   *definition bytes* — whatever document the implementor vows describes the
   function exactly. Change the function, change the definition, and the tag
   changes with it. A receiver that holds a different prior under the same
   tag rebuilds a different body; the body hash then fails and the recipe is
   rejected. A prior mismatch can never corrupt state; it wastes one small
   frame.
3. **Verified by the body hash.** The receiver stores the object only if the
   rebuilt body has the length the frame advertised *and* a SHA-256 equal to
   the frame's tag. A recipe is a claim, not a proof.

A prior is code plus frozen constants, so it lives in a `static` and a node
holds a `PriorTable<4>` of `&'static dyn Prior` references (72 bytes on a
32-bit target). Register the fleet's priors once at start-up:

```rust
use csfl_sync::recipe::{PriorTable, SeqPrior};

static SEQ: SeqPrior = SeqPrior;
let mut node = NodeMedium::new(7, now_ms);
assert!(node.priors.register(&SEQ));          // first registration of a tag wins
```

A node with no priors (the default) behaves exactly as before: it receives
recipes like any node without the prior and never sends one.

## The wire format

A **Recipe** frame is frame kind 5. It is relayable like a Droplet (`RELAY`
flag, `hop_ttl`) and is sealed like every other frame in authenticated mode.

```text
offset  size  field
0       7     header        kind = 5, flags = RELAY, hop_ttl = TTL_DEFAULT
7       8     tag           object content tag: SHA-256(body)[0..8], little-endian
15      2     obj_len       body length in bytes (1..=65535)
17      1     recipe_len    bytes of recipe that follow (1..=57)
18      n     recipe        prior_tag(8) | kind(1) | params(n-9)
18+n    2     crc16         CRC-16/CCITT-FALSE over all preceding bytes
```

Total length `20 + recipe_len`, so 20 to 77 bytes; 40 to 97 sealed. The
recipe a frame carries is itself:

```text
offset  size  field
0       8     prior_tag     Tag::of(prior definition), little-endian
8       1     kind          recipe kind; 0 is invalid
9       n-9   params        at most 48 bytes
```

The receiver looks `prior_tag` up in its table and hands `kind | params` to
the prior it finds; a prior never sees the tag, because the table has already
used it to pick the prior. `recipe::split` separates the three parts and
`recipe::build` assembles them; both check every bound.

Parsing rejects, as `FrameError::Truncated`, a frame whose `recipe_len` is 0
or over 57, whose `obj_len` is 0 (objects are never empty), or whose body is
not exactly `recipe_len` bytes long. So a future version with longer recipes
is dropped by this one, not misparsed — the same forward-compatibility rule
the reserved flag bits follow. `wire::recipe_capacity(app_bytes)` and
`wire::sealed_recipe_capacity(app_bytes)` say how much recipe fits a link.

| Link | App bytes | Recipe bytes that fit | SeqPrior recipe (23 B) |
|---|---:|---:|:---:|
| BLE legacy advertising | 29 | 9 | no (sealed: nothing) |
| LoRa EU868 DR0 | 38 | 18 | no |
| LoRa EU868 DR3 | 102 | 82 (62 sealed) | yes |
| BLE ext. adv., Coded S=8 | 227 | 207 (187 sealed) | yes |

A recipe that does not fit a link is simply not sent on it: the object falls
back to droplets there, and keeps its recipe for wider links.

### Airtime

| Frame | BLE Coded S=8 | LoRa EU868 DR3 |
|---|---:|---:|
| Recipe (SeqPrior, 43 B) | 3.2 ms | 0.29 s |
| Droplet, 192-byte block (216 B) | 14.3 ms | — |
| Droplet, 64-byte block on DR3 (88 B) | — | 0.49 s |

## The built-in prior: `SeqPrior`

`SeqPrior` demonstrates the mechanism honestly. Its bodies are a pure
function of fourteen parameter bytes:

```text
seed:u64le  len:u32le  mode:u8  stride:u8
```

The generator is `SplitMix64(seed)`, drawn in the order listed; `len` must be
in `1..=65535`.

| mode | name    | body                                                                       | `stride`            |
|-----:|---------|----------------------------------------------------------------------------|---------------------|
| 0    | STREAM  | the little-endian bytes of successive `next_u64()` outputs, cut at `len`   | must be 0           |
| 1    | MODULO  | `len` values, each `next_below(stride)`                                      | the base, `2..=255` |
| 2    | RUNS    | runs of `symbol = next_below(stride)`, each `1 + next_below(32)` long, cut at `len` | the alphabet size, `2..=255` |

The three modes make bodies that look different — raw bytes, small values,
runs — but they are all pseudo-random. **The only reason a 4 KiB body costs
23 bytes on the air is that both ends can run the same function.** A real
prior is the same contract with a function that produces bodies an
application actually wants: a planner that turns `(seed, count)` into
waypoints, a rule engine that turns `(rule id, epoch)` into a schedule. The
saving comes from the shared function, never from the data being
compressible.

`SeqPrior::DEFINITION` is the specification above as a byte string, and
`SeqPrior::TAG` is its SHA-256 tag, `e0134f0a90e94300`. The tag is pinned by
a test against the definition and the expansion is pinned against reference
vectors computed independently in Python, so the function and its address
cannot drift apart. A change to either is a new prior with a new tag — and
old nodes, finding no prior with that tag, simply ask for droplets.

## How a node uses recipes

**Writing.** `Node::put_object_with_recipe(body, recipe)` stores the body and
attaches the recipe to that object slot; `write_big_with_recipe` also points a
cell at it, as `write_big` does. A node only ever sends a recipe it can expand
itself: the call fails — storing nothing — unless the prior the recipe names
is registered and expands the recipe to exactly `body`. A node without the
prior therefore cannot write a recipe object, and writes a plain one instead.
The recipe lives in the node (`RecipeSlot`, 80 bytes per object slot), not in
the store: it is transmission state, not content. A node holds at most one
recipe per object slot.

**Sending.** While an object with a recipe is inside its spray budget — fewer
than `MAX_SWEEPS` (4) sweeps and not yet held by enough heard peers — the
scheduler sends a Recipe frame instead of a droplet. One Recipe frame is one
sweep, so the whole spray costs at most four frames; a sweep is not due until
`RECIPE_GAP_MS` (2 s) after the previous one. The pause lets an Index
acknowledgement stop the spray early and spreads the copies past a burst
fade. A Recipe frame on a link that cannot carry it, or an object whose
recipe has been retired, goes out as droplets, as before. Objects a node
merely *received* are held, not sprayed, and are served on request.

**Receiving.** A Recipe frame for an object the node already holds is
ignored. Otherwise:

- the prior is registered: the node rebuilds the body with it and stores the
  object only if the result has the advertised length and SHA-256
  (`Effect::ObjectReady`). It then holds the object (`sweeps = MAX_SWEEPS`),
  keeps the verified recipe, and advertises the tag in its next Index.
- the prior is not registered: the object is added to the want set
  (`Effect::WantAdded`, then `Ignore::NoPrior`); droplets follow.
- the rebuild fails or does not hash to the tag: nothing is stored,
  `stats.recipes_rejected` is counted, and the object is added to the want set
  (`Ignore::RecipeRejected`).

Record and Recipe arrive in either order, exactly like Record and Droplet;
the want set carries the missing half whichever comes last.

**Asking.** A Want for an object is answered with droplets as before — *unless*
the object's recipe is still being sprayed, by this node or (for
`RECIPE_GRACE_MS`, 8 s, after this node rebuilt the object from one) by
whoever sent it. A peer that merely missed the first copy asks as soon as it
hears an Index listing the object, before the next copy can arrive; serving
droplets at once would cost a droplet sweep from every holder that hears the
ask, for every object, for most peers. Leaving the ask to the paced spray
costs a few dozen bytes instead. Once the spray is over — its budget spent, or
stopped because every heard peer acknowledged — a Want retires the recipe and
the object travels by droplets exactly as before, served by about half the
holders per ask.

**Relay and authentication** need nothing special: a relay copies a Recipe
frame like a Droplet (`hop_ttl − 1`), and authenticated mode seals it with the
fleet key like every other frame.

## What the simulator measures

Eight nodes on BLE Coded PHY S=8, 30 % random loss plus burst fades, writing
every four seconds for 300 s, with each node writing one object of 300–900
bytes. The `recipes` scenario makes every object a `SeqPrior` body written
with a recipe, on a fleet that holds the prior everywhere; the `static`
scenario is the same load with droplets. The default `recipe_share_permille`
of 0 is today's workload bit for bit (pinned by a test). Compare per object
byte written: the two runs draw their losses from different random states
once their frames differ, so object sizes come out a few per cent apart.

`csfl sim-sweep recipes --seed N` runs shares 0, 25, 50 and 100 %.

| seed | objects written (droplets / recipes) | object bytes on air, droplets | object bytes on air, recipes | per object byte | object frames | arrivals by recipe |
|---:|---:|---:|---:|:---:|:---:|---:|
| 1 | 5 248 / 4 654 | 80 352 | 27 296 | 15.3× → 5.9× | 372 → 152 | 51/56 |
| 2 | 4 785 / 4 170 | 71 064 | 7 856 | 14.9× → 1.9× | 329 → 62 | 54/56 |
| 3 | 4 038 / 4 498 | 62 208 | 20 600 | 15.4× → 4.6× | 288 → 121 | 51/56 |
| 4 | 5 751 / 5 319 | 102 168 | 21 680 | 17.8× → 4.1× | 473 → 126 | 52/56 |
| 5 | 3 964 / 4 742 | 71 928 | 22 760 | 18.1× → 4.8× | 333 → 131 | 52/56 |

- **Convergence is unchanged**: 8/8 nodes with byte-exact agreement on every
  seed, fully in sync at 359–366 s after the start in both kinds of run
  (writes stop at 300 s).
- **Object traffic falls by about three quarters**: 16.3× to 4.2× per object
  byte on average, and about a third of the frames. Total bytes on air fall by
  11 %, the rest being the Index, Want and Record traffic the protocol always
  runs.
- **93 % of objects arrive from one 43-byte frame.** The rest miss every
  copy. All eight nodes write their object within seconds of each other, the
  channel is saturated, and a collision destroys a frame for every receiver
  at once, so a peer that misses one copy often misses the next; the trace of
  seed 1 shows copies that reached nobody. Those peers are served droplets,
  and the fallback — a sweep from about half the holders — is nearly all of
  the remaining object bytes. The 32 recipe frames are 1 376 bytes of the
  18 656.
- **The spray usually runs to its cap.** On a store this size an Index
  acknowledgement takes seconds to come back, about as long as the four
  paced copies, so feedback rarely stops the spray early. On a quieter store
  it would, and the cap is four frames either way.

A fleet where two of eight nodes do **not** hold the prior (`nodes_without_prior = 2`, seed 1) still converges 8/8 with exact agreement. The two nodes
decline every recipe and decode their 14 arrivals from droplets; every holder
decodes the two objects those nodes write from droplets too, since a node
without the prior cannot attach a recipe; 23 of the remaining 30 arrivals
were rebuilt from recipes.

## Cost on the node

| | bytes |
|---|---:|
| `RecipeSlot` per object slot (`tag`, `Recipe` of 58 B, `sent`, `last_ms`) | 80 |
| `PriorTable<4>` (`Tag` + `&'static dyn Prior` each, 32-bit) | 72 |
| `NodeSmall` (2 slots) | +232 |
| `NodeMedium` (4 slots) | **+392** (29 832 in total) |
| `NodeLarge` (8 slots) | +712 |

Rebuilding uses the node's existing `OBJ_LEN` body buffer; no frame exceeds
77 bytes and no stack array was added. The counters `recipes_expanded`,
`recipes_rejected` and `recipes_no_prior` in `NodeStats` say how the scheme is
doing on a node.

## What it does not do

- **It does not compress.** Nothing is inferred about the data; a recipe is
  only shorter than its body because both ends already hold the function that
  produces the body.
- **It does not carry arbitrary data.** There is no fallback encoding of a
  body into recipe bytes. A body that the prior cannot produce from its
  parameters has no recipe.
- **It does not negotiate priors.** A node never learns what another node
  holds. It tries, and a miss costs one frame and a Want.
- **It does not stop a node without the prior from hearing recipes.** Such a
  node receives every copy of every spray and declines it (`recipes_no_prior`
  counts them): 43 bytes each, at most four per object per sender.
- **It does not change the droplet fallback.** A peer that needs droplets gets
  today's answer, including the sweep from about half the holders, and on a
  lossy, busy channel that answer dominates the object bytes that remain.
- **It does not protect against a forged recipe.** In unauthenticated mode
  anyone may send a Recipe frame; the body hash means the worst it can do is
  make a receiver expand a body, hash it, and ask for the real one. In
  authenticated mode the frame is rejected unless sealed under the fleet key.
- **It has not been run on hardware.** Expansion is a few hundred integer
  operations per KiB and one SHA-256 over the body; the SHA-256 already runs
  today on every rebuilt object.

## Related documents

- `docs/PROTOCOL.md` — the frame table, the flags text ("Only Records and
  Droplets are relayable"), the capacities table and the scheduler list
  predate the Recipe frame and should be updated alongside this document.
- `README.md` — "Five frame kinds" and the wire layer of the stack diagram.
- `docs/AUTH.md` — the threat table of forged frames has no Recipe row.
