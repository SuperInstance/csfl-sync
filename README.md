# csfl-sync

**Causal Semantic Fountain & Lattice Sync** — a radio-agnostic state-convergence
engine for fleets of nodes linked by extreme-range, low-bandwidth, lossy radios.

`no_std` · zero dependencies · zero heap allocations · `MIT OR Apache-2.0`

---

## What it does

A fleet of small radios — BLE Coded PHY at a kilometre, LoRa at several — cannot
behave like the internet. Acknowledgements cost more than the data, the channel
is broadcast, packets arrive late, duplicated, or not at all, and nobody can
tell who is in range. `csfl-sync` turns that into a non-problem:

- Each node keeps a **store**: small **cells** (merged by a deterministic,
  order-independent rule) and larger content-addressed **objects**.
- Nodes gossip six kinds of connectionless frames. Any frame may be lost,
  duplicated or reordered; the merge rules and the fountain code make the final
  state independent of all three.
- There is **no handshake, no session, no back-channel**. A node that joins,
  leaves, or drifts in and out of range simply converges when it hears enough.

The same core runs unchanged on a bare-metal nRF52/ESP32, a Linux edge box, or
in the simulator. It carries **no radio driver**: bring your own through a
three-method trait, and describe your link with a profile (how many bytes fit
in a frame, how long a frame takes).

### What the simulator shows

Eight nodes on BLE Coded PHY S=8, 30 % random loss *plus* burst fades, writing
state every four seconds (one write in four goes to a key every node shares, so
the merge rules have to join values from different writers). Writes stop at
300 s. See
[`docs/SIMULATION-RESULTS.md`](docs/SIMULATION-RESULTS.md) for full tables.

| Random loss | Nodes fully converged | State byte-exact | Time after last write |
|---:|---:|---:|---:|
| 0 %  | 8/8 | 100 % | 62 s |
| 30 % | 8/8 | 100 % | 61 s |
| 50 % | 8/8 | 100 % | 66 s |
| 70 % | 8/8 | 100 % | 173 s |
| 90 % | 1/8 | 78 %  | — |

Reproducible across seeds (5 seeds at 30 %: 8/8 every time, 359–366 s).

It also shows where the hard problems are — honestly:

- **Overhead is ~37–41× the information content.** Gossip now stops early once
  every heard peer has acknowledged a cell or object through its Index (down
  from ~55× with fixed redundancy). The rest is serve traffic and index
  sweeps; a leaner "I have" summary is the next win.
- **Receive energy, not bandwidth, is the binding constraint.** An always-on
  coded-PHY receiver costs ~7.3 % of a 2 Ah cell per day. Duty-cycling the
  receiver to 10 % cuts that 8×, but with unsynchronised sleep phases only one
  node in eight ends up complete. With **scheduled listening** (`docs/SCHEDULE.md`)
  the fleet shares a wake schedule learned from frame arrival times, and the
  same 10 % duty converges 8/8 at 0.92 % per day; 25 % is the floor the sweep
  promises across seeds.
- **At the EU 1 % duty cycle, LoRa is very thin.** A node gets ~36 s of airtime
  per hour: about 65 frames at DR3, 18 at DR0. The protocol's anti-entropy
  overhead is a real cost at that scale.

## Quick start

```bash
cargo test --release                 # 250 unit + regression tests, no network needed
cargo run --release -p csfl-cli -- links
cargo run --release -p csfl-cli -- sim static --seed 1
cargo run --release -p csfl-cli -- sim-sweep rx --seed 1
cargo run --release -p csfl-cli -- frames --link lora-eu868-dr3
cargo run --release -p csfl-cli -- hlc now --node 7        # the account's HLC reference stamp
cargo run --release -p csfl-cli -- links                   # includes canfd-500k-2m (CLI builds with `canfd`)

# Encode a file for a real radio, decode it back from the hex frames
cargo run --release -p csfl-cli -- encode photo.jpg --link ble-ext-adv-lr-s8 > frames.hex
cargo run --release -p csfl-cli -- decode < frames.hex > photo.jpg
```

The cross-compilation claim is checked, not asserted:

```bash
rustup target add thumbv7em-none-eabihf riscv32imc-unknown-none-elf
cargo build -p csfl-sync --release --target thumbv7em-none-eabihf   # nRF52840 class
cargo build -p csfl-sync --release --target riscv32imc-unknown-none-elf
```

## Using the library

```rust
use csfl_sync::fountain::DecoderPool;
use csfl_sync::link::BLE_EXT_ADV_LR;
use csfl_sync::node::NodeMedium;
use csfl_sync::store::MergeOp;

let mut node = NodeMedium::new(7, now_ms);
let mut pool = DecoderPool::<64, 1, 192, 4>::new();
let link = BLE_EXT_ADV_LR;

// Local state
node.write(0x1001, MergeOp::Or, &[0b0001], now_ms);                  // a flag cell
node.write(0x2002, MergeOp::Max, &high_water.to_be_bytes(), now_ms); // keep the larger value
node.cells.increment(0x2004, node.id, 1, &mut node.clock, now_ms);   // a grow-only counter: no timestamps
node.write_big(0x3003, &plan_bytes, now_ms);                         // too big for a frame → object
node.write_big_with_recipe(0x5005, &plan, &recipe, now_ms);           // object rebuilt from a shared prior

// Radio loop
let mut rx = [0u8; 260];
if let Some((n, meta)) = radio.poll_rx(&mut rx) {
    let (_, relayed) = node.handle_frame(&rx[..n], meta, &mut pool, &mut relay_buf, now_ms);
    if let Some(r) = relayed { radio.send(&relay_buf[..r]); }
}
let (n, what) = node.next_frame(&mut tx, &link, now_ms);
if n > 0 { radio.send(&tx[..n]); }
```

One `Node` can drive several radios: call `next_frame` with each link's profile
and it adapts block sizes and frame kinds to each budget. That is how a bridge
node joins, say, a BLE fleet to a LoRa backhaul.

See [`examples/two_nodes.rs`](examples/two_nodes.rs) for a complete, runnable
exchange between two nodes.

### Sizing a node

| Preset | Cells | Cell width | Objects | Max object | Typical MCU |
|---|---:|---:|---:|---:|---|
| `NodeSmall`  | 32 | 32 B | 2 | 1 KiB  | nRF52810 (24 KiB RAM) |
| `NodeMedium` | 64 | 64 B | 4 | 4 KiB  | nRF52840 (64 KiB RAM usable) |
| `NodeLarge`  | 128 | 128 B | 8 | 16 KiB | Linux / Jetson class |

A `DecoderPool<K, W, B, N>` costs about `N · K · (B + 8·W)` bytes;
`DecoderPool::<64, 1, 192, 4>` is ~50 KiB and decodes every canonical block size.
`words_for(K)` gives `W`. See [`docs/NRF52.md`](docs/NRF52.md) for a memory budget.

## How it works

```
┌───────────────────────────────────────────────────────────────┐
│ node     protocol engine: apply frames, decide what to send   │
│          want set · serve set · relay dedup · scheduler        │
├───────────────────────────────────────────────────────────────┤
│ store    cells (LWW / Max / Or / Counter) +  objects (SHA-256)│
├───────────────────────────────────────────────────────────────┤
│ fountain systematic LT code, pivoted decoder, decoder pool     │
├───────────────────────────────────────────────────────────────┤
│ wire     Beacon · Record · Droplet · Recipe · Index · Want      │
├───────────────────────────────────────────────────────────────┤
│ link     LinkProfile: SDU budget + airtime (BLE/LoRa/+canfd)  │
│ hal      RadioTransport trait · lock-free SPSC ring            │
│ energy   airtime duty-cycle budget · energy meter              │
├───────────────────────────────────────────────────────────────┤
│ clock    hybrid logical clock (HLC reference + KAT)           │
│ hash     SHA-256 content tags    rng  SplitMix64 / Xoshiro128++ │
└───────────────────────────────────────────────────────────────┘
```

Six frame kinds, one compact header, explicit little-endian, no struct casting:

| Kind | Says | Size |
|---|---|---|
| **Beacon** | "here is a 64-bit hash of my whole store" | 25 B — fits 31-byte legacy BLE advertising |
| **Index** | "I hold these `(key, version)` pairs" | 10 + 16·n |
| **Want** | "I am missing these" | 10 + 8·n |
| **Record** | "here is a cell value" (or a tag pointing at an object) | 26 + len |
| **Droplet** | one fountain-encoded slice of an object | 24 + block |
| **Recipe** | "this object is a function of a prior we both hold; here is the seed" | 20 + n |

Design points that matter:

- **The fountain code is systematic and measured.** The first `k` droplets are
  the raw blocks, so a clean link needs exactly `k`. The robust-Soliton tail is
  computed in fixed-point integer arithmetic, so an encoder on a FPU-less MCU
  and a decoder on a GPU derive bit-identical droplets. Parameters were tuned
  by measurement: **~1.1–1.2 received droplets per block at 50 % loss**.
- **Objects are content-addressed** by SHA-256; a decoder refuses any body
  whose hash does not match the advertised tag. Corruption wastes airtime; it
  never corrupts state.
- **A recipe can replace an object.** When sender and receiver hold the same
  content-addressed prior, a ~25-byte Recipe rebuilds a multi-kilobyte object
  locally; the rebuilt body is still checked against its SHA-256 tag, and a
  node without the prior falls back to droplets. In the simulator this moves
  66 % fewer bytes for objects, and 93 % of objects arrive by recipe
  (`docs/RECIPES.md`).
- **One merge rule per key.** `LastWriterWins`, `Max`, `Or` and `Counter`
  (a grow-only counter that needs no timestamp) each form a join-semilattice:
  commutative, associative, idempotent — exactly what a link that duplicates
  and reorders needs.
- **Records carry the writer's identity, not the sender's.** Re-gossiping under
  the relaying node's id would change a write's identity and make identical
  writes look conflicting.
- **One stamp, one value.** Every node holding version `v` of a key holds the
  same value for it. A node adopts an incoming record's stamp only when its
  resulting value equals that record's; a joined value nobody wrote — `0101 |
  1010` — gets a stamp of its own, above both writers', and is gossipped again.
  Without this, two nodes can show the same `(key, version)` with different
  values, invisible to both Beacon and Index. The store hash binds the full
  content for the same reason, and a Beacon whose hash differs from ours
  triggers an Index announcement.
- **Originators spray, holders serve.** A node that wrote an object sends
  complete sweeps; nodes that receive it hold it and serve it on request. Wants
  expire, back off exponentially, and are batched.
- **Gossip is feedback-driven.** A peer's Index that lists a key at our version
  is an acknowledgement; a cell stops being re-broadcast once every heard peer
  has acknowledged it, and an object's spray stops at the same goal. Loss
  slows the acknowledgements, so a lossy fleet falls back to the fixed cap.
- **Authentication is opt-in.** Set `node.auth` and the node applies only
  frames that open under a fleet key (HMAC-SHA256, 128-bit, key ids for
  rotation) and seals everything it sends. Ed25519 is available behind the
  `signing` feature. See `docs/AUTH.md` and `docs/SIGNING.md`.

Full details: [`docs/PROTOCOL.md`](docs/PROTOCOL.md).

## Choosing a radio

The protocol does not care. Your link profile does. [`docs/RADIO.md`](docs/RADIO.md)
has the table and the arithmetic; the short version:

| Link | App bytes/frame | Block | Full-frame airtime | Raw rate | Duty limit |
|---|---:|---:|---:|---:|---:|
| BLE legacy advertising (1M) | 29 | — | 0.3 ms | 1 Mb/s | none |
| BLE extended advertising (1M) | 227 | 192 | 1.9 ms | 1 Mb/s | none |
| BLE extended advertising, Coded S=8 | 227 | 192 | 15.0 ms | 125 kb/s | none |
| BLE GATT, Coded S=8 (247 MTU) | 244 | 192 | 16.1 ms | 125 kb/s | none |
| LoRa EU868 DR0 (SF12) | 38 | 8 | 1.97 s | 366 b/s | 1 % |
| LoRa EU868 DR3 (SF9) | 102 | 64 | 0.55 s | 2.2 kb/s | 1 % |
| LoRa EU868 DR5 (SF7) | 209 | 128 | 0.33 s | 6.8 kb/s | 1 % |

BLE Coded PHY's advantage is ubiquity (phones, cheap SoCs); LoRa's is range and
receive sensitivity at the cost of a brutal duty-cycle budget. The simulator
runs the same fleet on each so you can decide with numbers.

## What this crate deliberately does not do

- **No authentication by default.** With `node.auth` unset, anyone in range
  can inject cells or objects: the SHA-256 tag proves *integrity*, not
  *origin*. The fleet-key MAC proves "sent by a key holder", which any member
  can satisfy; per-node signatures are designed (`docs/SIGNING.md`) but not yet
  wired into the node.
- **No model weights.** At tens of kilobits per second, the right thing to
  synchronise is discrete state — tiles, receipts, flags, counters, plans — not
  tensors. What the crate does move is a *recipe*: when both ends already hold
  the same frozen prior, the air carries the seed and parameters that rebuild a
  body from it. That only pays when the body really is a function of a shared
  prior; it compresses nothing on its own.
- **No clock synchronisation.** With last-writer-wins, a node whose clock runs
  ahead wins every conflict. That is true of every timestamp-based LWW scheme.
  Where it matters, run NTP/PPS on the fleet or use `Max`/`Or`/`Counter` cells,
  whose values are order-independent.
- **No radio driver, no OS, no allocator.** The `RadioTransport` trait and the
  link profiles are the whole hardware contract.

## Repository layout

```
csfl-sync/        the core crate        no_std, zero deps   (src/*.rs, one module per layer)
csfl-sim/         deterministic fleet simulator (loss, bursts, RX duty cycle, mobility, energy)
csfl-cli/         `csfl` command-line tool  (encode/decode/frames/airtime/links/sim/hlc)
examples/         runnable examples
docs/             PROTOCOL · RADIO · SCHEDULE · RECIPES · PERSISTENCE · NRF52 · AUTH · SIGNING · NOSTD · SIMULATION-RESULTS
examples/         two_nodes (lossy exchange) · persist (snapshot, corrupt, restore)
tools/            gen_vectors.py — regenerates every reference vector the tests assert
                  gen_signing_vectors.py — independent Python reference for SHA-512 / Ed25519
                  gen_results.py — regenerates docs/SIMULATION-RESULTS.md from seeded runs
```

## Status and known limitations

Working and tested: the codec, the wire format, the merge semantics (including
concurrent writes to one key), the scheduler with feedback-driven redundancy,
scheduled listening (alignment, rendezvous and contention, in simulation),
relay suppression, per-frame authentication (opt-in), Ed25519 signing (opt-in
feature, verified against RFC 8032 vectors), the simulator, and
cross-compilation to two embedded targets.

Known limitations, in order of importance:

1. **Scheduled listening is designed and simulated, not measured on hardware.**
   Receivers align from frame arrival times and stay aligned under ±50 ppm
   drift, but the wall between 10 % and 25 % duty is set by collisions in the
   windows; packing slots from heard node ids is the next lever. Radio
   wake-up time and real collision behaviour are not modelled.
2. **Intermittent multi-hop is expensive.** With visiting data mules, wants for
   objects held only by the far cluster dominate traffic. A mule-aware
   prefetch policy (carry what the next cluster lacks) is the fix.
3. **Overhead is still ~37–41×.** Feedback-driven redundancy cut it by 30 %;
   the remainder is serve-on-request traffic and index sweeps. A leaner "I
   have" summary is the next lever.
4. **LoRa needs a leaner profile.** Beacons and index sweeps are a measurable
   cost at a 1 % duty cycle.
5. **Persistence is format-tested, not flash-tested.** Snapshots are validated
   before any mutation and survive every single-bit corruption in tests, but no
   flash driver has written one yet.
6. **Not deployed on hardware yet.** Airtime models follow the Semtech and
   Bluetooth specifications, but no run on a real radio has been done.

## License

`MIT OR Apache-2.0`, at your option. See `LICENSE-MIT` and `LICENSE-APACHE`.
