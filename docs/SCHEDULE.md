# Scheduled listening

Scheduled listening makes receive duty cycling converge: the fleet shares a
wake schedule, every receiver is awake for the same window, and transmitters
transmit inside that window. The logic lives in `csfl_sync::schedule` (core,
`no_std`, radio-agnostic) and is simulated by `RxSchedule::Scheduled` in
`csfl-sim`. This document explains the design, says what the simulator does
and does not model, and reports what was measured — including the fact that
the static write load does **not** converge below a 25 % receive duty, and
why.

Reproduce everything in this document with:

```bash
cargo run --release -p csfl-cli -- sim scheduled --seed 1          # the headline row
cargo run --release -p csfl-cli -- sim-sweep schedule --seed 1     # every row of the table
cargo run --release -p csfl-cli -- sim-sweep schedule --seed 3 --json
```

## Why

With always-on receivers the eight-node fleet converges 8/8, but an
always-on coded-PHY receiver costs 7.3 % of a 2 Ah cell per day. Duty-cycling
each receiver to 10 % at a random phase cuts that to 0.8 %/day — and only one
node in eight ends up complete, because a transmitter speaks while nine
tenths of its listeners sleep. The receivers must be awake *together*.

## The schedule

Time is cut into **superframes** of `period_ms`. Each has one receive window of
`window_ms`, divided into transmission **slots** of `slot_ms` — the airtime of
one maximum-size frame, so frames in different slots never overlap. On BLE
Coded PHY S=8 a 227-byte frame takes 14 966 µs, so a slot is 15 ms and a
100 ms window holds six of them.

* **Slot 0 is the heartbeat slot.** A heartbeat is a protocol Beacon,
  transmitted at the window start. Its start time *is* the window start, which
  is what receivers anchor on; keeping data out of slot 0 keeps heartbeats
  from colliding with anything but other heartbeats.
* **Slots `1..capacity` carry data** (a one-slot window shares its slot).
  `Schedule::data_slots` is the window's budget in frames.
* A window shorter than a slot still carries one frame, which overruns the
  window by `overrun_ms`.

```rust
use csfl_sync::schedule::Schedule;
use csfl_sync::link::BLE_EXT_ADV_LR;

let s = Schedule::for_link(1_000, 100, &BLE_EXT_ADV_LR); // 100 ms every second
assert_eq!((s.slot_ms, s.capacity(), s.data_slots()), (15, 6, 5));
s.window_start(t);        // fleet time the current superframe began
s.next_window_start(t);   // fleet time the next one begins
s.superframe_index(t);    // t / period
s.in_window(t, guard_ms); // does a transmission at t fall in a window?
```

"Fleet time" is an abstract timeline in which windows start at multiples of
`period_ms`. Nobody has a clock that reads fleet time; each node maps its own
clock onto it.

## Alignment: learning the phase

Physical clocks have arbitrary offsets and drift by tens of parts per
million. A node learns the phase **in its own clock** from the frames it
hears, because fleet members only transmit inside windows:

* Every frame that arrives was *started* inside a window, so its start time
  (arrival time minus airtime) is an upper bound on the window start. A
  frame from anywhere in the window anchors a node **loosely**: the start is
  somewhere in the `window_ms` before it, so the estimate is centred there
  with an uncertainty of `window_ms / 2`.
* A heartbeat was started *at* the window start, so it anchors a node
  **tightly**: uncertainty `3 × granularity_ms` (3 ms in the simulator, for a
  1 ms clock).

`Alignment` keeps the estimated start of one window (the **anchor**), a
window counter, and an uncertainty that grows with time since the anchor at
the assumed drift rate (100 ppm). The **guard** is the uncertainty plus a
2 ms margin for radio start-up and timestamp rounding; the receiver wakes
`guard` before the predicted start and sleeps `guard` after the window (plus
any overrun). Each heartbeat it hears re-anchors it, which both tightens the
estimate and restarts the drift clock. With about one heartbeat per window
fleet-wide and 45 % loss an anchor is a few seconds old, so the drift
allowance is well under a millisecond; after 100 s without one it would be
10 ms.

The estimator is robust to one odd sample. A frame that lands outside the
predicted window — before the start by more than the uncertainty, or after
the window — is counted as an **outlier** and changes nothing. A frame that
agrees with the anchor only refreshes the drift clock. Three outliers in a
row, with nothing consistent in between, lose the lock and the node
re-rendezvouses. A lock is also dropped after 20 silent periods.

```rust
use csfl_sync::schedule::{AlignParams, Alignment, Observed, Sample};

let mut a = Alignment::new(AlignParams::new(s, node_id), now_local);
a.poll(now_local);                       // every tick: scans, lock timeouts
if a.awake(now_local) { /* radio on */ } // window (with guard) or rendezvous
let w = a.window(now_local);             // Some(Window { idx, start, wake, sleep })
match a.observe(Sample::Beacon { origin }, start_local, now_local) {
    Observed::Anchored => {}             // heartbeat became the anchor
    Observed::Confirmed => {}            // agreed with the anchor
    Observed::Outlier => {}              // ignored
    Observed::Heard => {}                // noted during a rendezvous scan
}
a.guard_ms(now_local);                   // wake early / sleep late by this
```

## Rendezvous: finding the fleet

A node with no anchor runs a **provisional schedule** on its own clock
(windows at local multiples of the period) and sends a heartbeat in every
provisional window, so that other searching nodes can hear it. Meanwhile it
**scans**: it listens for one period plus a slot at each end, which covers
every phase exactly once. During a scan it does not anchor on the first thing
it hears; it collects the heartbeat from the lowest node id and the earliest
other frame, and decides when the scan ends:

1. a heartbeat was heard — anchor on the lowest-id one;
2. else a frame agreed with the node's own provisional window — lock on its
   own phase (this node is the one others have followed);
3. else any frame was heard — anchor loosely on the earliest one;
4. else — sleep one period, scan again; the sleep doubles up to 16 periods.

Between scans, anything heard anchors an unaligned node at once.

**Whose phase wins.** Two groups that formed separately are on different
phases and, once locked, only wake for their own windows — nothing would ever
reunite them (with 0 ppm drift their windows never even overlap). Two rules
fix that:

* a locked node remembers the lowest node id whose heartbeat it has anchored
  on, and follows a heartbeat only from an id that is lower *or equal*, even
  when that heartbeat is inconsistent with its current phase. Following the
  lowest id merges groups without a coordinator, and the lowest-id node never
  moves.
* a locked node scans again every 64 periods (about 1.6 % extra receive
  time), so it eventually hears a group it has been missing.

The first design anchored each node on the first frame it heard. That left
the eight-node fleet in factions on eight phases for the whole run: with 0 ppm
drift the receiver was asleep for two thirds of all frames.

## Contention inside a window

Slots and per-window decisions are drawn deterministically from
`(node id, window index, attempt)` through `mix64`, so a node's position is
pseudo-random per window yet reproducible. The fleet does not need to agree
on the window index; a node's counter is relative to its own anchor.

* **Heartbeat**: each locked node draws with probability `1 / fleet_size` per
  window — about one heartbeat per window fleet-wide. Unaligned nodes always
  send one. `sched_heartbeat_every` in `SimConfig` spaces them further apart
  (one per *N* windows); it changes convergence times by a few per cent.
* **Data**: a node may draw several slots per window, `tx_attempts`, so that
  a window with more data slots than the fleet has nodes is still fully used.
  Each attempt draws with probability `transmit_permille`, chosen so the
  expected number of transmitters is `load × data_slots` per window
  (`sched_load_permille`, 1000 ‰ by default). With eight nodes and five data
  slots that is one attempt per node per window at 625 ‰; with 32 data slots
  it is four attempts per node at 1000 ‰.
* A node builds its frame **at its slot**, not before, so anything heard
  earlier in the window has already been applied. A protocol Beacon that the
  scheduler produces at a data slot is held and sent at the next window
  start instead, because receivers anchor on Beacons.

Random slotted access is simple and robust, and wasteful: at the loads that
converge, about a third of transmissions collide. See *Next steps*.

## What the simulator models

`RxSchedule::Scheduled { period_ms, window_ms, drift_ppm }` gives every node a
private clock — a random offset (up to 2²⁴ ms) and a drift drawn uniformly
from ±`drift_ppm` — and the protocol sees only that clock. Writes, HLC
stamps, back-off timers and the scheduler all run on local time. Everything
the node learns about the schedule comes from the arrival times of frames
it receives; the simulator's global time is never visible to it.

Modelled:

* receive energy as **awake time × receive current**, measured per node
  rather than derived, because it depends on what each node learned;
  rendezvous scans and periodic rescans are awake time and are counted;
* a frame is received only if the receiver is awake for its **whole**
  airtime (the unsynchronised modes keep their end-of-frame check so their
  published rows reproduce);
* collisions between overlapping transmissions, with no capture effect;
  frames in adjacent slots touch but do not overlap;
* the link's loss model and airtime budget, unchanged;
* 1 ms clock granularity: a node fires a slot at the first millisecond at
  or after its slot time, so it is never early.

Not modelled:

* **Radio wake-up time.** A real receiver needs hundreds of microseconds to
  a few milliseconds to settle; the 2 ms guard margin stands in for it.
* **Capture effect.** Two overlapping frames destroy each other; a real
  receiver often decodes the stronger one, so the simulator is pessimistic
  about collisions.
* **Timestamp jitter** beyond 1 ms, and clock steps (an RTC resynchronisation
  would look like a phase dispute and is handled by the outlier rules, but
  was not exercised).
* **Membership changes.** All eight nodes start at t = 0, unaligned, and
  none leaves. The rendezvous path for a late arrival is exercised only by
  the cold start.
* **Multi-hop** and relaying; the static scenario is single-hop.

The other receive schedules are unchanged and reproduce
`docs/SIMULATION-RESULTS.md` row for row (`unsynchronised_baseline_is_unchanged`
in `csfl-sim` asserts it).

## Measured results

The static scenario's write load: 8 nodes on BLE Coded PHY S=8, 30 % random
loss plus burst fades, one write every 4 s per node for 300 s (one in four to
a key every node shares), run for 600 s, seed 1. "Converged" means all eight
store hashes are equal at the end; "t_all" is the first instant from which
they stay equal. "awake" is the receive duty actually achieved (the nominal
window plus guard, overrun and rescans). "ok tx/s" counts transmissions per
second that did not collide. These rows are with feedback-driven redundancy
(`Node::feedback_gossip`, the default); the fixed-redundancy rows that
preceded it are in the history below the table.

| rx | period × window | slots/s | ok tx/s | awake | conv | t_all | agreement | battery/day | locks lost |
|---|---|---:|---:|---:|---|---|---:|---:|---:|
| always-on | — | — | 10.6 | 100.0 % | 8/8 | 361 s | 100 % | 7.25 % | 0 |
| 10 % unsynchronised | — | — | 9.5 | 10.0 % | 1/8 | never | 63 % | 0.76 % | 0 |
| scheduled 10 % | 1000 × 100 ms | 6 | 3.7 | 12.5 % | 8/8 | 557 s | 100 % | 0.92 % | 1 |
| scheduled 5 % | 1000 × 50 ms | 3 | 2.2 | 7.6 % | 1/8 | never | 84 % | 0.56 % | 1 |
| scheduled 2 % | 1000 × 20 ms | 1 | 1.5 | 4.7 % | 1/8 | never | 42 % | 0.35 % | 3 |
| scheduled 20 % | 2000 × 400 ms | 26 | 5.8 | 21.9 % | 8/8 | 398 s | 100 % | 1.61 % | 1 |
| scheduled 25 % | 2000 × 500 ms | 33 | 6.6 | 26.8 % | 8/8 | 374 s | 100 % | 1.97 % | 0 |
| scheduled 30 % | 1000 × 300 ms | 20 | 7.4 | 32.1 % | 8/8 | 366 s | 100 % | 2.35 % | 1 |

With clock drift of ±50 ppm the rows change by a few percent (10 %:
525 s, 3 locks lost; 25 %: 412 s, 1 lock lost). Across seeds 2–5 at ±50 ppm
the 10 % row converges on three of four (seed 2 reaches 4 of 8 nodes with
98.6 % value agreement); the 25 % row converges 8/8 on all ten seed × drift
runs.

**Alignment works independently of duty.** At 10 % the receiver is asleep for
12.8 % of the frames offered to it (mostly just after a lost lock), against
more than 80 % for the unsynchronised schedule of the same duty
(`scheduled_listening_keeps_receivers_aligned_at_ten_percent`).

**Scheduled listening pays 8× in energy.** At 10 % duty a node spends 0.92 %
of a 2 Ah cell per day against 7.25 % always-on, and converges where the
unsynchronised schedule of the same duty does not.

### The capacity wall

**Frames needed per second.** The repair loop (Index → Want → served droplets
→ Index …) needs a certain uncollided frame rate per node to finish within
300 s of the last write. With feedback-driven redundancy the demand is about
**4 uncollided frames per second fleet-wide**: 3.7 ok frames/s at 10 %
converges (seed 1), 2.2 at 5 % does not. An always-on fleet capped at one
transmit opportunity per node per second (`tx_interval_ms = 1000`) now
converges in 483 s; under the fixed-redundancy policy it did not converge at
all (`one_frame_per_node_per_second_is_enough`). Before feedback-driven
redundancy the threshold was about 8 ok frames/s and the wall sat at 25 %.

**Frames per second the windows provide.** A slot is 15 ms, so a receive duty
*D* offers `D / 15 ms` slots per second fleet-wide: 6.7 at 10 %, 13 at 20 %,
17 at 25 %. One slot per window carries the heartbeat, random access wastes
about a third of the rest in collisions at the loads that converge, and the
guard plus the periodic rescan add about 2 % of duty.

**The arithmetic.** 4 ok frames/s at 2/3 packing is 6 frames/s × 15 ms = 90 ms
of airtime per second: a floor of about **9 % receive duty for this write load
on this PHY with random access**, which is why 10 % is marginal and 25 % is
the floor the sweep can promise across seeds.

**Long periods hurt.** A 1 s window every 5 s is 20 % duty with 66 slots per
window, and still fails on seed 1 (1/8, 92 %): every repair round trip costs
at least one period, so with 5 s periods the last objects do not finish in
time. Windows of 100–500 ms every 1–2 s are the efficient regime.

**What would move the wall.**

1. **Pack slots without collisions.** Nodes hear every frame's origin, so a
   node can order the ids it knows by a per-window hash and take the slot
   matching its rank. With the same 6 slots/s the 10 % row would deliver up to
   5 ok frames/s instead of 3.7 — comfortably above the demand, and 5 % duty
   would come within reach.
2. **Fewer repair round trips.** A Want is answered with `REDUNDANCY`
   droplets; serving a whole remaining sweep per request at low rates would
   trade airtime for latency where latency is the binding constraint.
3. **Give repair droplets priority over blind Records** when the fleet is
   quiet — the mechanism that starved objects before feedback-driven
   redundancy, now much rarer.

Until one of them lands, **25 % is the floor to promise and 10 % is typical**:
3.7–8× less receive energy than always-on.

### Before feedback-driven redundancy

The first measurement of this design ran under the fixed-redundancy policy
(`Node::feedback_gossip = false`): 85 % of the 12 257 frames transmitted
were Records (17.6 record transmissions per write), the demand was ~8 ok
frames/s, and the wall sat at 25 %. At 10 % the fleet reached 85–89 % value
agreement but 1–2 of 8 nodes. Feedback-driven redundancy cut the Record
traffic by more than half and moved the wall to where it is now. Both results
are reproducible: set `feedback_gossip = false` in `SimConfig`.

### Small windows cost more than they say

A 10 ms window every second is nominally 1 % duty and really 4.2 %: the one
frame it carries overruns it by 5 ms, the 5 ms guard on each side is as large
as the window itself, and the periodic rescan adds 1.6 %. Below about 30 ms
of window the fixed costs dominate, and the window carries a single slot that
heartbeats and data share. Windows of 300–500 ms are the efficient regime on this PHY.

## Next steps

* Collision-free slot packing from the set of heard node ids (the single
  biggest lever: it would make 10 % solid and 5 % reachable).
* Exercise late arrivals and departures, clock steps and multi-hop on the
  scheduled path; the rendezvous and phase-dispute rules were designed for
  them but the static scenario does not test them.
* A leaner heartbeat: a Beacon whose store hash differs triggers an Index
  sweep on every receiver, which is useful anti-entropy but costs frames at
  low rates; `sched_heartbeat_every` measures the trade-off.
* Carry the schedule in the wire format. Today alignment is learned purely
  from arrival times, which works but costs the heartbeat slot; a Beacon
  that states its sender's next window would let a newcomer lock on without
  a scan.
* Validate on hardware: radio wake-up time, crystal drift and the real
  collision behaviour are all modelled optimistically or pessimistically
  here, and only a measurement will say which.
