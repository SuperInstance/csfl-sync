//! The simulation world: nodes, channel, mobility, timing and accounting.

use crate::report::{EnergySummary, Report};
use csfl_sync::energy::{AirtimeBudget, EnergyMeter};
use csfl_sync::fountain::{DecoderPool, Encoder};
use csfl_sync::wire;
use csfl_sync::hal::RxMeta;
use csfl_sync::link::LinkProfile;
use csfl_sync::node::{Effect, Node, PutRecipeError, Sent};
use csfl_sync::recipe::{Prior, SeqPrior};
use csfl_sync::rng::SplitMix64;
use csfl_sync::schedule::{AlignParams, AlignState, Alignment, Sample, Schedule, DRAW_HEARTBEAT, DRAW_TX, MAX_TX_ATTEMPTS};
use csfl_sync::store::MergeOp;

/// First key of the shared-key range (see [`SimConfig::shared_keys`]).
pub const SHARED_KEY_BASE: u64 = 0x5000;

/// The fleet's shared prior for the recipe workload.
static SEQ: SeqPrior = SeqPrior;

/// Node preset used by the simulator.
pub type SimNode = Node<64, 32, 8, 1024, 16>;
/// The reference keeps everything ever written (no eviction).
pub type RefNode = Node<256, 32, 128, 1024, 16>;
/// Decoder pool preset used by the simulator.
pub type SimPool = DecoderPool<16, 1, 192, 4>;

/// Burst (Gilbert–Elliot) fading parameters, per-mille transition rates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Burst {
    /// Per-mille chance per frame of the link entering a fade.
    pub enter_permille: u32,
    /// Per-mille chance per frame of leaving a fade.
    pub exit_permille: u32,
    /// Loss while faded, per-mille.
    pub faded_loss_permille: u32,
}

/// Loss model.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LossModel {
    /// Independent per-frame loss, per-mille.
    pub random_permille: u32,
    /// Optional burst fading on top.
    pub burst: Option<Burst>,
}

/// Receiver sleep schedule.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RxSchedule {
    /// Radio listens all the time.
    AlwaysOn,
    /// Awake for `on_ms` every `period_ms`, at a per-node random phase.
    DutyCycle { on_ms: u64, period_ms: u64 },
    /// Scheduled listening: the fleet shares superframes of `period_ms` with
    /// one receive window of `window_ms`. Each node has a private clock with
    /// a random offset and a drift drawn uniformly from
    /// ±`drift_ppm`, learns the schedule's phase from the frames it hears
    /// (see [`csfl_sync::schedule`]) and transmits only inside windows.
    Scheduled { period_ms: u64, window_ms: u64, drift_ppm: u32 },
}

impl RxSchedule {
    /// The superframe grid of a scheduled run.
    pub fn schedule(&self, link: &LinkProfile) -> Option<Schedule> {
        match self {
            RxSchedule::Scheduled { period_ms, window_ms, .. } => Some(Schedule::for_link(*period_ms, *window_ms, link)),
            _ => None,
        }
    }
}

/// A node's private clock: `local = offset + t × (1 + ppm)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalClock {
    offset_ms: u64,
    ppm: i64,
}

impl LocalClock {
    /// A clock reading `offset_ms` at simulated time 0 and running `ppm`
    /// parts per million fast (negative: slow).
    pub const fn new(offset_ms: u64, ppm: i64) -> Self {
        Self { offset_ms, ppm }
    }

    /// Local reading at simulated time `t`.
    pub fn local(&self, t: u64) -> u64 {
        (self.offset_ms as i64 + (t as i64 * (1_000_000 + self.ppm)) / 1_000_000) as u64
    }
}

/// What fires at a node's slot in a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fire {
    Heartbeat,
    /// Data attempt index.
    Data(usize),
}

/// What a scheduled node will transmit in one window, in local time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TxPlan {
    idx: u64,
    /// Heartbeat at the window start (slot 0), if drawn.
    hb_at: Option<u64>,
    /// Data frames at drawn slots (one entry per attempt), if drawn.
    data_at: [Option<u64>; MAX_TX_ATTEMPTS as usize],
}

/// Nodes move along a corridor; only nodes within `range_m` hear each other.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Mobility {
    pub corridor_m: f32,
    pub range_m: f32,
    pub speed_mps: f32,
    /// Number of nodes that move (the rest are pinned in two clusters).
    pub mules: usize,
}

/// Everything that configures a run.
#[derive(Debug, Clone, PartialEq)]
pub struct SimConfig {
    pub seed: u64,
    pub nodes: usize,
    pub link: LinkProfile,
    pub loss: LossModel,
    pub rx: RxSchedule,
    pub rx_label: String,
    pub mobility: Option<Mobility>,
    pub duration_ms: u64,
    /// How often each node tries to emit one frame.
    pub tx_interval_ms: u64,
    /// Regulatory airtime limit (per-mille); 0 = none.
    pub duty_cycle_permille: u16,
    /// Every node writes something this often (0 = no writes).
    pub write_every_ms: u64,
    /// Every `big_every_ms` the write is an object instead of a cell (0 = never).
    pub big_every_ms: u64,
    /// Periodic `Node::refresh` interval.
    pub refresh_ms: u64,
    /// Battery used for extrapolation, mAh.
    pub battery_mah: u32,
    /// Distinct cell keys each node writes to.
    pub keys_per_node: u32,
    /// Keys that *every* node writes to (one write in four goes to one of
    /// them). Concurrent writes to a shared key force the merge rules to join
    /// values from different writers, which is where the restamp logic lives.
    pub shared_keys: u32,
    /// Enable blind relaying on every node.
    pub relay: bool,
    /// Stop gossip early once heard peers acknowledge a cell or object
    /// through their Index (`Node::feedback_gossip`). `false` is the original
    /// fixed-redundancy policy.
    pub feedback_gossip: bool,
    /// Stop writing new state after this time (so convergence can be measured).
    pub write_until_ms: u64,
    /// Debug: log every effect on droplets of this tag.
    pub trace_tag: Option<u64>,
    /// Random delay added to each transmit slot (BLE's `advDelay` is 0–10 ms).
    /// Without it two nodes whose fixed phases overlap never hear each other.
    pub tx_jitter_ms: u32,
    /// Scheduled mode only: target fraction (per-mille) of a window's data
    /// slots that the fleet's transmitters are expected to fill.
    pub sched_load_permille: u32,
    /// Scheduled mode only: one heartbeat per this many windows fleet-wide
    /// (1 = about one per window).
    pub sched_heartbeat_every: u32,
    /// Per-mille of the `big_every_ms` objects whose body is a function of
    /// the fleet's shared [`SeqPrior`], written with a recipe so they travel
    /// as one Recipe frame instead of droplets. `0` (the default) is today's
    /// workload, bit for bit; `1000` makes every object a recipe object.
    pub recipe_share_permille: u16,
    /// The first this many nodes do *not* register the fleet's prior, so they
    /// hear recipes they cannot use and must fall back to droplets. `0` (the
    /// default) is a fleet that holds the prior everywhere.
    pub nodes_without_prior: usize,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            seed: 1,
            nodes: 8,
            link: csfl_sync::link::BLE_EXT_ADV_LR,
            loss: LossModel {
                random_permille: 300,
                burst: Some(Burst { enter_permille: 30, exit_permille: 150, faded_loss_permille: 950 }),
            },
            rx: RxSchedule::AlwaysOn,
            rx_label: "always-on".into(),
            mobility: None,
            duration_ms: 600_000,
            tx_interval_ms: 250,
            duty_cycle_permille: 0,
            write_every_ms: 4_000,
            big_every_ms: 150_000,
            refresh_ms: 120_000,
            battery_mah: 2000,
            keys_per_node: 4,
            shared_keys: 3,
            relay: false,
            feedback_gossip: true,
            write_until_ms: 300_000,
            trace_tag: None,
            tx_jitter_ms: 20,
            sched_load_permille: 1_000,
            sched_heartbeat_every: 1,
            recipe_share_permille: 0,
            nodes_without_prior: 0,
        }
    }
}

struct SimNodeState {
    pub node: SimNode,
    pool: SimPool,
    pos_m: f32,
    dir: f32,
    moving: bool,
    tx_phase_ms: u64,
    /// Next slot at which this node attempts a frame.
    next_tx_ms: u64,
    rx_phase_ms: u64,
    budget: AirtimeBudget,
    energy: EnergyMeter,
    /// Active transmission: (start_ms, end_ms, collided).
    tx: Option<(u64, u64, bool)>,
    /// Frames this node decided to relay, sent at its next transmit slot.
    relay_queue: std::vec::Vec<std::vec::Vec<u8>>,
    faded: std::vec::Vec<bool>,
    writes: u64,
    last_write_ms: u64,
    write_count: u32,
    /// Scheduled mode: private clock, learned schedule phase, and the plan
    /// for the current window.
    clock: LocalClock,
    align: Alignment,
    plan: Option<TxPlan>,
    /// A protocol Beacon produced at a data slot; it is sent at the start of
    /// the next window instead, because receivers anchor on Beacons.
    pending_beacon: Option<std::vec::Vec<u8>>,
    /// Milliseconds the receiver was awake (measured, not derived).
    awake_ms: u64,
}

struct InFlight {
    start_ms: u64,
    deliver_ms: u64,
    from: usize,
    frame: std::vec::Vec<u8>,
}

/// The simulated world.
pub struct World {
    cfg: SimConfig,
    nodes: std::vec::Vec<SimNodeState>,
    inflight: std::vec::Vec<InFlight>,
    rng: SplitMix64,
    /// A stream of its own for recipe parameters, so a recipe object
    /// consumes exactly one length draw from the main stream, like a droplet
    /// object, and nothing else (see `local_writes`).
    body_rng: SplitMix64,
    now_ms: u64,
    /// Reference node: sees every local write, never loses anything.
    reference: RefNode,
    ref_pool: SimPool,
    writes: u64,
    useful_bytes: u64,
    /// Bytes of the big writes (the objects).
    object_bytes: u64,
    t_all_converged_ms: Option<u64>,
    sync_samples: u64,
    sync_hits: u64,
    agreement_sum: f32,
    agreement_samples: u64,
    lost_random: u64,
    lost_sleep: u64,
    lost_collision: u64,
    lost_too_long: u64,
    frames_rx_ok: u64,
    /// Received frames that changed state or triggered repair (not `Ignored`).
    frames_rx_effective: u64,
    frames_tx: u64,
    bytes_tx: u64,
    relays: u64,
    /// Frames and bytes on air per frame kind (indexed by `Kind as usize`).
    tx_by_kind: [u64; 6],
    bytes_by_kind: [u64; 6],
    /// Superframe grid of a scheduled run.
    schedule: Option<Schedule>,
}

impl World {
    pub fn new(cfg: SimConfig) -> Self {
        let mut rng = SplitMix64::new(cfg.seed);
        let schedule = cfg.rx.schedule(&cfg.link);
        let mut nodes = std::vec::Vec::with_capacity(cfg.nodes);
        for i in 0..cfg.nodes {
            let (pos, moving) = match cfg.mobility {
                Some(m) if i < m.mules => (rng.next_below(m.corridor_m as u32) as f32, true),
                Some(m) => {
                    // Pin the rest into two clusters at opposite ends.
                    let cluster = i % 2;
                    let base = if cluster == 0 { 0.0 } else { m.corridor_m };
                    let offset = (rng.next_below(200) as f32) * if cluster == 0 { 1.0 } else { -1.0 };
                    (base + offset, false)
                }
                None => (0.0, false),
            };
            let duty = if cfg.duty_cycle_permille > 0 { cfg.duty_cycle_permille as u32 } else { 0 };
            // Private clock for scheduled mode: arbitrary offset, drift drawn
            // uniformly from ±drift_ppm. Drawn only in scheduled mode so the
            // other modes reproduce run for run.
            let (clock, align) = match (schedule, cfg.rx) {
                (Some(s), RxSchedule::Scheduled { drift_ppm, .. }) => {
                    let span = 2 * drift_ppm + 1;
                    let clock = LocalClock::new(rng.next_below(1 << 24) as u64, rng.next_below(span) as i64 - drift_ppm as i64);
                    let align = Alignment::new(AlignParams::new(s, i as u32 + 1), clock.local(0));
                    (clock, align)
                }
                _ => (LocalClock::new(0, 0), Alignment::new(AlignParams::new(Schedule::new(1_000, 100, 15), i as u32 + 1), 0)),
            };
            nodes.push(SimNodeState {
                node: {
                    let mut n = Node::new(i as u32 + 1, 0);
                    // Only nodes that move between clusters relay.
                    n.relay_enabled = cfg.relay && moving;
                    n.feedback_gossip = cfg.feedback_gossip;
                    // The fleet's prior, everywhere but on the nodes the run
                    // deliberately leaves without it. At recipe share 0 no
                    // Recipe frame is ever built, so this changes nothing.
                    if i >= cfg.nodes_without_prior {
                        assert!(n.priors.register(&SEQ));
                    }
                    n
                },
                pool: SimPool::new(),
                pos_m: pos,
                dir: if rng.next_below(2) == 0 { 1.0 } else { -1.0 },
                moving,
                tx_phase_ms: rng.next_below(cfg.tx_interval_ms.max(1) as u32) as u64,
                next_tx_ms: 0,
                rx_phase_ms: match cfg.rx {
                    RxSchedule::DutyCycle { period_ms, .. } => rng.next_below(period_ms as u32) as u64,
                    RxSchedule::AlwaysOn | RxSchedule::Scheduled { .. } => 0,
                },
                budget: AirtimeBudget::new(3_600_000, duty),
                energy: EnergyMeter::new(),
                tx: None,
                relay_queue: std::vec::Vec::new(),
                faded: std::vec![false; cfg.nodes * cfg.nodes],
                writes: 0,
                last_write_ms: rng.next_below(cfg.write_every_ms.max(1) as u32) as u64,
                write_count: 0,
                clock,
                align,
                plan: None,
                pending_beacon: None,
                awake_ms: 0,
            });
        }
        let body_rng = SplitMix64::new(cfg.seed ^ 0x5EED_B0D1_E5A5_7E19);
        Self {
            cfg,
            nodes,
            inflight: std::vec::Vec::new(),
            rng,
            body_rng,
            now_ms: 0,
            reference: {
                let mut r = Node::new(0xFFFF_FFFF, 0);
                // The reference holds the prior so it can be fed the same
                // Recipe frames the peers are.
                assert!(r.priors.register(&SEQ));
                r
            },
            ref_pool: SimPool::new(),
            writes: 0,
            useful_bytes: 0,
            object_bytes: 0,
            t_all_converged_ms: None,
            sync_samples: 0,
            sync_hits: 0,
            agreement_sum: 0.0,
            agreement_samples: 0,
            lost_random: 0,
            lost_sleep: 0,
            lost_collision: 0,
            lost_too_long: 0,
            frames_rx_ok: 0,
            frames_rx_effective: 0,
            frames_tx: 0,
            bytes_tx: 0,
            relays: 0,
            tx_by_kind: [0; 6],
            bytes_by_kind: [0; 6],
            schedule,
        }
    }

    fn in_range(&self, a: usize, b: usize) -> bool {
        match self.cfg.mobility {
            None => true,
            Some(m) => (self.nodes[a].pos_m - self.nodes[b].pos_m).abs() <= m.range_m,
        }
    }

    fn awake(&self, i: usize, t: u64) -> bool {
        match self.cfg.rx {
            RxSchedule::AlwaysOn => true,
            RxSchedule::DutyCycle { on_ms, period_ms } => (t + self.nodes[i].rx_phase_ms) % period_ms < on_ms,
            RxSchedule::Scheduled { .. } => self.nodes[i].align.awake(self.nodes[i].clock.local(t)),
        }
    }

    /// Scheduled mode: accumulate receive time per node, measured rather than
    /// derived, because it depends on what each node learned.
    fn account_awake(&mut self, t: u64) {
        if self.schedule.is_none() {
            return;
        }
        for i in 0..self.nodes.len() {
            if self.awake(i, t) {
                self.nodes[i].awake_ms += 1;
            }
        }
    }

    /// Run to `duration_ms`.
    pub fn run(&mut self) {
        let end = self.cfg.duration_ms;
        let step = 1u64;
        while self.now_ms < end {
            self.step();
            self.now_ms += step;
        }
        self.finish_energy();
    }

    /// Advance the simulation by one millisecond (without closing the energy
    /// books), for harnesses that inspect the world as it runs.
    pub fn tick(&mut self) {
        self.step();
        self.now_ms += 1;
    }

    /// Simulated time reached so far, milliseconds.
    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }

    /// Keys and tags all nodes together are still asking for.
    pub fn total_wants(&self) -> usize {
        self.nodes.iter().map(|n| n.node.want_len()).sum()
    }

    fn step(&mut self) {
        let t = self.now_ms;
        self.move_nodes(t);
        self.account_awake(t);
        self.local_writes(t);
        self.transmit(t);
        self.deliver(t);
        if t % 1_000 == 0 {
            self.sample_convergence();
        }
        if self.cfg.refresh_ms > 0 && t % self.cfg.refresh_ms == 0 {
            for n in &mut self.nodes {
                n.node.refresh();
            }
        }
    }

    fn move_nodes(&mut self, _t: u64) {
        let Some(m) = self.cfg.mobility else { return };
        for n in &mut self.nodes {
            if !n.moving {
                continue;
            }
            n.pos_m += n.dir * m.speed_mps / 1000.0;
            if n.pos_m > m.corridor_m {
                n.pos_m = m.corridor_m;
                n.dir = -1.0;
            } else if n.pos_m < 0.0 {
                n.pos_m = 0.0;
                n.dir = 1.0;
            }
        }
    }

    fn local_writes(&mut self, t: u64) {
        if self.cfg.write_every_ms == 0 || t >= self.cfg.write_until_ms {
            return;
        }
        for i in 0..self.nodes.len() {
            let due = t.saturating_sub(self.nodes[i].last_write_ms) >= self.cfg.write_every_ms;
            if !due {
                continue;
            }
            let big_every = (self.cfg.big_every_ms / self.cfg.write_every_ms).max(1);
            let big = self.cfg.big_every_ms > 0 && {
                let n = &self.nodes[i];
                n.write_count > 0 && (n.write_count as u64) % big_every == 0
            };
            self.nodes[i].last_write_ms = t;
            self.nodes[i].write_count += 1;
            // One write in four lands on a key every node shares; the rest are
            // private to this node. Shared keys are what make nodes join
            // values they did not write.
            let n = &self.nodes[i];
            let key = if self.cfg.shared_keys > 0 && n.write_count % 4 == 0 {
                SHARED_KEY_BASE + ((n.write_count / 4) % self.cfg.shared_keys) as u64
            } else {
                (i as u64) * 100 + (n.write_count % self.cfg.keys_per_node) as u64
            };
            // One merge rule per key (a semilattice needs a single join).
            let op = match key % 3 {
                0 => MergeOp::LastWriterWins,
                1 => MergeOp::Or,
                _ => MergeOp::Max,
            };
            let mut frame = [0u8; 260];
            let mut relay = [0u8; 260];
            // The node stamps writes with its own clock (identity outside
            // scheduled mode).
            let tau = self.nodes[i].clock.local(t);
            if big {
                let len = 300 + self.rng.next_below(601) as usize;
                // Recipe objects are this share of the big writes (all of
                // them at 1000 ‰). The draw is skipped at share 0 so that run
                // is bit for bit today's.
                let wants_recipe = self.cfg.recipe_share_permille >= 1_000
                    || (self.cfg.recipe_share_permille > 0 && self.rng.next_below(1_000) < self.cfg.recipe_share_permille as u32);
                // A node without the prior cannot write a recipe object: it
                // has no way to check the recipe against the body, and the
                // node refuses to attach one it cannot expand. Its object
                // is a plain droplet object, exactly as at share 0.
                let by_recipe = wants_recipe && self.nodes[i].node.priors.contains(SeqPrior::TAG);
                let (body, recipe) = if by_recipe {
                    // The body is whatever the shared prior makes of a few
                    // parameters: a seed, the length already drawn, a mode
                    // and its stride. The length comes from the main stream
                    // in both runs; the recipe's own parameters come from
                    // the body stream, so they never perturb the channel.
                    let mode = self.body_rng.next_below(3) as u8;
                    let stride = if mode == 0 { 0 } else { 2 + self.body_rng.next_below(254) as u8 };
                    let recipe = SeqPrior::encode(self.body_rng.next_u64(), len as u32, mode, stride);
                    let mut body = vec![0u8; len];
                    SEQ.expand(recipe.kind_params(), &mut body).expect("the prior expands its own recipe");
                    (body, Some(recipe))
                } else {
                    ((0..len).map(|_| self.rng.next_u64() as u8).collect(), None)
                };
                let Ok(tag) = (match &recipe {
                    Some(r) => self.nodes[i].node.write_big_with_recipe(key, &body, r.as_bytes(), tau),
                    None => self.nodes[i].node.write_big(key, &body, tau).map_err(PutRecipeError::Store),
                }) else { continue };
                self.useful_bytes += body.len() as u64;
                self.object_bytes += body.len() as u64;
                // Reference ingests exactly what peers will: the indirect record
                // (with the tag just written), the recipe if the object has
                // one, and the object's droplets.
                let wall = self.nodes[i].node.cells.get(key).unwrap().hlc.wall;
                let n = wire::build_record_indirect(&mut frame, i as u32 + 1, key, wall, tag.0, wire::TTL_DEFAULT).unwrap();
                self.reference.handle_frame(&frame[..n], RxMeta::GOOD, &mut self.ref_pool, &mut relay, t);
                if let Some(r) = &recipe {
                    let n = wire::build_recipe(&mut frame, i as u32 + 1, tag.0, body.len() as u16, r.as_bytes(), wire::TTL_DEFAULT).unwrap();
                    let (eff, _) = self.reference.handle_frame(&frame[..n], RxMeta::GOOD, &mut self.ref_pool, &mut relay, t);
                    debug_assert_eq!(eff, Effect::ObjectReady(tag), "the reference rebuilds every recipe object");
                }
                let enc = Encoder::<16>::new(&body, 192).unwrap();
                let mut block = [0u8; 192];
                for id in 0..enc.k() as u32 {
                    enc.droplet(id, &mut block);
                    let n = wire::build_droplet(&mut frame, i as u32 + 1, tag.0, id, body.len() as u16, 192, &block, wire::TTL_DEFAULT).unwrap();
                    self.reference.handle_frame(&frame[..n], RxMeta::GOOD, &mut self.ref_pool, &mut relay, t);
                }
            } else {
                let value: std::vec::Vec<u8> = match op {
                    MergeOp::Max => (self.rng.next_u64() % 1000).to_be_bytes().to_vec(),
                    _ => {
                        let len = 8 + self.rng.next_below(17) as usize;
                        (0..len).map(|_| self.rng.next_u64() as u8).collect()
                    }
                };
                self.nodes[i].node.write(key, op, &value, tau).ok();
                self.useful_bytes += value.len() as u64;
                let c = *self.nodes[i].node.cells.get(key).unwrap();
                let n = wire::build_record(&mut frame, i as u32 + 1, key, c.hlc.wall, op, &c.value[..c.len as usize], wire::TTL_DEFAULT).unwrap();
                self.reference.handle_frame(&frame[..n], RxMeta::GOOD, &mut self.ref_pool, &mut relay, t);
            }
            self.writes += 1;
            self.nodes[i].writes += 1;
        }
    }

    fn transmit(&mut self, t: u64) {
        if self.schedule.is_some() {
            self.transmit_scheduled(t);
            return;
        }
        // Relay queue first, then a scheduled frame.
        for i in 0..self.nodes.len() {
            if self.nodes[i].tx.is_some() {
                continue;
            }
            if self.nodes[i].next_tx_ms == 0 {
                self.nodes[i].next_tx_ms = t + self.nodes[i].tx_phase_ms;
            }
            let due = t >= self.nodes[i].next_tx_ms;
            let has_relay = !self.nodes[i].relay_queue.is_empty();
            if !due && !has_relay {
                continue;
            }
            if due {
                // Schedule the next slot now, with jitter, so a lost slot does
                // not make two nodes lock-step forever.
                let jitter = if self.cfg.tx_jitter_ms > 0 { self.rng.next_below(self.cfg.tx_jitter_ms) as u64 } else { 0 };
                self.nodes[i].next_tx_ms = t + self.cfg.tx_interval_ms.max(1) + jitter;
            }
            let mut buf = [0u8; 260];
            let mut frame: Option<std::vec::Vec<u8>> = None;
            if has_relay {
                frame = self.nodes[i].relay_queue.pop();
            }
            if frame.is_none() && due {
                let what = self.nodes[i].node.next_frame(&mut buf, &self.cfg.link, t);
                let n = what.0;
                if let (Some(tt), Ok(wire::Frame::Droplet { tag, id, .. })) = (self.cfg.trace_tag, wire::parse(&buf[..n.max(1)])) {
                    if tag == tt { eprintln!("t={t} node{} -> droplet id={id}", i + 1); }
                }
                if n > 0 {
                    let k = kind_index(&buf[..n]);
                    self.tx_by_kind[k] += 1;
                    self.bytes_by_kind[k] += n as u64;
                    frame = Some(buf[..n].to_vec());
                }
            }
            let Some(f) = frame else { continue };
            let airtime_us = self.cfg.link.airtime_us(f.len());
            if !self.nodes[i].budget.try_spend(t, airtime_us) {
                // Push back for the next slot.
                self.nodes[i].relay_queue.push(f);
                continue;
            }
            let airtime_ms = (airtime_us + 999) / 1000;
            self.nodes[i].energy.tx(airtime_us, self.cfg.link.tx_ma);
            self.nodes[i].tx = Some((t, t + airtime_ms, false));
            self.frames_tx += 1;
            self.bytes_tx += f.len() as u64;
            self.inflight.push(InFlight { start_ms: t, deliver_ms: t + airtime_ms, from: i, frame: f });
        }
    }

    /// Scheduled listening: in each window a node draws up to
    /// `Schedule::tx_attempts` data slots from `(id, window, attempt)`,
    /// each subject to the contention probability, plus — with probability
    /// `1 / nodes` — a heartbeat Beacon in slot 0. Frames are built at the
    /// slot they are sent in, so anything heard earlier in the window has
    /// already been applied.
    fn transmit_scheduled(&mut self, t: u64) {
        let Some(sched) = self.schedule else { return };
        let load = self.cfg.sched_load_permille;
        let fleet = self.cfg.nodes as u32;
        for i in 0..self.nodes.len() {
            let tau = self.nodes[i].clock.local(t);
            self.nodes[i].align.poll(tau);
            let Some(win) = self.nodes[i].align.window(tau) else { continue };
            if self.nodes[i].plan.as_ref().is_none_or(|p| p.idx != win.idx) {
                let id = i as u32 + 1;
                // An unaligned node heartbeats in every provisional window so
                // that searching peers can find it; a locked one draws.
                let hb = self.nodes[i].pending_beacon.is_some()
                    || self.nodes[i].align.state() != AlignState::Locked
                    || sched.draw_permille(id, win.idx, DRAW_HEARTBEAT) < sched.heartbeat_permille_every(fleet, self.cfg.sched_heartbeat_every);
                let data = sched.transmit_permille(fleet, load);
                let attempts = sched.tx_attempts(fleet, load) as usize;
                let mut data_at = [None; MAX_TX_ATTEMPTS as usize];
                for a in 0..attempts.min(MAX_TX_ATTEMPTS as usize) {
                    if sched.draw_permille(id, win.idx, DRAW_TX + a as u32) < data {
                        let slot = sched.slot_offset(id, win.idx, DRAW_TX + a as u32) as u64;
                        data_at[a] = Some(win.start + slot * sched.slot_ms);
                    }
                }
                self.nodes[i].plan = Some(TxPlan { idx: win.idx, hb_at: hb.then_some(win.start), data_at });
            }
            // The heartbeat fires first, then data attempts in slot order.
            let fire = match &self.nodes[i].plan {
                Some(TxPlan { hb_at: Some(at), .. }) if tau >= *at => Some(Fire::Heartbeat),
                Some(TxPlan { data_at, .. }) => data_at.iter().position(|d| d.is_some_and(|at| tau >= at)).map(Fire::Data),
                _ => None,
            };
            let Some(fire) = fire else { continue };
            // Busy until the current frame has left the air (its delivery is
            // processed later this millisecond).
            if self.nodes[i].tx.is_some_and(|(_, end, _)| end > t) {
                continue;
            }
            let is_hb = matches!(fire, Fire::Heartbeat);
            {
                let plan = self.nodes[i].plan.as_mut().unwrap();
                if let Fire::Data(a) = fire {
                    plan.data_at[a] = None;
                } else {
                    plan.hb_at = None;
                }
            }
            let id = i as u32 + 1;
            let mut buf = [0u8; 260];
            let frame: Option<std::vec::Vec<u8>> = if is_hb {
                // Heartbeat: a protocol Beacon carrying the store hash.
                self.tx_by_kind[0] += 1;
                match self.nodes[i].pending_beacon.take() {
                    Some(f) => Some(f),
                    None => match wire::build_beacon(&mut buf, id, self.nodes[i].node.clock.wall, self.nodes[i].node.store_hash()) {
                        Ok(n) => Some(buf[..n].to_vec()),
                        Err(_) => None,
                    },
                }
            } else if let Some(f) = self.nodes[i].relay_queue.pop() {
                Some(f)
            } else {
                let (n, what) = self.nodes[i].node.next_frame(&mut buf, &self.cfg.link, tau);
                if n == 0 {
                    None
                } else if what == Sent::Beacon {
                    // Receivers anchor on Beacons, so a Beacon must go out in
                    // slot 0: hold it for the next window.
                    self.nodes[i].pending_beacon = Some(buf[..n].to_vec());
                    None
                } else {
                    let k = kind_index(&buf[..n]);
                    self.tx_by_kind[k] += 1;
                    self.bytes_by_kind[k] += n as u64;
                    Some(buf[..n].to_vec())
                }
            };
            let Some(f) = frame else { continue };
            if is_hb {
                self.bytes_by_kind[0] += f.len() as u64;
            }
            let airtime_us = self.cfg.link.airtime_us(f.len());
            if !self.nodes[i].budget.try_spend(t, airtime_us) {
                // No airtime: the opportunity is lost this window.
                continue;
            }
            let airtime_ms = (airtime_us + 999) / 1000;
            self.nodes[i].energy.tx(airtime_us, self.cfg.link.tx_ma);
            self.nodes[i].tx = Some((t, t + airtime_ms, false));
            self.frames_tx += 1;
            self.bytes_tx += f.len() as u64;
            self.inflight.push(InFlight { start_ms: t, deliver_ms: t + airtime_ms, from: i, frame: f });
        }
    }

    fn deliver(&mut self, t: u64) {
        let due: std::vec::Vec<usize> = (0..self.inflight.len()).filter(|&i| self.inflight[i].deliver_ms <= t).collect();
        for idx in due.into_iter().rev() {
            let pkt = self.inflight.remove(idx);
            let from = pkt.from;
            let (_, _, was_collided) = self.nodes[from].tx.take().unwrap_or((t, t, false));
            if was_collided {
                self.lost_collision += 1;
                continue;
            }
            // Any other in-range node transmitting right now wrecks both frames.
            // In scheduled mode adjacent slots touch by design, so a frame
            // that starts exactly as this one ends does not overlap it; the
            // legacy modes keep their original boundary rule so published
            // rows reproduce.
            let touching_counts = self.schedule.is_none();
            let mut collides = false;
            let mut who = std::vec::Vec::new();
            for j in 0..self.nodes.len() {
                if j != from && self.in_range(from, j) && self.nodes[j].tx.is_some_and(|(s, e, _)| (s < t || (touching_counts && s == t)) && e > t) {
                    if let Some((s, e, _)) = self.nodes[j].tx { who.push(std::format!("{}:[{s},{e}]", j + 1)); }
                    if let Some(tx) = self.nodes[j].tx.as_mut() {
                        tx.2 = true;
                    }
                    collides = true;
                }
            }
            if matches!((self.cfg.trace_tag, wire::parse(&pkt.frame)), (Some(tt), Ok(wire::Frame::Droplet { tag, .. })) if tag == tt) && collides { eprintln!("t={t} colliders: {}", who.join(" ")); }
            if collides {
                self.lost_collision += 1;
                if matches!((self.cfg.trace_tag, wire::parse(&pkt.frame)), (Some(tt), Ok(wire::Frame::Droplet { tag, .. })) if tag == tt) { eprintln!("t={t} droplet from {from}: COLLISION"); }
                continue;
            }
            for j in 0..self.nodes.len() {
                if j == from || !self.in_range(from, j) {
                    continue;
                }
                // A receiver must be awake for the whole frame; in the
                // unsynchronised modes the existing end-of-frame check is
                // kept so those rows reproduce unchanged.
                if !self.awake(j, t) || (self.schedule.is_some() && !self.awake(j, pkt.start_ms)) {
                    self.lost_sleep += 1;
                    continue;
                }
                let is_trace = matches!((self.cfg.trace_tag, wire::parse(&pkt.frame)), (Some(tt), Ok(wire::Frame::Droplet { tag, .. })) if tag == tt);
                if is_trace && j == 1 { eprintln!("t={t} node1: droplet passed awake/inrange check"); }
                // Gilbert–Elliot state per directed link.
                let li = from * self.nodes.len() + j;
                if let Some(b) = self.cfg.loss.burst {
                    if self.nodes[j].faded[li] {
                        if self.rng.next_below(1000) < b.exit_permille {
                            self.nodes[j].faded[li] = false;
                        }
                    } else if self.rng.next_below(1000) < b.enter_permille {
                        self.nodes[j].faded[li] = true;
                    }
                    if self.nodes[j].faded[li] && self.rng.next_below(1000) < b.faded_loss_permille {
                        self.lost_random += 1;
                        if is_trace && j == 1 { eprintln!("t={t} node1: lost in fade"); }
                        continue;
                    }
                }
                if self.rng.next_below(1000) < self.cfg.loss.random_permille {
                    self.lost_random += 1;
                    if is_trace && j == 1 { eprintln!("t={t} node1: lost random"); }
                    continue;
                }
                self.frames_rx_ok += 1;
                let tau = self.nodes[j].clock.local(t);
                let start_local = self.nodes[j].clock.local(pkt.start_ms);
                let SimNodeState { node, pool, relay_queue, align, .. } = &mut self.nodes[j];
                let mut relay_buf = [0u8; 260];
                let (effect, relayed) = node.handle_frame(&pkt.frame, RxMeta::GOOD, pool, &mut relay_buf, tau);
                if !matches!(effect, Effect::Ignored(_)) {
                    self.frames_rx_effective += 1;
                }
                // Scheduled mode: a clean frame is a phase sample. Beacons are
                // sent in slot 0, so their start is a window start.
                if self.schedule.is_some() {
                    let sample = match wire::parse(&pkt.frame) {
                        Ok(wire::Frame::Beacon { origin, .. }) => Sample::Beacon { origin },
                        _ => Sample::Frame,
                    };
                    align.observe(sample, start_local, tau);
                }
                if let (Some(tt), Ok(wire::Frame::Droplet { tag, id, .. })) = (self.cfg.trace_tag, wire::parse(&pkt.frame)) {
                    if tag == tt && j == 1 {
                        let r = pool.rank_of(csfl_sync::Tag(tt));
                        eprintln!("t={t} node1 <- droplet id={id} from {from}: {effect:?} pool_rank={r:?} inflight={}", pool.in_flight());
                    }
                }
                if let Some(n) = relayed {
                    self.relays += 1;
                    relay_queue.push(relay_buf[..n].to_vec());
                }
            }
        }
    }

    fn sample_convergence(&mut self) {
        // Peers are "in sync" when they all hold the same store hash. The
        // reference is not part of that comparison: restamps legitimately give
        // it a different (but equally monotonic) version history.
        let first = self.nodes.first().map(|n| n.node.store_hash());
        let all_equal = self.nodes.iter().all(|n| n.node.store_hash() == first.unwrap_or(0));
        let mut agree_sum = 0.0;
        for n in &self.nodes {
            // Value-level agreement with the reference store.
            let mut agree = 0.0;
            let mut total = 0.0;
            for c in self.reference.cells.iter() {
                total += 1.0;
                if let Some(mine) = n.node.cells.get(c.key) {
                    if mine.value_bytes() == c.value_bytes() {
                        agree += 1.0;
                    }
                }
            }
            for o in self.reference.objects.iter() {
                total += 1.0;
                if n.node.objects.get(o.tag) == Some(o.body()) {
                    agree += 1.0;
                }
            }
            agree_sum += if total > 0.0 { agree / total } else { 1.0 };
        }
        self.sync_samples += 1;
        if all_equal && !self.nodes.iter().any(|n| n.node.want_len() > 0) {
            self.sync_hits += 1;
            if self.t_all_converged_ms.is_none() {
                self.t_all_converged_ms = Some(self.now_ms);
            }
        } else {
            self.t_all_converged_ms = None;
        }
        self.agreement_sum += agree_sum;
        self.agreement_samples += self.nodes.len() as u64;
    }

    /// Value-level agreement with the reference at the end of the run.
    fn final_agreement(&self) -> f32 {
        if self.nodes.is_empty() {
            return 0.0;
        }
        let mut sum = 0.0;
        for n in &self.nodes {
            let mut agree = 0.0;
            let mut total = 0.0;
            for c in self.reference.cells.iter() {
                total += 1.0;
                if n.node.cells.get(c.key).is_some_and(|m| m.value_bytes() == c.value_bytes()) {
                    agree += 1.0;
                }
            }
            for o in self.reference.objects.iter() {
                total += 1.0;
                if n.node.objects.get(o.tag) == Some(o.body()) {
                    agree += 1.0;
                }
            }
            sum += if total > 0.0 { agree / total } else { 1.0 };
        }
        sum / self.nodes.len() as f32
    }

    /// Mean receive time per node, milliseconds. Scheduled mode measures it
    /// (it depends on what each node learned); the other modes derive it.
    fn listening_ms(&self) -> u64 {
        match self.cfg.rx {
            RxSchedule::AlwaysOn => self.cfg.duration_ms,
            RxSchedule::DutyCycle { on_ms, period_ms } => self.cfg.duration_ms / period_ms * on_ms,
            RxSchedule::Scheduled { .. } => EnergySummary::mean(&self.nodes.iter().map(|n| n.awake_ms).collect::<std::vec::Vec<_>>()),
        }
    }

    /// Add receive energy for time spent listening (the radio draws current
    /// whether or not anything arrives).
    fn finish_energy(&mut self) {
        match self.cfg.rx {
            RxSchedule::Scheduled { .. } => {
                for n in &mut self.nodes {
                    n.energy.rx(n.awake_ms * 1000, self.cfg.link.rx_ma);
                }
            }
            _ => {
                let us = self.listening_ms() * 1000;
                for n in &mut self.nodes {
                    n.energy.rx(us, self.cfg.link.rx_ma);
                }
            }
        }
    }

    /// Build the report.
    pub fn report(&self, scenario: &str) -> Report {
        let first = self.nodes.first().map(|n| n.node.store_hash()).unwrap_or(0);
        let converged = self.nodes.iter().filter(|n| n.node.store_hash() == first).count();
        let awake = self.listening_ms();
        Report {
            diagnosis: String::new(),
            scenario: scenario.to_string(),
            seed: self.cfg.seed,
            nodes: self.nodes.len(),
            link: self.cfg.link.name,
            duration_ms: self.cfg.duration_ms,
            loss_permille: self.cfg.loss.random_permille,
            burst: self.cfg.loss.burst.map(|b| (b.enter_permille, b.exit_permille, b.faded_loss_permille)),
            rx_label: self.cfg.rx_label.clone(),
            mobility: self.cfg.mobility.is_some(),
            duty_cycle_permille: self.cfg.duty_cycle_permille,
            writes: self.writes,
            useful_bytes: self.useful_bytes,
            object_bytes: self.object_bytes,
            converged_final: converged,
            t_all_converged_ms: self.t_all_converged_ms,
            sync_fraction: if self.sync_samples > 0 { self.sync_hits as f32 / self.sync_samples as f32 } else { 0.0 },
            agreement: self.final_agreement(),
            agreement_mean: if self.agreement_samples > 0 { self.agreement_sum / self.agreement_samples as f32 } else { 0.0 },
            frames_tx: self.frames_tx,
            bytes_tx: self.bytes_tx,
            tx_by_kind: self.tx_by_kind,
            bytes_by_kind: self.bytes_by_kind,
            recipe_share_permille: self.cfg.recipe_share_permille,
            recipes_expanded: self.nodes.iter().map(|n| n.node.stats.recipes_expanded as u64).sum(),
            recipes_rejected: self.nodes.iter().map(|n| n.node.stats.recipes_rejected as u64).sum(),
            recipes_no_prior: self.nodes.iter().map(|n| n.node.stats.recipes_no_prior as u64).sum(),
            frames_rx_ok: self.frames_rx_ok,
            frames_rx_effective: self.frames_rx_effective,
            rx_awake_permille: if self.cfg.duration_ms == 0 { 0 } else { (awake * 1_000 / self.cfg.duration_ms) as u32 },
            schedule: self.schedule.map(|s| (s.period_ms, s.window_ms, s.slot_ms, s.capacity())),
            anchors: self.nodes.iter().map(|n| n.align.anchor_count() as u64).sum(),
            locks_lost: self.nodes.iter().map(|n| n.align.locks_lost() as u64).sum(),
            lost_random: self.lost_random,
            lost_sleep: self.lost_sleep,
            lost_collision: self.lost_collision,
            lost_too_long: self.lost_too_long,
            relays: self.relays,
            cells_applied: self.nodes.iter().map(|n| n.node.stats.cells_applied as u64).sum(),
            objects_decoded: self.nodes.iter().map(|n| n.node.stats.objects_decoded as u64).sum(),
            energy: EnergySummary {
                tx_ma_s: self.nodes.iter().map(|n| n.energy.tx_ma_s()).collect(),
                rx_ma_s: self.nodes.iter().map(|n| n.energy.rx_ma_s()).collect(),
                sleep_ma_s: self.nodes.iter().map(|n| {
                    let rx_ms = if self.schedule.is_some() { n.awake_ms } else { awake };
                    (self.cfg.duration_ms.saturating_sub(rx_ms)) * self.cfg.link.sleep_ua as u64 / 1_000_000
                }).collect(),
            },
        }
    }
}

fn kind_index(frame: &[u8]) -> usize {
    (frame[0] & 0x0F) as usize
}

impl World {
    /// Diagnostic: how the reference store differs from each node's.
    pub fn diagnose(&self) -> String {
        let mut out = String::new();
        for (i, n) in self.nodes.iter().enumerate() {
            let mut missing = 0;
            let mut wrong = 0;
            let mut obj_missing = 0;
            let mut examples = std::vec::Vec::new();
            for c in self.reference.cells.iter() {
                match n.node.cells.get(c.key) {
                    None => {
                        missing += 1;
                        if examples.len() < 3 { examples.push(format!("cell {:x} missing", c.key)); }
                    }
                    Some(m) if m.value_bytes() != c.value_bytes() => {
                        wrong += 1;
                        if examples.len() < 3 { examples.push(format!("cell {:x} op {:?} | mine wall {:x} len {} {:02x?} | ref wall {:x} len {} {:02x?}", c.key, m.op, m.hlc.wall, m.len, &m.value[..m.len as usize], c.hlc.wall, c.len, &c.value[..c.len as usize])); }
                    }
                    _ => {}
                }
            }
            for o in self.reference.objects.iter() {
                if n.node.objects.get(o.tag) != Some(o.body()) {
                    obj_missing += 1;
                    if examples.len() < 5 { examples.push(format!("object {:016x} (len {}) missing; holders: {}", o.tag, o.len, self.nodes.iter().filter(|h| h.node.objects.contains(o.tag)).map(|h| h.node.id as usize).collect::<std::vec::Vec<_>>().iter().map(|i| i.to_string()).collect::<std::vec::Vec<_>>().join(","))); }
                }
            }
            out += &format!(
                "node {:2}: cells missing {} wrong {} | objects missing {} | wants {} | tx droplets {} | ref cells {} objs {}\n",
                i + 1, missing, wrong, obj_missing, n.node.want_len(), n.node.stats.tx_by_kind[2], self.reference.cells.len(), self.reference.objects.len()
            );
            for e in examples { out += &format!("    {e}\n"); }
        }
        out
    }
}


