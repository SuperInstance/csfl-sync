//! Scheduled listening: a fleet-wide wake schedule so duty-cycled receivers
//! are awake when their peers transmit.
//!
//! Unsynchronised receive duty cycling does not converge: a receiver that is
//! awake one window in ten hears a transmitter one time in ten. The fix is a
//! shared schedule — time is cut into **superframes** of `period_ms`, each with
//! one **receive window** of `window_ms`; every node transmits inside the
//! window and sleeps outside it. This module is the pure logic behind that. It
//! knows nothing about radios, frames or time sources.
//!
//! # Superframes
//!
//! [`Schedule`] is the fleet's grid. Windows start at fleet times that are
//! multiples of `period_ms`. Inside a window, transmissions begin on **slots**
//! of `slot_ms` (the airtime of one maximum-size frame, so frames in different
//! slots never overlap). Slot 0 carries the heartbeat; slots `1..capacity`
//! carry data. [`Schedule::capacity`] is the number of slots in a window.
//!
//! # Alignment
//!
//! Physical clocks are not synchronised, so each node learns the grid's
//! **phase** in its own clock. Members only transmit inside windows, so the
//! time a frame *started* (its arrival time minus its airtime) is a lower
//! bound on the window start. One frame is special: a **heartbeat** is
//! transmitted in slot 0, so its start time *is* the window start.
//! [`Alignment`] keeps an anchor — the estimated start of one window, in local
//! time — with an uncertainty that grows with time since the anchor (crystal
//! drift). The **guard** derived from it makes the receiver wake early and
//! listen late by that much.
//!
//! The estimator is robust to one odd sample: a frame that lands outside the
//! predicted window is counted as an outlier and does not move the anchor.
//! Three in a row (with nothing consistent between) lose the lock and the
//! node re-rendezvouses.
//!
//! # Rendezvous
//!
//! A node with no anchor runs a *provisional* schedule on its own clock and
//! sends a heartbeat in every provisional window, so that other searching
//! nodes can find it. It **scans**: listens for one period plus a slot at
//! each end, collecting the lowest-id heartbeat heard and the earliest other
//! frame. When the scan ends it anchors on that heartbeat, or — failing
//! that — loosely on the earliest frame (the window started somewhere in the
//! `window_ms` before it). A period of silence puts the node to sleep; it
//! scans again after one period, then two, four, … up to
//! `scan_backoff_max`. Locked nodes rescan every `scan_every` periods so that
//! two groups that formed separately eventually merge. Unaligned nodes send a
//! heartbeat in every provisional window so that scanning peers can find
//! them.
//!
//! # Whose phase wins
//!
//! Two groups that formed separately are on different phases. A locked node
//! remembers the lowest node id whose heartbeat it has anchored on and
//! follows only a heartbeat from an id that is lower or equal, even when that
//! heartbeat is inconsistent with its current phase; anything else outside
//! its window is an outlier. Following the lowest id therefore merges groups
//! without a coordinator, and the lowest-id node itself never moves.
//!
//! # Contention
//!
//! Data slots and per-window draws come from `(node id, superframe, attempt)`
//! through [`crate::rng::mix64`], so they are pseudo-random per window
//! yet reproducible. A node sends a heartbeat with probability
//! `1 / fleet_size` (about one heartbeat per window fleet-wide) and draws up
//! to [`Schedule::tx_attempts`] data slots, each with probability
//! [`Schedule::transmit_permille`], so the expected number of transmitters
//! per window is a fraction `load` of the data capacity.
//!
//! # Fleet time
//!
//! "Fleet time" is an abstract timeline in which windows start at multiples
//! of `period_ms`. A node's [`Alignment`] maps its local clock to it up to an
//! unknown whole number of periods; [`Alignment::to_fleet`] fixes that
//! constant so the anchor window starts at `window_index_at_anchor() ×
//! period_ms`.

use crate::link::LinkProfile;
use crate::rng::mix64;

/// Salt for the per-window heartbeat draw (`attempt`).
pub const DRAW_HEARTBEAT: u32 = 1;
/// Salt for the per-window data-slot draw (`attempt`); data attempt `a` uses
/// `DRAW_TX + a`.
pub const DRAW_TX: u32 = 2;
/// Largest number of data slots a node draws per window.
pub const MAX_TX_ATTEMPTS: u32 = 8;
/// Consecutive samples outside the predicted window that lose the lock.
pub const OUTLIERS_TO_LOSE_LOCK: u8 = 3;
/// Guard added on each side of the predicted window on top of uncertainty and
/// drift allowance: radio start-up time and timestamp rounding.
pub const MARGIN_MS: u64 = 2;

/// The fleet's wake grid: superframes of `period_ms`, each with one receive
/// window of `window_ms`, divided into transmission slots of `slot_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Schedule {
    /// Superframe length, milliseconds. Must exceed the awake interval.
    pub period_ms: u64,
    /// Receive window length, milliseconds. Transmissions start within it.
    pub window_ms: u64,
    /// Transmission slot length, milliseconds: the airtime of one
    /// maximum-size frame, rounded up.
    pub slot_ms: u64,
}

impl Schedule {
    /// A schedule with an explicit slot length.
    pub const fn new(period_ms: u64, window_ms: u64, slot_ms: u64) -> Self {
        Self {
            period_ms,
            window_ms,
            slot_ms,
        }
    }

    /// A schedule whose slot is the airtime of one maximum-size frame of
    /// `link` on this `period_ms` / `window_ms` grid.
    pub fn for_link(period_ms: u64, window_ms: u64, link: &LinkProfile) -> Self {
        let slot_ms = link.airtime_us(link.app_bytes as usize).div_ceil(1000);
        Self {
            period_ms,
            window_ms,
            slot_ms: slot_ms.max(1),
        }
    }

    /// True if the grid is usable: positive slot, window and period, and the
    /// awake interval (window, overrun and a 2 % guard on each side) fits
    /// strictly inside a period.
    pub const fn valid(&self) -> bool {
        if self.slot_ms == 0 || self.window_ms == 0 || self.period_ms == 0 {
            return false;
        }
        let guard = self.period_ms / 50 + MARGIN_MS;
        self.window_ms + self.overrun_ms() + 2 * guard < self.period_ms
    }

    /// Transmission slots per window, slot 0 (the heartbeat) included. At
    /// least one: a window shorter than a slot still carries one frame, which
    /// overruns the window.
    pub const fn capacity(&self) -> u32 {
        let c = self.window_ms / self.slot_ms;
        if c == 0 {
            1
        } else {
            c as u32
        }
    }

    /// Slots available to data frames: all but the heartbeat slot, or the
    /// single slot of a one-slot window.
    pub const fn data_slots(&self) -> u32 {
        let c = self.capacity();
        if c > 1 {
            c - 1
        } else {
            1
        }
    }

    /// Milliseconds by which the last slot's frame overruns the window.
    pub const fn overrun_ms(&self) -> u64 {
        let used = self.capacity() as u64 * self.slot_ms;
        used.saturating_sub(self.window_ms)
    }

    /// Fleet time at which the superframe containing `fleet_ms` begins.
    pub const fn window_start(&self, fleet_ms: u64) -> u64 {
        fleet_ms - fleet_ms % self.period_ms
    }

    /// Fleet time at which the next superframe begins (strictly after the one
    /// containing `fleet_ms`).
    pub const fn next_window_start(&self, fleet_ms: u64) -> u64 {
        self.window_start(fleet_ms) + self.period_ms
    }

    /// Index of the superframe containing `fleet_ms`.
    pub const fn superframe_index(&self, fleet_ms: u64) -> u64 {
        fleet_ms / self.period_ms
    }

    /// True if a transmission starting at `fleet_ms` falls inside a window,
    /// widened by `guard_ms` on each side.
    pub const fn in_window(&self, fleet_ms: u64, guard_ms: u64) -> bool {
        let off = fleet_ms % self.period_ms;
        off < self.window_ms + guard_ms || off >= self.period_ms.saturating_sub(guard_ms)
    }

    /// A uniform draw in `[0, 1000)` that depends only on
    /// `(node_id, superframe, attempt)`.
    pub fn draw_permille(&self, node_id: u32, superframe: u64, attempt: u32) -> u32 {
        let seed = (node_id as u64)
            ^ superframe.wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ ((attempt as u64).wrapping_mul(0xD1B5_4A32_D192_ED03) ^ self.period_ms);
        (((mix64(seed) >> 32) * 1000) >> 32) as u32
    }

    /// Heartbeat probability per node per window, in per-mille: about one
    /// heartbeat sender per window for a fleet of `fleet_size` nodes.
    pub const fn heartbeat_permille(&self, fleet_size: u32) -> u32 {
        self.heartbeat_permille_every(fleet_size, 1)
    }

    /// Like [`heartbeat_permille`](Self::heartbeat_permille), but spacing the
    /// fleet's heartbeats one per `every` windows instead of one per window.
    /// Fewer heartbeats mean fewer store-hash announcements on the receivers
    /// (each one that differs triggers an Index sweep), at the price of a
    /// slower anchor refresh.
    pub const fn heartbeat_permille_every(&self, fleet_size: u32, every: u32) -> u32 {
        let d = (if fleet_size == 0 { 1 } else { fleet_size } as u64)
            * (if every == 0 { 1 } else { every } as u64);
        (1000 / d) as u32
    }

    /// Data-slot probability per node per window and per attempt, in
    /// per-mille, chosen so that the expected number of transmitters over
    /// all attempts is `load_permille` of the data slots.
    pub const fn transmit_permille(&self, fleet_size: u32, load_permille: u32) -> u32 {
        let n = if fleet_size == 0 { 1 } else { fleet_size } as u64;
        let attempts = self.tx_attempts(fleet_size, load_permille) as u64;
        let want = load_permille as u64 * self.data_slots() as u64;
        let p = want.div_ceil(n * attempts);
        if p > 1000 {
            1000
        } else {
            p as u32
        }
    }

    /// How many data slots a node may draw per window: enough that at full
    /// load every data slot is used even when the window has more slots than
    /// the fleet has nodes (capped at [`MAX_TX_ATTEMPTS`]). One when the
    /// fleet is at least as large as the data capacity.
    pub const fn tx_attempts(&self, fleet_size: u32, load_permille: u32) -> u32 {
        let n = if fleet_size == 0 { 1 } else { fleet_size } as u64;
        let a = load_permille as u64 * self.data_slots() as u64 / (1000 * n);
        let a = if a < 1 { 1 } else { a };
        if a > MAX_TX_ATTEMPTS as u64 {
            MAX_TX_ATTEMPTS
        } else {
            a as u32
        }
    }

    /// The data slot a node transmits in: deterministic in
    /// `(node_id, superframe, attempt)`, uniform over the window's data slots
    /// (never the heartbeat slot, unless the window has a single slot).
    pub fn slot_offset(&self, node_id: u32, superframe: u64, attempt: u32) -> u32 {
        let cap = self.capacity();
        if cap <= 1 {
            return 0;
        }
        let seed = (node_id as u64)
            ^ superframe.wrapping_mul(0xA24B_AED4_963E_E407)
            ^ ((attempt as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ self.window_ms);
        1 + (((mix64(seed) >> 32) * (cap - 1) as u64) >> 32) as u32
    }
}

/// What a received frame says about the schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sample {
    /// A heartbeat, transmitted in slot 0: its start time *is* the start of a
    /// window.
    Beacon {
        /// Sender's node id.
        origin: u32,
    },
    /// Any other frame: it started somewhere inside a window.
    Frame,
}

/// What [`Alignment::observe`] did with a sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observed {
    /// The sample became the new anchor.
    Anchored,
    /// The sample agrees with the anchor and refreshed its drift clock.
    Confirmed,
    /// The sample lies outside the predicted window and was ignored.
    Outlier,
    /// Noted during a rendezvous scan; the anchor is chosen when the scan ends.
    Heard,
}

/// Coarse state of an [`Alignment`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlignState {
    /// Nothing heard yet; running a provisional schedule on the local clock
    /// and scanning for the fleet.
    Unaligned,
    /// Anchored on a frame heard from the fleet.
    Locked,
}

/// Estimator tunables beyond the grid itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlignParams {
    /// The fleet grid.
    pub schedule: Schedule,
    /// This node's id. It seeds the contention draws and orders phase
    /// disputes (see the module docs).
    pub node_id: u32,
    /// Largest relative clock drift against the fleet this node must tolerate,
    /// in parts per million. The guard grows at this rate since the anchor.
    pub drift_ppm: u32,
    /// Timestamp granularity of this node's clock and radio, milliseconds.
    pub granularity_ms: u64,
    /// Silent periods after which a locked node re-rendezvouses.
    pub miss_periods: u32,
    /// Largest sleep between rendezvous scans, in periods. The sleep starts at
    /// one period and doubles.
    pub scan_backoff_max: u32,
    /// While locked, listen for a full period every this many periods (0 =
    /// never), so that groups on different phases merge.
    pub scan_every: u32,
}

impl AlignParams {
    /// Parameters for a `schedule` and `node_id` with defaults chosen for a
    /// cheap crystal: 100 ppm, 1 ms granularity, a lock is dropped after 20
    /// silent periods, scans back off to 16 periods, and a locked node
    /// rescans every 64 periods.
    pub const fn new(schedule: Schedule, node_id: u32) -> Self {
        Self {
            schedule,
            node_id,
            drift_ppm: 100,
            granularity_ms: 1,
            miss_periods: 20,
            scan_backoff_max: 16,
            scan_every: 64,
        }
    }
}

/// A window the node should be awake for, in local time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    /// Node-local superframe counter of this window (see
    /// [`Alignment::window_index_at_anchor`]).
    pub idx: u64,
    /// Estimated start of the window, local milliseconds.
    pub start: u64,
    /// Wake-up time: `start` minus the guard, local milliseconds.
    pub wake: u64,
    /// Sleep time (exclusive), local milliseconds.
    pub sleep: u64,
}

#[derive(Debug, Clone, Copy)]
struct Anchor {
    /// Estimated start of window `idx`, local milliseconds.
    start: u64,
    idx: u64,
    /// Half-width of the interval the true start lies in.
    unc: u64,
    /// Local time the anchor sample was heard.
    at: u64,
    /// Lowest node id whose heartbeat this anchor follows (own id when the
    /// anchor is the node's own provisional phase).
    origin: u32,
}

/// A node's estimate of the fleet schedule's phase in its own clock.
#[derive(Debug, Clone, Copy)]
pub struct Alignment {
    p: AlignParams,
    a: Anchor,
    firm: bool,
    last_obs: u64,
    outliers: u8,
    scan_until: u64,
    next_scan: u64,
    next_periodic: u64,
    backoff: u32,
    cand: Option<(u32, u64)>,
    first_frame: Option<u64>,
    own_earliest: Option<u64>,
    anchors: u32,
    outliers_total: u32,
    locks_lost: u32,
    scans: u32,
}

impl Alignment {
    /// Start unaligned: a provisional schedule on the local clock (windows at
    /// local times that are multiples of the period, window index
    /// `local / period`) and a rendezvous scan of one period plus a slot at
    /// each end.
    pub fn new(p: AlignParams, now: u64) -> Self {
        let mut a = Self {
            p,
            a: Anchor {
                start: 0,
                idx: 0,
                unc: 0,
                at: now,
                origin: p.node_id,
            },
            firm: false,
            last_obs: now,
            outliers: 0,
            scan_until: 0,
            next_scan: 0,
            next_periodic: 0,
            backoff: 1,
            cand: None,
            first_frame: None,
            own_earliest: None,
            anchors: 0,
            outliers_total: 0,
            locks_lost: 0,
            scans: 0,
        };
        a.start_scan(now);
        a
    }

    /// The parameters this alignment was built with.
    pub const fn params(&self) -> &AlignParams {
        &self.p
    }

    /// Grid in use.
    pub const fn schedule(&self) -> Schedule {
        self.p.schedule
    }

    /// [`AlignState::Locked`] once a frame from the fleet has anchored us.
    pub const fn state(&self) -> AlignState {
        if self.firm {
            AlignState::Locked
        } else {
            AlignState::Unaligned
        }
    }

    /// Times a sample became or moved the anchor.
    pub const fn anchor_count(&self) -> u32 {
        self.anchors
    }

    /// Samples seen outside the predicted window.
    pub const fn outlier_count(&self) -> u32 {
        self.outliers_total
    }

    /// Times a locked node gave up its anchor (outliers or silence).
    pub const fn locks_lost(&self) -> u32 {
        self.locks_lost
    }

    /// Rendezvous scans started.
    pub const fn scan_count(&self) -> u32 {
        self.scans
    }

    /// Local time of the current anchor (estimated start of window
    /// [`window_index_at_anchor`](Self::window_index_at_anchor)).
    pub const fn anchor_start(&self) -> u64 {
        self.a.start
    }

    /// Node-local superframe counter of the anchor window.
    pub const fn window_index_at_anchor(&self) -> u64 {
        self.a.idx
    }

    /// Half-width of the interval the true window start lies in at `now`:
    /// the anchor's own uncertainty plus the drift that may have accumulated
    /// since the anchor was heard.
    pub fn uncertainty_ms(&self, now: u64) -> u64 {
        let age = now.saturating_sub(self.a.at);
        self.a.unc + (self.p.drift_ppm as u64 * age) / 1_000_000
    }

    /// Wake early and sleep late by this many milliseconds.
    pub fn guard_ms(&self, now: u64) -> u64 {
        self.uncertainty_ms(now) + MARGIN_MS
    }

    /// Fleet time of local time `local`, with the epoch chosen so the anchor
    /// window starts at `window_index_at_anchor() × period_ms`.
    pub fn to_fleet(&self, local: u64) -> i64 {
        local as i64 - self.a.start as i64 + (self.a.idx * self.p.schedule.period_ms) as i64
    }

    /// Inverse of [`to_fleet`](Self::to_fleet).
    pub fn to_local(&self, fleet: i64) -> i64 {
        fleet - (self.a.idx * self.p.schedule.period_ms) as i64 + self.a.start as i64
    }

    /// The window whose awake interval contains `now`, if any. The interval
    /// is `[start - guard, start + window + overrun + guard)`.
    pub fn window(&self, now: u64) -> Option<Window> {
        let s = &self.p.schedule;
        let g = self.guard_ms(now);
        if now + g < self.a.start {
            return None;
        }
        let k = (now + g - self.a.start) / s.period_ms;
        let start = self.a.start + k * s.period_ms;
        let sleep = start + s.window_ms + s.overrun_ms() + g;
        if now >= sleep {
            return None;
        }
        Some(Window {
            idx: self.a.idx + k,
            start,
            wake: start - g,
            sleep,
        })
    }

    /// True while the node is listening for a whole period to find the fleet.
    pub const fn listening(&self, now: u64) -> bool {
        self.scan_until > 0 && now < self.scan_until
    }

    /// True if the radio should be receiving at `now`.
    pub fn awake(&self, now: u64) -> bool {
        self.window(now).is_some() || self.listening(now)
    }

    /// Advance bookkeeping to `now` (call every tick or frame): finish a scan
    /// that has ended, start one when due, drop a stale anchor after
    /// `miss_periods` of silence.
    pub fn poll(&mut self, now: u64) {
        let period = self.p.schedule.period_ms;
        if self.scan_until > 0 && now >= self.scan_until {
            self.end_scan(now);
        }
        if !self.firm {
            if self.scan_until == 0 && now >= self.next_scan {
                self.start_scan(now);
            }
            return;
        }
        if now.saturating_sub(self.last_obs) >= self.p.miss_periods as u64 * period {
            self.lose_lock(now);
        } else if self.p.scan_every > 0 && self.scan_until == 0 && now >= self.next_periodic {
            self.start_scan(now);
        }
    }

    fn start_scan(&mut self, now: u64) {
        self.scan_until = now + self.p.schedule.period_ms + 2 * self.p.schedule.slot_ms;
        self.next_periodic = self.scan_until + self.p.scan_every as u64 * self.p.schedule.period_ms;
        self.cand = None;
        self.first_frame = None;
        self.own_earliest = None;
        self.scans += 1;
    }

    fn lose_lock(&mut self, now: u64) {
        self.firm = false;
        self.outliers = 0;
        self.locks_lost += 1;
        self.backoff = 1;
        self.a.origin = self.p.node_id;
        self.start_scan(now);
    }

    /// Apply the result of a finished scan.
    fn end_scan(&mut self, now: u64) {
        self.scan_until = 0;
        let period = self.p.schedule.period_ms;
        let cand = self.cand.take();
        let first = self.first_frame.take();
        let own = self.own_earliest.take();
        if let Some((origin, start)) = cand {
            if !self.firm || origin <= self.a.origin {
                let idx = if self.firm {
                    self.a.idx + start.saturating_sub(self.a.start) / period
                } else {
                    start / period
                };
                self.set_anchor(start, idx, self.beacon_unc(), now, origin);
                return;
            }
        }
        if self.firm {
            return;
        }
        // Nothing to follow: lock on our own phase if anything agreed with
        // it, else loosely on the earliest frame heard, else sleep.
        let loose = own.or(first);
        match loose {
            Some(start) => {
                let (idx, _) = self.classify(start);
                let half = self.p.schedule.window_ms / 2;
                self.set_anchor(
                    start.saturating_sub(half),
                    idx,
                    half + 2 * self.p.granularity_ms,
                    now,
                    self.p.node_id,
                );
            }
            None => {
                self.next_scan = now + self.backoff as u64 * period;
                self.backoff = (self.backoff * 2).min(self.p.scan_backoff_max.max(1));
            }
        }
    }

    fn set_anchor(&mut self, start: u64, idx: u64, unc: u64, now: u64, origin: u32) {
        self.a = Anchor {
            start,
            idx,
            unc,
            at: now,
            origin: self.a.origin.min(origin),
        };
        self.firm = true;
        self.outliers = 0;
        self.last_obs = now;
        self.anchors += 1;
    }

    fn beacon_unc(&self) -> u64 {
        3 * self.p.granularity_ms
    }

    /// Attribute a frame that started at `start` to a window: returns the
    /// window's index and how far into the window the frame started
    /// (negative: before the predicted start).
    fn classify(&self, start: u64) -> (u64, i64) {
        let period = self.p.schedule.period_ms;
        let k = start.saturating_sub(self.a.start) / period;
        let predicted = self.a.start + k * period;
        let late = start as i64 - predicted as i64;
        if late > self.p.schedule.window_ms as i64 + self.a.unc as i64 + MARGIN_MS as i64 {
            // Too late for this window: maybe it is just before the next one.
            let next = predicted + period;
            let early = next as i64 - start as i64;
            if early <= self.a.unc as i64 + MARGIN_MS as i64 {
                return (self.a.idx + k + 1, -early);
            }
        }
        (self.a.idx + k, late)
    }

    fn in_window(&self, offset: i64) -> bool {
        offset <= self.p.schedule.window_ms as i64 + self.a.unc as i64 + MARGIN_MS as i64
            && -offset <= self.a.unc as i64 + MARGIN_MS as i64
    }

    /// Feed a frame heard at `now` that started at `start` (both local
    /// milliseconds; the caller subtracts the frame's airtime from its
    /// arrival time).
    pub fn observe(&mut self, sample: Sample, start: u64, now: u64) -> Observed {
        if self.listening(now) && !self.firm {
            // Searching: collect the period, decide when the scan ends.
            match sample {
                Sample::Beacon { origin } => {
                    if self.cand.is_none_or(|(o, _)| origin < o) {
                        self.cand = Some((origin, start));
                    }
                }
                Sample::Frame => {
                    self.first_frame = Some(self.first_frame.map_or(start, |f| f.min(start)))
                }
            }
            let (_, offset) = self.classify(start);
            if offset >= -(MARGIN_MS as i64)
                && offset <= self.p.schedule.window_ms as i64 + MARGIN_MS as i64
            {
                self.own_earliest = Some(self.own_earliest.map_or(start, |f| f.min(start)));
            }
            return Observed::Heard;
        }
        if !self.firm {
            // Between scans: anything heard anchors us — on our own phase if
            // it agrees with it, otherwise on the sender's.
            let (idx, offset) = self.classify(start);
            let (origin, tight) = match sample {
                Sample::Beacon { origin } => (origin, true),
                Sample::Frame => (self.p.node_id, false),
            };
            if self.in_window(offset) {
                let half = self.p.schedule.window_ms / 2;
                let (start, unc) = if tight {
                    (start, self.beacon_unc())
                } else {
                    (start.saturating_sub(half), half + 2 * self.p.granularity_ms)
                };
                self.set_anchor(start, idx, unc, now, origin);
                return Observed::Anchored;
            }
            return match sample {
                Sample::Beacon { origin } => {
                    self.set_anchor(
                        start,
                        start / self.p.schedule.period_ms,
                        self.beacon_unc(),
                        now,
                        origin,
                    );
                    Observed::Anchored
                }
                Sample::Frame => {
                    let half = self.p.schedule.window_ms / 2;
                    let idx = start / self.p.schedule.period_ms;
                    self.set_anchor(
                        start.saturating_sub(half),
                        idx,
                        half + 2 * self.p.granularity_ms,
                        now,
                        origin,
                    );
                    Observed::Anchored
                }
            };
        }
        let (idx, offset) = self.classify(start);
        match sample {
            Sample::Beacon { origin } => {
                // Follow a heartbeat from a lower or equal id wherever it is;
                // otherwise it must land in our window.
                if origin <= self.a.origin || self.in_window(offset) {
                    let idx = if self.in_window(offset) {
                        idx
                    } else {
                        self.a.idx + start.saturating_sub(self.a.start) / self.p.schedule.period_ms
                    };
                    self.set_anchor(start, idx, self.beacon_unc(), now, origin);
                    return Observed::Anchored;
                }
            }
            Sample::Frame => {
                if self.in_window(offset) {
                    self.outliers = 0;
                    self.last_obs = now;
                    return Observed::Confirmed;
                }
            }
        }
        self.outliers = self.outliers.saturating_add(1);
        self.outliers_total += 1;
        if self.outliers >= OUTLIERS_TO_LOSE_LOCK {
            self.lose_lock(now);
        }
        Observed::Outlier
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    const S: Schedule = Schedule::new(1_000, 100, 15);

    /// A node clock: `local = offset + t × (1 + ppm)`.
    fn local(t: u64, offset: u64, ppm: i64) -> u64 {
        (offset as i64 + (t as i64 * (1_000_000 + ppm)) / 1_000_000) as u64
    }

    fn aligned(node_id: u32) -> Alignment {
        Alignment::new(AlignParams::new(S, node_id), 500_000)
    }

    /// Lock node `id` between scans, on the fleet phase (windows at multiples
    /// of the period), by giving it the heartbeat of window 501 from `origin`.
    fn locked(id: u32, origin: u32) -> Alignment {
        let mut a = aligned(id);
        a.poll(501_030);
        assert_eq!(a.state(), AlignState::Unaligned);
        assert_eq!(
            a.observe(Sample::Beacon { origin }, 501_000, 501_002),
            Observed::Anchored
        );
        assert_eq!(a.anchor_start(), 501_000);
        a
    }

    #[test]
    fn window_arithmetic() {
        assert_eq!(S.window_start(0), 0);
        assert_eq!(S.window_start(1_999), 1_000);
        assert_eq!(S.next_window_start(1_999), 2_000);
        assert_eq!(S.next_window_start(2_000), 3_000);
        assert_eq!(S.superframe_index(2_000), 2);
        assert_eq!(S.superframe_index(1_999), 1);
        assert!(S.in_window(0, 0));
        assert!(S.in_window(99, 0));
        assert!(!S.in_window(100, 0));
        assert!(S.in_window(100, 1));
        assert!(S.in_window(997, 5));
        assert!(!S.in_window(994, 5));
        assert!(!S.in_window(500, 5));
    }

    #[test]
    fn capacity_and_overrun() {
        assert_eq!(S.capacity(), 6);
        assert_eq!(S.data_slots(), 5);
        assert_eq!(S.overrun_ms(), 0);
        let tiny = Schedule::new(1_000, 10, 15);
        assert_eq!(tiny.capacity(), 1);
        assert_eq!(tiny.data_slots(), 1, "a one-slot window shares its slot");
        assert_eq!(tiny.overrun_ms(), 5);
        let ble = Schedule::for_link(1_000, 100, &crate::link::BLE_EXT_ADV_LR);
        assert_eq!(ble.slot_ms, 15, "227 B on coded S=8 is 14966 us");
        assert_eq!(ble.capacity(), 6);
        assert!(ble.valid());
        assert!(!Schedule::new(0, 100, 15).valid());
        assert!(!Schedule::new(1_000, 0, 15).valid());
        assert!(!Schedule::new(1_000, 100, 0).valid());
        assert!(
            !Schedule::new(105, 100, 15).valid(),
            "window plus guard must fit in the period"
        );
        assert!(Schedule::new(120, 100, 15).valid());
        assert!(Schedule::new(1_000, 10, 15).valid());
    }

    #[test]
    fn draws_are_deterministic_and_in_range() {
        for k in 0..100u64 {
            let d = S.draw_permille(7, k, DRAW_TX);
            assert!(d < 1000);
            assert_eq!(d, S.draw_permille(7, k, DRAW_TX));
            let slot = S.slot_offset(7, k, 0);
            assert!(
                (1..S.capacity()).contains(&slot),
                "data slot {slot} in the heartbeat slot or outside the window"
            );
            assert_eq!(slot, S.slot_offset(7, k, 0));
        }
        // Different nodes draw differently (not all equal over many windows),
        // and so do the two salts for one node.
        let eq_nodes = (0..100u64)
            .filter(|&k| S.draw_permille(7, k, DRAW_TX) == S.draw_permille(8, k, DRAW_TX))
            .count();
        let eq_salts = (0..100u64)
            .filter(|&k| S.draw_permille(7, k, DRAW_HEARTBEAT) == S.draw_permille(7, k, DRAW_TX))
            .count();
        assert!(eq_nodes < 10, "draws of nodes 7 and 8 are identical");
        assert!(eq_salts < 10, "the two salts give the same draw");
        // Every data slot is reachable.
        let mut hits = [0u32; 6];
        for id in 1..=8u32 {
            for k in 0..400u64 {
                hits[S.slot_offset(id, k, 0) as usize] += 1;
            }
        }
        assert_eq!(hits[0], 0);
        assert!(hits[1..].iter().all(|&h| h > 400), "{hits:?}");
    }

    #[test]
    fn contention_rates_match_capacity() {
        let fleet = 8u32;
        assert_eq!(S.heartbeat_permille(fleet), 125);
        assert_eq!(
            S.transmit_permille(fleet, 1_000),
            625,
            "5 data slots over 8 nodes"
        );
        assert_eq!(S.transmit_permille(fleet, 500), 313);
        assert_eq!(
            S.transmit_permille(2, 1_000),
            1_000,
            "never above certainty"
        );
        let hb = S.heartbeat_permille(fleet);
        let tx = S.transmit_permille(fleet, 500);
        let (mut heartbeats, mut txs) = (0u64, 0u64);
        let windows = 2_000u64;
        for id in 1..=fleet {
            for k in 0..windows {
                heartbeats += (S.draw_permille(id, k, DRAW_HEARTBEAT) < hb) as u64;
                txs += (S.draw_permille(id, k, DRAW_TX) < tx) as u64;
            }
        }
        // Expected: one heartbeat per window, 2.5 transmitters per window.
        let (e_hb, e_tx) = (windows as f64, 2.5 * windows as f64);
        assert!(
            (heartbeats as f64 - e_hb).abs() < 0.05 * e_hb,
            "{heartbeats}"
        );
        assert!((txs as f64 - e_tx).abs() < 0.06 * e_tx, "{txs}");
    }

    /// Feed `a` the heartbeat the fleet sends at the start of every window
    /// from `k0` to `k1`, with the node's clock at `offset`/`ppm`.
    fn hear_heartbeats(a: &mut Alignment, k0: u64, k1: u64, offset: u64, ppm: i64) {
        for k in k0..=k1 {
            let t = k * S.period_ms;
            let now = local(t + 2, offset, ppm);
            a.poll(now);
            let r = a.observe(Sample::Beacon { origin: 9 }, local(t, offset, ppm), now);
            assert_eq!(r, Observed::Anchored);
        }
    }

    #[test]
    fn a_heartbeat_heard_during_the_scan_anchors_and_the_guard_covers_the_window() {
        let (offset, ppm) = (123_000u64, 37);
        let mut a = Alignment::new(AlignParams::new(S, 1), local(0, offset, ppm));
        // Unaligned and scanning: awake for a whole period plus a slot.
        assert_eq!(a.state(), AlignState::Unaligned);
        assert!(a.listening(local(0, offset, ppm)));
        // The provisional schedule is the own clock (local % 1000 == 0).
        let w = a.window(local(0, offset, ppm)).expect("provisional window");
        assert_eq!(w.start % 1_000, 0);
        // The fleet's heartbeat of window 1 arrives during the scan.
        assert_eq!(
            a.observe(
                Sample::Beacon { origin: 9 },
                local(1_000, offset, ppm),
                local(1_002, offset, ppm)
            ),
            Observed::Heard
        );
        assert_eq!(a.state(), AlignState::Unaligned);
        a.poll(local(1_031, offset, ppm));
        assert_eq!(a.state(), AlignState::Locked);
        assert!(!a.listening(local(6_000, offset, ppm)));
        // Every slot of window 6, plus the frame time, is covered.
        for slot in 0..S.capacity() {
            let t = 6_000 + slot as u64 * S.slot_ms;
            assert!(a.awake(local(t, offset, ppm)), "asleep at slot {slot}");
            assert!(
                a.awake(local(t + 14, offset, ppm)),
                "asleep at end of slot {slot}"
            );
        }
        assert!(!a.awake(local(5_900, offset, ppm)));
        assert!(!a.awake(local(6_200, offset, ppm)));
        // Awake time per window is the window plus the guard on each side.
        let w = a.window(local(6_050, offset, ppm)).unwrap();
        assert!(
            w.sleep - w.wake < 100 + 2 * 8,
            "awake {} ms",
            w.sleep - w.wake
        );
        assert!(w.sleep - w.wake >= 100 + 2 * 5);
        assert_eq!(w.idx - a.window_index_at_anchor(), 5);
        assert_eq!(
            a.to_fleet(a.anchor_start()),
            a.window_index_at_anchor() as i64 * 1_000
        );
        assert_eq!(
            a.to_local(a.to_fleet(a.anchor_start())),
            a.anchor_start() as i64
        );
        assert_eq!(a.anchor_count(), 1);
    }

    #[test]
    fn a_scan_anchors_on_the_lowest_id_heartbeat() {
        let mut a = aligned(6);
        // The scan covers local 500000..501030. Three heartbeats on three
        // phases arrive.
        assert_eq!(
            a.observe(Sample::Beacon { origin: 4 }, 500_200, 500_202),
            Observed::Heard
        );
        assert_eq!(
            a.observe(Sample::Beacon { origin: 2 }, 500_700, 500_702),
            Observed::Heard
        );
        assert_eq!(
            a.observe(Sample::Beacon { origin: 7 }, 500_400, 500_402),
            Observed::Heard
        );
        assert_eq!(
            a.state(),
            AlignState::Unaligned,
            "the anchor is chosen when the scan ends"
        );
        a.poll(501_030);
        assert_eq!(a.state(), AlignState::Locked);
        assert_eq!(a.anchor_start(), 500_700, "lowest id wins");
        assert!(a.awake(500_790) && !a.awake(500_810));
    }

    #[test]
    fn a_scan_with_only_data_frames_anchors_loosely_then_tightens() {
        let mut a = aligned(2);
        // Frames from slots 2 and 4 of the window at 3000..3100.
        assert_eq!(a.observe(Sample::Frame, 3_030, 3_044), Observed::Heard);
        assert_eq!(a.observe(Sample::Frame, 3_060, 3_074), Observed::Heard);
        a.poll(501_030);
        assert_eq!(a.state(), AlignState::Locked);
        assert!(a.uncertainty_ms(501_030) >= 50, "loose anchor");
        // The whole true window is covered by the loose estimate.
        for t in [3_000u64, 3_050, 3_089] {
            assert!(a.awake(t), "t={t}");
        }
        // A heartbeat in the next window tightens it.
        let r = a.observe(Sample::Beacon { origin: 1 }, 4_000, 4_002);
        assert_eq!(r, Observed::Anchored);
        assert_eq!(a.anchor_start(), 4_000);
        assert!(a.uncertainty_ms(4_002) <= 3);
        assert!(a.awake(4_000) && a.awake(4_089) && !a.awake(4_110));
    }

    #[test]
    fn a_scan_that_hears_nothing_backs_off() {
        let mut a = aligned(3);
        a.poll(501_030);
        assert_eq!(a.state(), AlignState::Unaligned);
        assert!(!a.listening(501_031));
        // Scans restart one period after the previous one ended, then after
        // two, then four periods.
        a.poll(502_029);
        assert!(!a.listening(502_029));
        a.poll(502_030);
        assert!(a.listening(502_030), "second scan one period later");
        a.poll(503_060);
        a.poll(505_059);
        assert!(!a.listening(505_059));
        a.poll(505_060);
        assert!(a.listening(505_060), "third scan two periods later");
        a.poll(506_090);
        a.poll(510_089);
        assert!(!a.listening(510_089));
        a.poll(510_090);
        assert!(a.listening(510_090), "fourth scan four periods later");
        assert_eq!(a.scan_count(), 4);
    }

    #[test]
    fn a_locked_node_follows_only_a_lower_id() {
        let mut five = locked(5, 1);
        assert_eq!(
            five.observe(Sample::Beacon { origin: 9 }, 502_000, 502_002),
            Observed::Anchored,
            "consistent heartbeat refreshes the anchor"
        );
        assert_eq!(
            five.observe(Sample::Beacon { origin: 6 }, 502_500, 502_502),
            Observed::Outlier,
            "higher id on another phase is ignored"
        );
        assert_eq!(five.anchor_start(), 502_000);
        assert_eq!(
            five.observe(Sample::Beacon { origin: 3 }, 502_500, 502_502),
            Observed::Outlier,
            "id 3 is not lower than the anchor's id 1"
        );
        // Anchored on id 5, a heartbeat from 3 on another phase is followed.
        let mut seven = locked(7, 5);
        assert_eq!(
            seven.observe(Sample::Beacon { origin: 6 }, 502_500, 502_502),
            Observed::Outlier
        );
        assert_eq!(
            seven.observe(Sample::Beacon { origin: 3 }, 502_500, 502_502),
            Observed::Anchored
        );
        assert_eq!(seven.anchor_start(), 502_500);
        // Having followed 3, a heartbeat from 4 on the old phase does not
        // pull us back, and 3's own heartbeat keeps us anchored.
        assert_eq!(
            seven.observe(Sample::Beacon { origin: 4 }, 503_000, 503_002),
            Observed::Outlier
        );
        assert_eq!(
            seven.observe(Sample::Beacon { origin: 3 }, 503_500, 503_502),
            Observed::Anchored
        );
        assert_eq!(seven.anchor_start(), 503_500);
        // The lowest id never moves.
        let mut one = locked(1, 1);
        assert_eq!(
            one.observe(Sample::Beacon { origin: 2 }, 502_500, 502_502),
            Observed::Outlier
        );
        assert_eq!(one.anchor_start(), 501_000);
    }

    #[test]
    fn a_locked_node_rescans_periodically_and_merges_into_a_lower_id_group() {
        let mut a = locked(7, 5);
        // Keep it fresh until its periodic scan (64 periods after the one
        // it started with).
        hear_heartbeats(&mut a, 502, 564, 0, 0);
        a.poll(565_029);
        assert!(!a.listening(565_029));
        a.poll(565_030);
        assert!(a.listening(565_030), "periodic scan");
        // It hears the heartbeat of node 2 on another phase: followed.
        assert_eq!(
            a.observe(Sample::Beacon { origin: 2 }, 565_500, 565_502),
            Observed::Anchored
        );
        assert_eq!(a.anchor_start(), 565_500);
        // Its old leader (id 5) on the old phase is now an outlier.
        assert_eq!(
            a.observe(Sample::Beacon { origin: 5 }, 566_000, 566_002),
            Observed::Outlier
        );
        a.poll(566_060);
        assert_eq!(a.anchor_start(), 565_500);
        assert_eq!(a.locks_lost(), 0);
        // The next periodic scan is 64 periods after this one ended (node 2
        // keeps the node fresh meanwhile).
        for k in 567..630u64 {
            let t = k * 1_000 + 500;
            a.poll(t + 2);
            assert_eq!(
                a.observe(Sample::Beacon { origin: 2 }, t, t + 2),
                Observed::Anchored
            );
        }
        a.poll(630_059);
        assert!(!a.listening(630_059));
        a.poll(630_060);
        assert!(a.listening(630_060));
    }

    #[test]
    fn one_odd_sample_does_not_move_the_anchor() {
        let mut a = locked(3, 1);
        let before = a.anchor_start();
        // A frame from a node on another phase, mid-period.
        assert_eq!(
            a.observe(Sample::Frame, 501_500, 501_514),
            Observed::Outlier
        );
        assert_eq!(a.anchor_start(), before);
        assert_eq!(a.state(), AlignState::Locked);
        assert_eq!(a.outlier_count(), 1);
        // A consistent frame resets the outlier run.
        assert_eq!(
            a.observe(Sample::Frame, 502_030, 502_044),
            Observed::Confirmed
        );
        assert_eq!(
            a.observe(Sample::Frame, 502_500, 502_514),
            Observed::Outlier
        );
        assert_eq!(
            a.observe(Sample::Frame, 503_500, 503_514),
            Observed::Outlier
        );
        assert_eq!(
            a.state(),
            AlignState::Locked,
            "two outliers after a confirm do not lose the lock"
        );
        assert_eq!(
            a.observe(Sample::Frame, 504_500, 504_514),
            Observed::Outlier
        );
        assert_eq!(a.state(), AlignState::Unaligned, "three in a row do");
        assert_eq!(a.locks_lost(), 1);
        assert!(a.listening(504_514));
        // The scan that follows re-anchors on whatever heartbeat arrives.
        assert_eq!(
            a.observe(Sample::Beacon { origin: 7 }, 505_000, 505_002),
            Observed::Heard
        );
        a.poll(505_544);
        assert_eq!(a.state(), AlignState::Locked);
        assert_eq!(a.anchor_start(), 505_000);
    }

    #[test]
    fn a_frame_too_early_for_a_tight_anchor_is_an_outlier() {
        let mut a = locked(8, 1);
        // 10 ms before the predicted start of window 502: an outlier.
        assert_eq!(
            a.observe(Sample::Frame, 501_990, 502_004),
            Observed::Outlier
        );
        // The same frame 4 ms early is within the slack and confirms.
        assert_eq!(
            a.observe(Sample::Frame, 502_996, 503_010),
            Observed::Confirmed
        );
        assert_eq!(a.outlier_count(), 1);
    }

    #[test]
    fn a_loose_anchor_is_corrected_by_a_heartbeat() {
        let mut a = aligned(8);
        a.poll(501_030);
        // Between scans: a frame from slot 4 of the window at 3025..3125
        // anchors loosely (centre 50 ms before it).
        assert_eq!(a.observe(Sample::Frame, 3_075, 3_089), Observed::Anchored);
        assert_eq!(a.state(), AlignState::Locked);
        assert!(a.uncertainty_ms(3_089) >= 50);
        assert_eq!(a.observe(Sample::Frame, 4_000, 4_014), Observed::Confirmed);
        assert_eq!(
            a.observe(Sample::Beacon { origin: 1 }, 5_000, 5_002),
            Observed::Anchored
        );
        assert_eq!(a.anchor_start(), 5_000);
        assert!(a.awake(5_075) && a.awake(5_089) && !a.awake(5_110));
    }

    #[test]
    fn guard_grows_with_time_since_the_anchor_at_the_drift_rate() {
        let mut a = locked(4, 1);
        let g0 = a.guard_ms(501_002);
        let g1 = a.guard_ms(601_002);
        // 100 s at 100 ppm = 10 ms more guard.
        assert_eq!(g1 - g0, 10);
        let mut slow = Alignment::new(
            AlignParams {
                drift_ppm: 10,
                ..AlignParams::new(S, 4)
            },
            500_000,
        );
        slow.poll(501_030);
        assert_eq!(
            slow.observe(Sample::Beacon { origin: 1 }, 501_000, 501_002),
            Observed::Anchored
        );
        assert_eq!(slow.guard_ms(601_002) - slow.guard_ms(501_002), 1);
        // A fresh heartbeat pulls it back (keep it fresh on the way).
        hear_heartbeats(&mut a, 502, 601, 0, 0);
        assert_eq!(a.guard_ms(601_002), g0);
    }

    #[test]
    fn a_drifting_clock_stays_covered() {
        // The node's clock runs 100 ppm fast against the fleet; it hears a
        // heartbeat in one window in three (lossy link) and nothing else.
        let (offset, ppm) = (999_000u64, 100);
        let mut a = aligned(6);
        a.poll(offset + 1_030);
        for k in 1..=2_000u64 {
            let t = k * S.period_ms;
            let now = local(t + 2, offset, ppm);
            a.poll(now);
            if k % 3 == 1 {
                assert_eq!(
                    a.observe(Sample::Beacon { origin: 8 }, local(t, offset, ppm), now),
                    Observed::Anchored
                );
            }
            // Wake covers the first and the last slot of every window.
            assert!(a.awake(local(t, offset, ppm)), "missed start of window {k}");
            assert!(
                a.awake(local(t + 89, offset, ppm)),
                "missed end of window {k}"
            );
        }
        assert_eq!(a.state(), AlignState::Locked);
        assert_eq!(a.locks_lost(), 0);
    }

    #[test]
    fn silence_loses_the_lock_and_restarts_scanning() {
        let mut a = locked(7, 1);
        let p = 501_002 + a.params().miss_periods as u64 * 1_000;
        a.poll(p - 1);
        assert_eq!(a.state(), AlignState::Locked);
        a.poll(p);
        assert_eq!(a.state(), AlignState::Unaligned);
        assert!(a.listening(p), "listen for a period right away");
        assert!(!a.listening(p + 1_030));
    }

    #[test]
    fn between_scans_an_unaligned_node_locks_on_whatever_it_hears() {
        let mut a = aligned(4);
        a.poll(501_030);
        assert_eq!(a.state(), AlignState::Unaligned);
        // A frame inside its own provisional window (501000..501100) locks it
        // on its own phase: this node is the one others have followed.
        assert_eq!(
            a.observe(Sample::Frame, 501_040, 501_054),
            Observed::Anchored
        );
        assert_eq!(a.state(), AlignState::Locked);
        assert!(a.anchor_start() >= 500_990 && a.anchor_start() <= 501_000);
        assert!(a.awake(501_089));
        // A heartbeat elsewhere is followed instead.
        let mut b = aligned(4);
        b.poll(501_030);
        assert_eq!(
            b.observe(Sample::Beacon { origin: 9 }, 501_500, 501_502),
            Observed::Anchored
        );
        assert_eq!(b.anchor_start(), 501_500);
    }
}
