//! Simulation report: metrics, a text table, and JSON.

use csfl_sync::wire::Kind;

/// Per-node energy, in milliampere-seconds.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EnergySummary {
    pub tx_ma_s: std::vec::Vec<u64>,
    pub rx_ma_s: std::vec::Vec<u64>,
    pub sleep_ma_s: std::vec::Vec<u64>,
}

impl EnergySummary {
    pub fn mean(v: &[u64]) -> u64 {
        if v.is_empty() {
            0
        } else {
            v.iter().sum::<u64>() / v.len() as u64
        }
    }
    pub fn max(v: &[u64]) -> u64 {
        v.iter().copied().max().unwrap_or(0)
    }
}

/// Result of one simulated run.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Report {
    /// Diagnostic details (filled on request).
    pub diagnosis: String,
    pub scenario: String,
    pub seed: u64,
    pub nodes: usize,
    pub link: &'static str,
    pub duration_ms: u64,
    pub loss_permille: u32,
    pub burst: Option<(u32, u32, u32)>,
    pub rx_label: String,
    pub mobility: bool,
    pub duty_cycle_permille: u16,
    /// Local writes performed by all nodes.
    pub writes: u64,
    /// Bytes of state those writes produced (the information that had to move).
    pub useful_bytes: u64,
    /// Bytes of the objects written. Two runs of the same seed with
    /// different frames on air (droplets and recipes, say) draw their losses
    /// from different random states, so later objects — and cell values —
    /// come out slightly different: compare object traffic per object byte
    /// ([`object_overhead`](Self::object_overhead)), not as raw totals.
    pub object_bytes: u64,
    /// Nodes sharing the majority store hash at the end.
    pub converged_final: usize,
    /// Last time at which the fleet was fully in sync (None if never).
    pub t_all_converged_ms: Option<u64>,
    /// Fraction of sampled instants at which every node matched the reference.
    pub sync_fraction: f32,
    /// Final per-node value-level agreement with the reference store (0.0–1.0).
    pub agreement: f32,
    /// Time-averaged agreement over the whole run (includes propagation lag).
    pub agreement_mean: f32,
    pub frames_tx: u64,
    pub bytes_tx: u64,
    /// Frames on air per kind: beacon, record, droplet, index, want, recipe.
    pub tx_by_kind: [u64; 6],
    /// Bytes on air per kind, same order as [`tx_by_kind`](Self::tx_by_kind).
    /// Relayed copies count in `bytes_tx` but not here (nor in `tx_by_kind`).
    pub bytes_by_kind: [u64; 6],
    /// Share of the big writes that were recipe objects (per-mille).
    pub recipe_share_permille: u16,
    /// Fleet-wide objects rebuilt from a Recipe whose body hashed to the
    /// advertised tag.
    pub recipes_expanded: u64,
    /// Fleet-wide recipes a registered prior could not rebuild into the
    /// advertised body.
    pub recipes_rejected: u64,
    /// Fleet-wide recipes naming a prior the receiving node does not hold.
    pub recipes_no_prior: u64,
    pub frames_rx_ok: u64,
    /// Received frames that changed state or triggered repair.
    pub frames_rx_effective: u64,
    /// Receive duty actually achieved, per-mille of the run (measured in
    /// scheduled mode, nominal otherwise).
    pub rx_awake_permille: u32,
    /// Scheduled mode: `(period_ms, window_ms, slot_ms, slots per window)`.
    pub schedule: Option<(u64, u64, u64, u32)>,
    /// Scheduled mode: fleet-wide times a frame anchored a node's phase.
    pub anchors: u64,
    /// Scheduled mode: fleet-wide times a node lost its lock.
    pub locks_lost: u64,
    pub lost_random: u64,
    pub lost_sleep: u64,
    pub lost_collision: u64,
    pub lost_too_long: u64,
    pub relays: u64,
    pub cells_applied: u64,
    pub objects_decoded: u64,
    pub energy: EnergySummary,
}

impl Report {
    /// Bytes transmitted per byte of state information moved.
    pub fn overhead(&self) -> f32 {
        if self.useful_bytes == 0 {
            return 0.0;
        }
        self.bytes_tx as f32 / self.useful_bytes as f32
    }

    /// Frames carrying object bodies: Droplets plus Recipes.
    pub fn object_frames_tx(&self) -> u64 {
        self.tx_by_kind[Kind::Droplet as usize] + self.tx_by_kind[Kind::Recipe as usize]
    }

    /// Bytes of the frames carrying object bodies (Droplets plus Recipes).
    /// The indirect Record that points at an object is left out: it is the
    /// same size however the object travels.
    pub fn object_bytes_tx(&self) -> u64 {
        self.bytes_by_kind[Kind::Droplet as usize] + self.bytes_by_kind[Kind::Recipe as usize]
    }

    /// Per-mille of the objects that arrived at a node (by recipe or by
    /// droplets) that arrived by recipe. 0 when no object arrived.
    pub fn objects_by_recipe_permille(&self) -> u32 {
        let arrived = self.recipes_expanded + self.objects_decoded;
        if arrived == 0 {
            0
        } else {
            (self.recipes_expanded * 1_000 / arrived) as u32
        }
    }

    /// Bytes on air carrying object bodies (Droplets plus Recipes) per byte
    /// of object written. 0 when no object was written.
    pub fn object_overhead(&self) -> f32 {
        if self.object_bytes == 0 {
            0.0
        } else {
            self.object_bytes_tx() as f32 / self.object_bytes as f32
        }
    }

    /// Airtime duty cycle actually used by the busiest node (per-mille).
    pub fn peak_duty_permille(&self) -> u32 {
        let link = csfl_sync::link::profile_by_name(self.link).unwrap_or(csfl_sync::link::BLE_EXT_ADV);
        let per_node_tx = self.bytes_tx / self.nodes.max(1) as u64;
        let us = link.airtime_us(per_node_tx as usize);
        ((us / self.duration_ms.max(1)) + 5) as u32
    }

    /// Human-readable table.
    pub fn table(&self) -> String {
        let mut s = String::new();
        s += &format!(
            "{:<14} nodes={:<3} link={:<18} loss={:>3}%{} rx={:<16} writes={:<5} conv={:>2}/{:<2} t_all={:>9} sync={:>5}% agree={:>5}% (avg {:>4}%) ovh={:>5}  tx={:>6}B\n",
            self.scenario,
            self.nodes,
            self.link,
            self.loss_permille / 10,
            if self.burst.is_some() { "+burst" } else { "       " },
            self.rx_label,
            self.writes,
            self.converged_final,
            self.nodes,
            self.t_all_converged_ms.map(|t| format!("{t} ms")).unwrap_or_else(|| "never".into()),
            (self.sync_fraction * 100.0) as u32,
            (self.agreement * 100.0) as u32,
            (self.agreement_mean * 100.0) as u32,
            format!("{:.1}x", self.overhead()),
            self.bytes_tx,
        );
        s += &format!(
            "               frames: beacon={} record={} droplet={} index={} want={} recipe={}  rx_ok={} (effective {}) lost: rand={} sleep={} coll={} long={}  relays={} cells={} objs={}\n",
            self.tx_by_kind[Kind::Beacon as usize],
            self.tx_by_kind[Kind::Record as usize],
            self.tx_by_kind[Kind::Droplet as usize],
            self.tx_by_kind[Kind::Index as usize],
            self.tx_by_kind[Kind::Want as usize],
            self.tx_by_kind[Kind::Recipe as usize],
            self.frames_rx_ok,
            self.frames_rx_effective,
            self.lost_random,
            self.lost_sleep,
            self.lost_collision,
            self.lost_too_long,
            self.relays,
            self.cells_applied,
            self.objects_decoded,
        );
        if self.recipe_share_permille > 0 {
            s += &format!(
                "               recipes: share={}.{}%  arrived by recipe={} by droplets={} ({}‰ by recipe)  rejected={} no_prior={}  object frames: droplet={} recipe={}  object bytes: droplet={} recipe={}  ({:.1}x per object byte)\n",
                self.recipe_share_permille / 10,
                self.recipe_share_permille % 10,
                self.recipes_expanded,
                self.objects_decoded,
                self.objects_by_recipe_permille(),
                self.recipes_rejected,
                self.recipes_no_prior,
                self.tx_by_kind[Kind::Droplet as usize],
                self.tx_by_kind[Kind::Recipe as usize],
                self.bytes_by_kind[Kind::Droplet as usize],
                self.bytes_by_kind[Kind::Recipe as usize],
                self.object_overhead(),
            );
        }
        if let Some((period, window, slot, cap)) = self.schedule {
            s += &format!(
                "               schedule: period={period} ms window={window} ms slot={slot} ms slots/window={cap} ({} slots/s fleet-wide)  rx awake={}.{}%  anchors={} locks_lost={}\n",
                cap * 1000 / period.max(1) as u32,
                self.rx_awake_permille / 10,
                self.rx_awake_permille % 10,
                self.anchors,
                self.locks_lost,
            );
        }
        let h = self.duration_ms as f64 / 3_600_000.0;
        s += &format!(
            "               energy/node over {:.2} h: tx {} mAs (max {}), rx {} mAs (max {}), sleep {} mAs  → {:.3}% of a 2000 mAh cell/day  (rx awake {}.{})\n",
            h,
            EnergySummary::mean(&self.energy.tx_ma_s),
            EnergySummary::max(&self.energy.tx_ma_s),
            EnergySummary::mean(&self.energy.rx_ma_s),
            EnergySummary::max(&self.energy.rx_ma_s),
            EnergySummary::mean(&self.energy.sleep_ma_s),
            self.battery_percent_per_day(2000),
            self.rx_awake_permille / 10,
            self.rx_awake_permille % 10,
        );
        s
    }

    /// Average node's radio energy as a percentage of a `capacity_mah` battery
    /// per 24 hours, extrapolated from the simulated window.
    pub fn battery_percent_per_day(&self, capacity_mah: u32) -> f64 {
        let mean_ma_s = (EnergySummary::mean(&self.energy.tx_ma_s)
            + EnergySummary::mean(&self.energy.rx_ma_s)
            + EnergySummary::mean(&self.energy.sleep_ma_s)) as f64;
        let hours = self.duration_ms as f64 / 3_600_000.0;
        if hours <= 0.0 {
            return 0.0;
        }
        let per_day_ma_s = mean_ma_s * (24.0 / hours);
        per_day_ma_s / (capacity_mah as f64 * 3600.0) * 100.0
    }

    /// JSON object (hand-rolled; no dependencies).
    pub fn to_json(&self) -> String {
        let mut s = String::from("{");
        let mut first = true;
        let mut put = |k: &str, v: String| {
            if !first {
                s.push(',');
            }
            first = false;
            s += &format!("\"{k}\":{v}");
        };
        put("scenario", format!("\"{}\"", self.scenario));
        put("seed", self.seed.to_string());
        put("nodes", self.nodes.to_string());
        put("link", format!("\"{}\"", self.link));
        put("duration_ms", self.duration_ms.to_string());
        put("loss_permille", self.loss_permille.to_string());
        put("rx", format!("\"{}\"", self.rx_label));
        put("mobility", self.mobility.to_string());
        put("writes", self.writes.to_string());
        put("useful_bytes", self.useful_bytes.to_string());
        put("object_bytes", self.object_bytes.to_string());
        put("converged_final", self.converged_final.to_string());
        put(
            "t_all_converged_ms",
            self.t_all_converged_ms.map(|t| t.to_string()).unwrap_or_else(|| "null".into()),
        );
        put("sync_fraction", format!("{:.4}", self.sync_fraction));
        put("agreement_final", format!("{:.4}", self.agreement));
        put("agreement_mean", format!("{:.4}", self.agreement_mean));
        put("frames_tx", self.frames_tx.to_string());
        put("bytes_tx", self.bytes_tx.to_string());
        put("overhead", format!("{:.3}", self.overhead()));
        put("frames_rx_ok", self.frames_rx_ok.to_string());
        put("frames_rx_effective", self.frames_rx_effective.to_string());
        put("rx_awake_permille", self.rx_awake_permille.to_string());
        put(
            "schedule",
            self.schedule.map(|(p, w, s, c)| format!("[{p},{w},{s},{c}]")).unwrap_or_else(|| "null".into()),
        );
        put("anchors", self.anchors.to_string());
        put("locks_lost", self.locks_lost.to_string());
        put("lost_random", self.lost_random.to_string());
        put("lost_sleep", self.lost_sleep.to_string());
        put("lost_collision", self.lost_collision.to_string());
        put("lost_too_long", self.lost_too_long.to_string());
        put("relays", self.relays.to_string());
        put("cells_applied", self.cells_applied.to_string());
        put("objects_decoded", self.objects_decoded.to_string());
        put("tx_by_kind", format!("[{},{},{},{},{},{}]", self.tx_by_kind[0], self.tx_by_kind[1], self.tx_by_kind[2], self.tx_by_kind[3], self.tx_by_kind[4], self.tx_by_kind[5]));
        put("bytes_by_kind", format!("[{},{},{},{},{},{}]", self.bytes_by_kind[0], self.bytes_by_kind[1], self.bytes_by_kind[2], self.bytes_by_kind[3], self.bytes_by_kind[4], self.bytes_by_kind[5]));
        put("object_frames_tx", self.object_frames_tx().to_string());
        put("object_bytes_tx", self.object_bytes_tx().to_string());
        put("object_overhead", format!("{:.3}", self.object_overhead()));
        put("recipe_share_permille", self.recipe_share_permille.to_string());
        put("recipes_expanded", self.recipes_expanded.to_string());
        put("recipes_rejected", self.recipes_rejected.to_string());
        put("recipes_no_prior", self.recipes_no_prior.to_string());
        put("objects_by_recipe_permille", self.objects_by_recipe_permille().to_string());
        put("tx_ma_s_mean", EnergySummary::mean(&self.energy.tx_ma_s).to_string());
        put("tx_ma_s_max", EnergySummary::max(&self.energy.tx_ma_s).to_string());
        put("rx_ma_s_mean", EnergySummary::mean(&self.energy.rx_ma_s).to_string());
        put("rx_ma_s_max", EnergySummary::max(&self.energy.rx_ma_s).to_string());
        put("battery_percent_per_day_2000mah", format!("{:.4}", self.battery_percent_per_day(2000)));
        s.push('}');
        s
    }
}

impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.table())
    }
}

/// Header line matching [`Report::table`].
pub fn header() -> String {
    "scenario       configuration                                                       convergence                         efficiency\n".to_string()
}
