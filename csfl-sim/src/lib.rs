//! # csfl-sim — deterministic lossy-mesh simulator for `csfl-sync`
//!
//! Simulates a fleet of [`csfl_sync::node::Node`]s sharing a radio channel with:
//!
//! * **random and bursty loss** (a two-state Gilbert–Elliot channel per link);
//! * **receive duty cycling** — a sleeping receiver misses frames, which is the
//!   dominant energy/latency trade-off on battery nodes;
//! * **collisions** — overlapping transmissions between in-range nodes are
//!   both lost;
//! * **mobility** — nodes move in a 1-D corridor and only hear each other in
//!   range ("data mules" that ferry state between clusters);
//! * **airtime budgets and energy accounting** driven by the real
//!   [`csfl_sync::link::LinkProfile`] airtime models.
//!
//! Everything is seeded, so a run is bit-for-bit reproducible.
//!
//! ```no_run
//! let report = csfl_sim::scenarios::run("static", &|cfg| cfg.seed = 7);
//! println!("{report}");
//! ```

pub mod report;
pub mod world;

pub use report::Report;
pub use world::{Burst, LossModel, Mobility, RxSchedule, SimConfig, World};

/// Named, reproducible scenarios.
pub mod scenarios {
    use crate::report::Report;
    use crate::world::{Mobility, RxSchedule, SimConfig, World};
    use csfl_sync::link::{BLE_EXT_ADV_LR, LORA_EU868_DR0, LORA_EU868_DR3};

    /// Scenario names accepted by [`run`].
    pub const NAMES: [&str; 8] = ["static", "scheduled", "mules", "loss-sweep", "rx-sweep", "links", "lora-dr0", "recipes"];

    /// Base configuration for a scenario.
    pub fn config(name: &str) -> Option<SimConfig> {
        let mut c = SimConfig::default();
        match name {
            "static" | "loss-sweep" | "rx-sweep" | "links" => Some(c),
            // The static workload with every object a recipe object, on a
            // fleet that holds the prior everywhere. Compare with "static".
            "recipes" => {
                c.recipe_share_permille = 1000;
                Some(c)
            }
            "scheduled" => {
                // Scheduled listening at 25 % nominal receive duty (500 ms
                // every 2 s) with ±50 ppm private clocks: the lowest duty at
                // which the static write load converges on every seed tried.
                c.rx = RxSchedule::Scheduled { period_ms: 2_000, window_ms: 500, drift_ppm: 50 };
                c.rx_label = "sched 25% 50ppm".into();
                Some(c)
            }
            "mules" => {
                c.nodes = 12;
                c.relay = true;
                c.duration_ms = 2_400_000;
                c.refresh_ms = 300_000;
                c.mobility = Some(Mobility { corridor_m: 2000.0, range_m: 450.0, speed_mps: 8.0, mules: 2 });
                Some(c)
            }
            "lora-dr0" => {
                // EU868 at 1 % duty: 36 s of airtime per hour per node. A 38-byte
                // DR0 frame takes ~2 s, so a node can send ~18 frames an hour.
                // The write rate must fit that budget: one small write every
                // 5 minutes per node, 6 nodes, cells only (8-byte blocks make
                // objects impractical on this link).
                c.nodes = 6;
                c.link = LORA_EU868_DR0;
                c.tx_interval_ms = 2500;
                c.tx_jitter_ms = 3000; // LoRa has no carrier sense: stagger by a frame time
                c.duty_cycle_permille = 10;
                c.duration_ms = 7_200_000;
                c.write_every_ms = 300_000;
                c.write_until_ms = 3_600_000;
                c.big_every_ms = 0;
                c.refresh_ms = 1_800_000;
                c.keys_per_node = 2;
                Some(c)
            }
            _ => None,
        }
    }

    /// Run a scenario and return its report.
    pub fn run(name: &str, tweak: &dyn Fn(&mut SimConfig)) -> Report {
        let mut cfg = config(name).expect("unknown scenario");
        tweak(&mut cfg);
        let mut w = World::new(cfg);
        w.run();
        w.report(name)
    }

    /// Run several scenarios and return each report.
    pub fn run_all(seed: u64) -> std::vec::Vec<Report> {
        NAMES.iter().map(|n| run(n, &|c| c.seed = seed)).collect()
    }

    /// The same object workload carried by droplets (share 0, today's
    /// behaviour) and by recipes (share 1000), with two mixes in between.
    /// Every row writes the same objects at the same times.
    pub fn recipe_sweep(seed: u64) -> std::vec::Vec<Report> {
        [0u16, 250, 500, 1000].iter().map(|&share| run("static", &|c| {
            c.seed = seed;
            c.recipe_share_permille = share;
        })).collect()
    }

    /// Convergence versus loss rate (one row per loss level).
    pub fn loss_sweep(seed: u64) -> std::vec::Vec<Report> {
        [0u32, 300, 500, 700, 900].iter().map(|&l| run("static", &|c| { c.seed = seed; c.loss.random_permille = l; })).collect()
    }

    /// Convergence and energy versus receive duty cycle.
    pub fn rx_sweep(seed: u64) -> std::vec::Vec<Report> {
        use RxSchedule::*;
        let scheds: [(&str, RxSchedule); 4] = [
            ("always-on", AlwaysOn),
            ("10% duty", DutyCycle { on_ms: 100, period_ms: 1000 }),
            ("2% duty", DutyCycle { on_ms: 20, period_ms: 1000 }),
            ("0.5% duty", DutyCycle { on_ms: 5, period_ms: 1000 }),
        ];
        scheds.iter().map(|(n, s)| run("static", &|c| { c.seed = seed; c.rx = *s; c.rx_label = (*n).to_string(); })).collect()
    }

    /// A scheduled-listening row: nominal duty `window / period`, private
    /// clocks drifting within ±`drift_ppm`.
    pub fn scheduled(seed: u64, period_ms: u64, window_ms: u64, drift_ppm: u32) -> Report {
        run("static", &|c| {
            c.seed = seed;
            c.rx = RxSchedule::Scheduled { period_ms, window_ms, drift_ppm };
            c.rx_label = format!("sched {}% {}ppm", window_ms * 100 / period_ms.max(1), drift_ppm);
        })
    }

    /// Convergence and energy for scheduled listening, next to the always-on
    /// and unsynchronised 10 % rows it replaces. Nominal duties around 1 %,
    /// 2 %, 5 % and 10 % (one window per second) fail; the rows at 20 %, 25 %
    /// and 30 % locate the wall. Each runs with drift 0 and 50 ppm.
    pub fn schedule_sweep(seed: u64) -> std::vec::Vec<Report> {
        let mut out = std::vec::Vec::new();
        out.push(run("static", &|c| c.seed = seed));
        out.push(run("static", &|c| {
            c.seed = seed;
            c.rx = RxSchedule::DutyCycle { on_ms: 100, period_ms: 1_000 };
            c.rx_label = "10% unsync".into();
        }));
        // `(period_ms, window_ms)`; `window / period` is the nominal duty.
        const ROWS: [(u64, u64); 8] = [
            (1_000, 100), // 10 %
            (1_000, 50),  // 5 %
            (1_000, 20),  // 2 %
            (1_000, 10),  // 1 %
            (2_000, 400), // 20 %, marginal
            (2_000, 500), // 25 %, lowest that converges on every seed
            (1_000, 300), // 30 %
            (5_000, 1_000), // 20 % with a long period
        ];
        for &(period, window) in &ROWS {
            for &drift in &[0u32, 50] {
                out.push(scheduled(seed, period, window, drift));
            }
        }
        out
    }

    /// The same fleet, same write load and same 250 ms transmit policy on
    /// each radio, to compare what the link budget alone does. LoRa profiles
    /// obey their 1 % duty cycle.
    pub fn link_sweep(seed: u64) -> std::vec::Vec<Report> {
        [
            ("ble-ext-adv", csfl_sync::link::BLE_EXT_ADV, 0),
            ("ble-ext-adv-lr-s8", BLE_EXT_ADV_LR, 0),
            ("lora-eu868-dr3", LORA_EU868_DR3, 10),
            ("lora-eu868-dr0", LORA_EU868_DR0, 10),
        ]
        .iter()
        .map(|(n, l, dc)| {
            let _ = n;
            run("static", &|c| {
                c.seed = seed;
                c.link = *l;
                c.duty_cycle_permille = *dc;
                if l.name.starts_with("lora") {
                    // Fit the write load to a 1 % duty budget.
                    c.write_every_ms = 60_000;
                    c.big_every_ms = 0;
                    c.tx_jitter_ms = (l.airtime_us(l.app_bytes as usize) / 1000) as u32 + 1;
                }
            })
        })
        .collect()
    }

}

#[cfg(test)]
mod tests {
    use super::scenarios::{self, NAMES};
    use crate::world::{LocalClock, RxSchedule, SimConfig, World};

    /// The published unsynchronised rows must reproduce exactly after the
    /// scheduled-listening changes (`docs/SIMULATION-RESULTS.md`, seed 1).
    #[test]
    fn unsynchronised_baseline_is_unchanged() {
        let r = scenarios::run("static", &|c| c.seed = 1);
        assert_eq!(r.converged_final, 8);
        assert_eq!(r.t_all_converged_ms, Some(361_000));
        assert_eq!(r.bytes_tx, 479_471);
        assert_eq!(r.lost_collision, 1_370);
        assert_eq!(r.rx_awake_permille, 1_000);
        let rows = scenarios::rx_sweep(1);
        assert_eq!(rows[1].rx_label, "10% duty");
        assert_eq!(rows[1].converged_final, 1);
        assert_eq!(rows[1].bytes_tx, 398_761);
        assert_eq!(rows[1].rx_awake_permille, 100);
        assert_eq!(rows[3].rx_awake_permille, 5);
    }

    #[test]
    fn a_private_clock_runs_at_its_drift() {
        let c = LocalClock::new(1_000, 100);
        assert_eq!(c.local(0), 1_000);
        assert_eq!(c.local(10_000), 1_000 + 10_001, "100 ppm fast: 1 ms per 10 s");
        let slow = LocalClock::new(5, -50);
        assert_eq!(slow.local(20_000), 5 + 19_999, "50 ppm slow: 1 ms per 20 s");
        let still = LocalClock::new(7, 0);
        assert_eq!(still.local(123_456), 123_463, "identity outside scheduled mode");
    }

    /// A scheduled fleet with private clocks (random offsets, ±50 ppm) stays
    /// aligned: almost no frame arrives while its receiver is asleep, and the
    /// lock is rarely lost. At 10 % duty it then converges on most seeds
    /// (5 of 6 across seeds 1–5 × drift 0/50 ppm); 25 % is the solid floor.
    #[test]
    fn scheduled_listening_keeps_receivers_aligned_at_ten_percent() {
        let r = scenarios::scheduled(1, 1_000, 100, 50);
        assert_eq!(r.schedule, Some((1_000, 100, 15, 6)));
        assert_eq!(r.locks_lost, 3, "a few locks lost over 10 minutes, not a faction per node");
        assert!(r.anchors > 1_000, "heartbeats keep re-anchoring the fleet: {}", r.anchors);
        // Awake time is the nominal window plus the guard on each side.
        assert!((110..140).contains(&r.rx_awake_permille), "awake {}‰", r.rx_awake_permille);
        // The receiver is asleep for under 15 % of the frames offered to it
        // (mostly just after a lost lock); the unsynchronised 10 % schedule
        // loses more than 80 % of them.
        let offered = r.frames_rx_ok + r.lost_sleep + r.lost_random;
        assert!(r.lost_sleep * 100 < offered * 15, "asleep for {} of {} frames", r.lost_sleep, offered);
        // Which is a big improvement over sleeping at random phases: with
        // feedback-driven redundancy this duty carries the protocol's traffic.
        let unsync = scenarios::run("static", &|c| {
            c.seed = 1;
            c.rx = RxSchedule::DutyCycle { on_ms: 100, period_ms: 1_000 };
        });
        let unsync_offered = unsync.frames_rx_ok + unsync.lost_sleep + unsync.lost_random;
        assert!(unsync.lost_sleep * 10 > unsync_offered * 8, "unsynchronised receivers asleep for {} of {}", unsync.lost_sleep, unsync_offered);
        assert!(r.agreement > unsync.agreement, "{} vs {}", r.agreement, unsync.agreement);
        assert_eq!(r.converged_final, 8, "10 % duty converges at seed 1");
    }

    /// Above the wall the scheduled fleet converges on the static write load
    /// within the run, at both drifts.
    #[test]
    fn scheduled_listening_converges_above_the_wall() {
        for (period, window, drift) in [(2_000, 500, 0), (2_000, 500, 50), (1_000, 300, 50), (1_000, 100, 0)] {
            let r = scenarios::scheduled(1, period, window, drift);
            assert_eq!(r.converged_final, 8, "{period}/{window} drift {drift}");
            assert!(r.t_all_converged_ms.is_some_and(|t| t < 600_000), "{period}/{window} drift {drift}");
            assert!(r.agreement > 0.99, "{period}/{window} drift {drift}: {}", r.agreement);
            assert!(r.locks_lost <= 2);
        }
        // The scenario runs the headline row.
        let r = scenarios::run("scheduled", &|c| c.seed = 1);
        assert_eq!(r.converged_final, 8);
        assert!(r.battery_percent_per_day(2000) < 2.0);
    }

    /// Below about 10 % of receive duty the protocol's repair traffic does not
    /// get through in time (see `docs/SCHEDULE.md`): cells converge, the last
    /// objects do not. 10 % itself is seed-dependent (4/8 on seed 2 at 50 ppm),
    /// so 25 % is the floor the sweep can promise.
    #[test]
    fn below_ten_percent_the_fleet_does_not_converge_in_the_run() {
        for (period, window, drift) in [(1_000, 50, 50), (1_000, 20, 0), (1_000, 10, 0)] {
            let r = scenarios::scheduled(1, period, window, drift);
            assert!(r.converged_final < 8, "{period}/{window} drift {drift} converged");
            assert_eq!(r.t_all_converged_ms, None);
        }
        // 1 % nominal costs 4 % real: the guard and the slot overrun dominate.
        let r = scenarios::scheduled(1, 1_000, 10, 0);
        assert_eq!(r.schedule, Some((1_000, 10, 15, 1)));
        assert!((39..44).contains(&r.rx_awake_permille), "awake {}‰", r.rx_awake_permille);
        // The marginal row, stated as such: one seed in four misses a node.
        let marginal = scenarios::scheduled(2, 1_000, 100, 50);
        assert_eq!(marginal.converged_final, 4);
        assert!(marginal.agreement > 0.98, "{}", marginal.agreement);
    }

    /// The wall is a property of the protocol's frame demand, not of the
    /// receive schedule. With feedback-driven redundancy the demand fits in
    /// one frame per node per second: an always-on fleet capped at that
    /// (`tx_interval_ms = 1000`) converges, where fixed redundancy needed two.
    #[test]
    fn one_frame_per_node_per_second_is_enough() {
        let slow = scenarios::run("static", &|c| {
            c.seed = 1;
            c.tx_interval_ms = 1_000;
        });
        assert_eq!(slow.converged_final, 8);
        assert!(slow.t_all_converged_ms.is_some_and(|t| t < 600_000), "{:?}", slow.t_all_converged_ms);
        assert!(slow.frames_tx * 1000 / slow.duration_ms <= 8, "{} frames/s", slow.frames_tx * 1000 / slow.duration_ms);
        // With the old fixed-redundancy policy the same cap did not converge.
        let fixed = scenarios::run("static", &|c| {
            c.seed = 1;
            c.tx_interval_ms = 1_000;
            c.feedback_gossip = false;
        });
        assert!(fixed.converged_final < 8, "{} nodes converged under fixed redundancy at one frame per node per second", fixed.converged_final);
    }

    #[test]
    fn schedule_sweep_covers_both_sides_of_the_wall() {
        let rows = scenarios::schedule_sweep(1);
        assert_eq!(rows.len(), 2 + 8 * 2);
        assert!(rows.iter().all(|r| r.nodes == 8 && r.writes == 592));
        assert_eq!(rows[0].converged_final, 8);
        assert_eq!(rows[1].converged_final, 1);
        let conv = |p: u64, w: u64| rows.iter().filter(|r| r.schedule == Some((p, w, 15, (w / 15).max(1) as u32))).map(|r| r.converged_final).collect::<std::vec::Vec<_>>();
        assert_eq!(conv(1_000, 100), [8, 8], "10 % converges at both drifts on this seed");
        assert_eq!(conv(1_000, 50), [1, 1], "5 % fails at both drifts");
        assert_eq!(conv(2_000, 500), [8, 8], "25 % converges at both drifts");
        assert_eq!(conv(1_000, 300), [8, 8], "30 % converges at both drifts");
    }

    /// Ticking the world by hand reaches the same state as `run`.
    #[test]
    fn tick_matches_run() {
        let mut cfg = SimConfig::default();
        cfg.duration_ms = 30_000;
        cfg.write_until_ms = 20_000;
        let a = {
            let mut w = World::new(cfg.clone());
            w.run();
            w.report("x")
        };
        let b = {
            let mut w = World::new(cfg);
            while w.now_ms() < 30_000 {
                w.tick();
            }
            let _ = w.total_wants();
            w.report("x")
        };
        assert_eq!(a.converged_final, b.converged_final);
        assert_eq!(a.frames_tx, b.frames_tx);
        assert_eq!(a.frames_rx_ok, b.frames_rx_ok);
    }

    /// The recipe workload is off by default and on in the `recipes`
    /// scenario; the sweep runs the same fleet at four shares.
    #[test]
    fn recipe_share_defaults_to_zero_and_the_scenario_turns_it_on() {
        assert_eq!(SimConfig::default().recipe_share_permille, 0);
        assert_eq!(SimConfig::default().nodes_without_prior, 0);
        assert!(NAMES.iter().any(|&n| n == "recipes"));
        assert_eq!(scenarios::config("recipes").unwrap().recipe_share_permille, 1000);
        for name in NAMES.iter().filter(|n| **n != "recipes") {
            assert_eq!(scenarios::config(name).unwrap().recipe_share_permille, 0, "{name}");
        }
        let rows = scenarios::recipe_sweep(1);
        assert_eq!(rows.iter().map(|r| r.recipe_share_permille).collect::<std::vec::Vec<_>>(), [0, 250, 500, 1000]);
    }

    /// The headline comparison: the static write load carried by droplets
    /// (share 0) and by recipes (share 1000), seed 1. Both converge on every
    /// node with exact agreement; per object byte written, the recipe run
    /// puts about a third of the bytes and of the frames on air.
    #[test]
    fn recipes_carry_the_objects_for_a_fraction_of_the_bytes() {
        let droplets = scenarios::run("static", &|c| c.seed = 1);
        let recipes = scenarios::run("recipes", &|c| c.seed = 1);
        // The same write schedule; the objects are drawn from the same
        // distribution. Their sizes are not identical (4 654 against 5 248
        // bytes here: about one object's worth in eight) because the
        // channel's random state diverges once the frames on air differ, so
        // the comparison below is per object byte.
        assert_eq!(recipes.writes, droplets.writes);
        assert!((recipes.object_bytes as i64 - droplets.object_bytes as i64).abs() * 8 < droplets.object_bytes as i64);
        assert_eq!(droplets.tx_by_kind[csfl_sync::wire::Kind::Recipe as usize], 0);
        // The same result.
        assert_eq!((recipes.converged_final, recipes.agreement), (8, 1.0));
        assert_eq!(droplets.converged_final, 8);
        assert_eq!((droplets.t_all_converged_ms, recipes.t_all_converged_ms), (Some(361_000), Some(362_000)));
        // Fifty-one of the 56 arrivals rebuilt the object from one 43-byte
        // frame; the rest missed every copy (mostly to collisions: all eight
        // nodes write their object within seconds of each other) and were
        // served droplets. Nothing was rejected: every rebuilt body hashed
        // to its advertised tag.
        assert_eq!((recipes.recipes_expanded, recipes.objects_decoded, recipes.recipes_rejected), (51, 5, 0));
        assert_eq!(recipes.objects_by_recipe_permille(), 910);
        assert_eq!(droplets.objects_decoded, 56);
        // Frames and bytes on air for object bodies.
        assert_eq!((droplets.tx_by_kind[2], droplets.tx_by_kind[5]), (372, 0));
        assert_eq!((recipes.tx_by_kind[2], recipes.tx_by_kind[5]), (120, 32));
        assert_eq!((droplets.object_bytes_tx(), recipes.object_bytes_tx()), (80_352, 27_296));
        // Per object byte: 15.3x down to 5.9x on this seed (1.9x-5.9x over
        // seeds 1-5, against 14.9x-18.1x). What remains is almost entirely
        // the droplet fallback; the 32 recipe frames are 1 376 bytes.
        assert_eq!(recipes.bytes_by_kind[5], 32 * 43);
        assert!(recipes.object_overhead() * 2.5 < droplets.object_overhead(), "{} vs {}", recipes.object_overhead(), droplets.object_overhead());
        assert!(recipes.object_frames_tx() * 2 < droplets.object_frames_tx());
        // The rest of the traffic is the anti-entropy the protocol always
        // runs; total bytes on air fall by about a sixteenth.
        assert_eq!((droplets.bytes_tx, recipes.bytes_tx), (479_471, 452_833));
    }

    /// A fleet where two of eight nodes do not hold the prior: they decline
    /// every recipe, ask for the objects and are served droplets; they write
    /// their own objects as plain droplet objects, since a node refuses to
    /// attach a recipe it cannot check. The fleet still converges with exact
    /// agreement, and no node ever stores a body that did not hash to its tag.
    #[test]
    fn nodes_without_the_prior_fall_back_to_droplets() {
        let r = scenarios::run("recipes", &|c| {
            c.seed = 1;
            c.nodes_without_prior = 2;
        });
        assert_eq!((r.converged_final, r.agreement), (8, 1.0));
        assert_eq!(r.recipes_rejected, 0);
        assert!(r.recipes_no_prior > 0, "the two nodes declined recipes");
        // All eight objects were written and all 56 arrivals happened. The
        // two nodes without the prior decoded their 14 from droplets, and
        // so did every holder for the two objects those nodes wrote (a node
        // without the prior cannot attach a recipe): 26 arrivals by droplet
        // before any peer misses a recipe.
        assert_eq!((r.object_bytes > 0, r.recipes_expanded + r.objects_decoded), (true, 56), "objects written {} expanded {} decoded {}", r.object_bytes, r.recipes_expanded, r.objects_decoded);
        assert!(r.objects_decoded >= 26, "{} arrivals by droplets", r.objects_decoded);
        assert!(r.recipes_expanded >= 20, "{} arrivals by recipe", r.recipes_expanded);
        assert!(r.tx_by_kind[2] > 0 && r.tx_by_kind[5] > 0, "both kinds were on air");
    }
}

/// Prints the numbers the measurement tests above pin. Run with
/// `cargo test -p csfl-sim --release -- --ignored --nocapture` after any
/// scheduler change, then update the assertions.
#[cfg(test)]
mod probe {
    #[test]
    #[ignore]
    fn print_pinned_numbers() {
        use crate::scenarios;
        let show = |label: &str, r: &crate::Report| {
            println!(
                "{label:<30} conv={}/{} t_all={:?} agree={:.3} bytes={} coll={} awake={} locks={} anchors={}",
                r.converged_final,
                r.nodes,
                r.t_all_converged_ms,
                r.agreement,
                r.bytes_tx,
                r.lost_collision,
                r.rx_awake_permille,
                r.locks_lost,
                r.anchors
            );
        };
        show("static seed1", &scenarios::run("static", &|c| c.seed = 1));
        let rx = scenarios::rx_sweep(1);
        show("unsync 10%", &rx[1]);
        show("unsync 0.5%", &rx[3]);
        for (p, w, d) in [(1_000u64, 100u64, 0u32), (1_000, 100, 50), (1_000, 50, 50), (1_000, 20, 0), (1_000, 250, 50), (2_000, 500, 0), (2_000, 500, 50), (1_000, 300, 50), (1_000, 10, 0)] {
            show(&format!("sched {p}/{w} {d}ppm"), &scenarios::scheduled(1, p, w, d));
        }
        for tx in [1_000u64, 750, 500] {
            show(&format!("always-on tx {tx}ms"), &scenarios::run("static", &|c| {
                c.seed = 1;
                c.tx_interval_ms = tx;
            }));
        }
        for s in 2..=5 {
            show(&format!("sched 1000/100 seed {s}"), &scenarios::scheduled(s, 1_000, 100, 50));
        }
    }
}
