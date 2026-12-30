//! `csfl` — command-line tools for csfl-sync.
//!
//! ```text
//! csfl encode <file> [--link NAME] [--overhead PCT]   object → droplet frames (hex, one per line)
//! csfl decode                                       hex frames (stdin) → object (stdout)
//! csfl frames [--link NAME]                         annotated example frames of every kind
//! csfl airtime --link NAME --bytes N                airtime for a frame
//! csfl sim <scenario> [--seed N] [--json]           run a simulator scenario
//! csfl sim-sweep loss|rx|links|schedule|recipes [--seed N] [--json]  parameter sweeps
//! csfl links                                        list link profiles
//! ```

use std::io::{Read, Write};
use std::process::ExitCode;

use csfl_sim::scenarios;
use csfl_sync::fountain::{Decoder, Encoder, Ingest};
use csfl_sync::link::{self, LinkProfile};
use csfl_sync::recipe::{Prior, SeqPrior};
use csfl_sync::store::MergeOp;
use csfl_sync::wire;

fn args_empty() -> bool {
    std::env::args().len() <= 1
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            if args_empty() {
                eprint!("{}", HELP);
            }
            ExitCode::FAILURE
        }
    }
}

const HELP: &str = "csfl — csfl-sync tools

  csfl encode <file> [--link NAME] [--overhead PCT]
      Encode a file into fountain droplet frames, one hex frame per line.
      --overhead is extra repair droplets beyond the systematic set (default 25).
  csfl decode
      Read hex frames (one per line) on stdin; write the reconstructed object to stdout.
  csfl frames [--link NAME]
      Print one annotated example of every frame kind.
  csfl airtime --link NAME --bytes N
  csfl links
      List link profiles (SDU budget, block size, airtime of a full frame).
  csfl sim <scenario> [--seed N] [--json]
      Scenarios: static, scheduled, mules, loss-sweep, rx-sweep, links, lora-dr0, recipes
      recipes: the static workload with every object carried by a recipe
      (docs/RECIPES.md) instead of fountain droplets.
  csfl sim-sweep <loss|rx|links|schedule|recipes> [--seed N] [--json]
      schedule: scheduled listening at 10/5/2/1 % duty, drift 0 and 50 ppm
      recipes: the same object workload at recipe share 0, 25, 50 and 100 %
";

fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("encode") => cmd_encode(&args[1..]),
        Some("decode") => cmd_decode(),
        Some("frames") => cmd_frames(&args[1..]),
        Some("airtime") => cmd_airtime(&args[1..]),
        Some("links") => cmd_links(),
        Some("sim") => cmd_sim(&args[1..]),
        Some("sim-sweep") => cmd_sweep(&args[1..]),
        _ => {
            eprint!("{HELP}");
            Ok(())
        }
    }
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(line: &str) -> Result<Vec<u8>, String> {
    let s: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    if s.len() % 2 != 0 {
        return Err("odd-length hex line".into());
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn profile_from(args: &[String]) -> Result<LinkProfile, String> {
    match flag(args, "--link") {
        None => Ok(link::BLE_EXT_ADV),
        Some(n) => link::profile_by_name(n).ok_or_else(|| format!("unknown link '{n}'")),
    }
}

fn cmd_encode(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("encode needs a file path")?;
    let body = std::fs::read(path).map_err(|e| e.to_string())?;
    if body.is_empty() {
        return Err("file is empty".into());
    }
    if body.len() > u16::MAX as usize {
        return Err(format!("file is {} bytes; objects are limited to 64 KiB (chunk it)", body.len()));
    }
    let p = profile_from(args)?;
    let bs = if p.block_size() == 0 { 64 } else { p.block_size() };
    let overhead_pct: u32 = flag(args, "--overhead").map(|v| v.parse().map_err(|_| "bad --overhead")).transpose()?.unwrap_or(25);
    let enc = Encoder::<16>::new(&body, bs).map_err(|e| e.to_string())?;
    let k = enc.k();
    let total = k + (k * overhead_pct as usize + 99) / 100;
    eprintln!(
        "# object {} bytes, tag {:016x}, block {} → {} blocks (+{}% repair = {} droplets), link {} ({} B/frame max)",
        body.len(),
        enc.tag().0,
        bs,
        k,
        overhead_pct,
        total,
        p.name,
        p.app_bytes
    );
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    let mut block = [0u8; 192];
    let mut frame = [0u8; 260];
    for id in 0..total as u32 {
        enc.droplet(id, &mut block);
        let n = wire::build_droplet(&mut frame, 1, enc.tag().0, id, body.len() as u16, bs as u8, &block, wire::TTL_DEFAULT)
            .map_err(|e| format!("{e} (link SDU too small for block size {bs})"))?;
        writeln!(out, "{}", hex(&frame[..n])).map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())
}

fn cmd_decode() -> Result<(), String> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).map_err(|e| e.to_string())?;
    let mut dec: Option<Decoder<1024, 16, 192>> = None;
    let mut fed = 0;
    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bytes = unhex(line)?;
        let f = wire::parse(&bytes).map_err(|e| format!("bad frame: {e}"))?;
        let wire::Frame::Droplet { tag, id, obj_len, block_size, data, .. } = f else {
            return Err("frame is not a Droplet".into());
        };
        let d = dec.get_or_insert_with(|| Decoder::new(obj_len as usize, block_size as usize, csfl_sync::Tag(tag)).unwrap());
        if d.tag().0 != tag {
            return Err(format!("mixing droplets of two objects: {:016x} then {tag:016x}", d.tag().0));
        }
        match d.ingest(id, data).map_err(|e| e.to_string())? {
            Ingest::Complete => break,
            _ => fed += 1,
        }
    }
    let mut d = dec.ok_or("no droplet frames on input")?;
    if !d.is_complete() {
        return Err(format!("incomplete after {fed} droplets (rank {}/{}); need more", d.rank(), d.k()));
    }
    let mut body = vec![0u8; d.len()];
    let n = d.finish(&mut body).map_err(|e| format!("decode failed: {e:?}"))?;
    std::io::stdout().write_all(&body[..n]).map_err(|e| e.to_string())
}

fn cmd_frames(args: &[String]) -> Result<(), String> {
    let p = profile_from(args)?;
    let mut buf = [0u8; 260];
    fn show(label: &str, buf: &[u8], n: usize, p: &LinkProfile) {
        let f = wire::parse(&buf[..n]).expect("valid frame");
        println!(
            "{:<8} {:<7} {:>3} B  airtime {:>9} µs  {}",
            label,
            f.kind().name(),
            n,
            p.airtime_us(n),
            buf[..n].iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
    }
    let n = wire::build_beacon(&mut buf, 42, 1_700_000_000_000, 0x1234_5678_9ABC_DEF0).unwrap();
    show("beacon", &buf, n, &p);
    let n = wire::build_record(&mut buf, 42, 0x1001, 1_700_000_000_000u64 << 16, MergeOp::Or, &[0b1011_0101], wire::TTL_DEFAULT).unwrap();
    show("record", &buf, n, &p);
    let n = wire::build_record_indirect(&mut buf, 42, 0x1002, 1_700_000_000_001u64 << 16, 0xDEAD_BEEF_CAFE_F00D, wire::TTL_DEFAULT).unwrap();
    show("indirect", &buf, n, &p);
    let bs = if p.block_size() == 0 { 16 } else { p.block_size() };
    let data = [0xA5u8; 192];
    let n = wire::build_droplet(&mut buf, 42, 0xDEAD_BEEF_CAFE_F00D, 7, 4096, bs as u8, &data, wire::TTL_DEFAULT).unwrap();
    show("droplet", &buf, n, &p);
    let entries = [(0x1001u64, 1u64 << 40), (0xDEAD_BEEF_CAFE_F00Du64, 0), (0x1002, 2 << 40)];
    let (n, _) = wire::build_index(&mut buf, 42, &entries, wire::TTL_DEFAULT).unwrap();
    show("index", &buf, n, &p);
    let (n, _) = wire::build_want(&mut buf, 42, &[0x1003, 0x1004, 0x1005], wire::TTL_DEFAULT).unwrap();
    show("want", &buf, n, &p);
    // A recipe the built-in prior expands to a 4 KiB body; the tag is that
    // body's SHA-256, as for any object.
    let recipe = SeqPrior::encode(7, 4096, csfl_sync::recipe::SEQ_MODE_MODULO, 10);
    let mut body = vec![0u8; 4096];
    SeqPrior.expand(recipe.kind_params(), &mut body).unwrap();
    let n = wire::build_recipe(&mut buf, 42, csfl_sync::Tag::of(&body).0, 4096, recipe.as_bytes(), wire::TTL_DEFAULT).unwrap();
    show("recipe", &buf, n, &p);
    println!("\nframe layout: [ver|kind:1][flags:1][ttl:1][origin:4][body][crc16:2]");
    println!("flags: RELAY=0x80 INDIRECT=0x40 op(LWW=0,Max=1,Or=2)");
    Ok(())
}

fn cmd_airtime(args: &[String]) -> Result<(), String> {
    let p = profile_from(args)?;
    let n: usize = flag(args, "--bytes").ok_or("--bytes N required")?.parse().map_err(|_| "bad --bytes")?;
    println!("{} airtime for {} bytes: {} µs ({:.3} s)", p.name, n, p.airtime_us(n), p.airtime_us(n) as f64 / 1e6);
    Ok(())
}

fn cmd_links() -> Result<(), String> {
    println!("{:<20} {:>8} {:>6} {:>12} {:>14} {:>10}", "link", "app B", "block", "full-frame µs", "raw bit/s", "duty ‰");
    for p in link::PROFILES {
        let full = p.airtime_us(p.app_bytes as usize);
        println!(
            "{:<20} {:>8} {:>6} {:>12} {:>14} {:>10}",
            p.name,
            p.app_bytes,
            p.block_size(),
            full,
            p.raw_bps(),
            p.duty_cycle_permille
        );
    }
    Ok(())
}

fn cmd_sim(args: &[String]) -> Result<(), String> {
    let name = args.first().ok_or("sim needs a scenario name")?;
    let seed: u64 = flag(args, "--seed").map(|v| v.parse().map_err(|_| "bad --seed")).transpose()?.unwrap_or(1);
    let json = args.iter().any(|a| a == "--json");
    let diag = args.iter().any(|a| a == "--diag");
    let r = if diag {
        let mut cfg = scenarios::config(name).unwrap();
        cfg.seed = seed;
        if let Some(t) = flag(&args[1..], "--trace-tag") { cfg.trace_tag = Some(u64::from_str_radix(t.trim_start_matches("0x"), 16).map_err(|_| "bad tag")?); }
        let mut w = csfl_sim::World::new(cfg);
        w.run();
        let mut r = w.report(name);
        r.diagnosis = w.diagnose();
        r
    } else {
        scenarios::run(name, &|c| c.seed = seed)
    };
    if json {
        println!("{}", r.to_json());
    } else {
        println!("{}", r.table());
        if !r.diagnosis.is_empty() {
            println!("{}", r.diagnosis);
        }
    }
    Ok(())
}

fn cmd_sweep(args: &[String]) -> Result<(), String> {
    let which = args.first().ok_or("sim-sweep needs loss|rx|links|schedule|recipes")?;
    let seed: u64 = flag(args, "--seed").map(|v| v.parse().map_err(|_| "bad --seed")).transpose()?.unwrap_or(1);
    let json = args.iter().any(|a| a == "--json");
    let reports = match which.as_str() {
        "loss" => scenarios::loss_sweep(seed),
        "rx" => scenarios::rx_sweep(seed),
        "links" => scenarios::link_sweep(seed),
        "schedule" => scenarios::schedule_sweep(seed),
        "recipes" => scenarios::recipe_sweep(seed),
        _ => return Err(format!("unknown sweep '{which}'")),
    };
    if json {
        let items: Vec<String> = reports.iter().map(|r| r.to_json()).collect();
        println!("[{}]", items.join(","));
    } else {
        for r in &reports {
            println!("{}", r.table());
        }
    }
    Ok(())
}
