//! `csfl` — command-line tools for csfl-sync.
//!
//! ```text
//! csfl encode <file> [--link NAME] [--overhead PCT]   object → droplet frames (hex, one per line)
//! csfl encode <file> --split [BYTES]                large file → chunked frames + manifest lines
//! csfl decode                                       hex frames (stdin) → object (stdout)
//! csfl decode --reassemble OUT                      manifest + chunked frames → verified file
//! csfl frames [--link NAME]                         annotated example frames of every kind
//! csfl airtime --link NAME --bytes N                airtime for a frame
//! csfl sim <scenario> [--seed N] [--json]           run a simulator scenario
//! csfl sim-sweep loss|rx|links|schedule|recipes [--seed N] [--json]  parameter sweeps
//! csfl links                                        list link profiles
//! csfl hlc now|stamp|seq|compare|wire …             hybrid logical clock helpers
//! ```

use std::io::{Read, Write};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use csfl_sim::scenarios;
use csfl_sync::clock::{Hlc, MAX_PHYSICAL_MS};
use csfl_sync::fountain::{Decoder, Encoder, Ingest, MAX_BLOCKS};
use csfl_sync::hash::sha256;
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
      An object is at most min(65535, 1024 x block_size) bytes; bigger files
      need --split (or a link with larger blocks).
  csfl encode <file> --split [BYTES] [--link NAME] [--overhead PCT]
      Chunk a file that does not fit one object, at BYTES per chunk (default:
      the link's own ceiling). Emits one object per chunk plus manifest lines
      ('# csfl-split 1 bytes … chunks … sha256 …' and '# chunk i of n …'),
      which csfl decode --reassemble verifies. The wire format is unchanged.
  csfl decode
      Read hex frames (one per line) on stdin; write the reconstructed object to stdout.
  csfl decode --reassemble OUT
      Read a --split stream (manifest + frames) on stdin and write the whole
      file to OUT, checking every chunk tag and the SHA-256 of the result.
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
  csfl hlc now|stamp|seq|compare|wire
      Hybrid logical clock helpers (csfl-sync is the account's HLC reference;
      wire spec + KAT schema csfl-hlc-kat/v1 in the clock module docs).
";

const HLC_HELP: &str = "csfl hlc — hybrid logical clock helpers (reference: csfl-sync clock module)

  csfl hlc now [--node N]
      Stamp the current unix time: prints '<phys>.<logical>@<node>', the raw
      wall (dec/hex) and the 12-byte canonical wire encoding (hex).
  csfl hlc stamp --phys MS [--logical L] [--node N]
      Canonical stamp from explicit parts (no system clock; KAT-friendly).
  csfl hlc seq --phys MS [--count N] [--node N]
      N strictly increasing stamps at one physical millisecond (default 4).
  csfl hlc compare A B
      Order two '<phys>.<logical>@<node>' stamps: which is newer (the LWW
      winner) and both wire encodings.
  csfl hlc wire <24 hex chars>
      Decode a 12-byte wire encoding (wall u64 LE, node u32 LE).
";

fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("encode") => cmd_encode(&args[1..]),
        Some("decode") => cmd_decode(&args[1..]),
        Some("frames") => cmd_frames(&args[1..]),
        Some("airtime") => cmd_airtime(&args[1..]),
        Some("links") => cmd_links(),
        Some("sim") => cmd_sim(&args[1..]),
        Some("sim-sweep") => cmd_sweep(&args[1..]),
        Some("hlc") => cmd_hlc(&args[1..]),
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

/// Largest body one object can carry: the `u16` length field on the wire. That
/// is 65535 bytes — a byte less than 64 KiB, so "64 KiB" is not the limit.
const WIRE_MAX_OBJ: usize = u16::MAX as usize;

/// Effective object ceiling on a link: the smaller of the `u16` wire length and
/// the fountain code's block budget, `MAX_BLOCKS × block_size` (so
/// `lora-eu868-dr0`, with 8-byte blocks, tops out at 8192 bytes).
fn object_cap(block_size: usize) -> usize {
    WIRE_MAX_OBJ.min(MAX_BLOCKS * block_size.max(1))
}

/// Over-limit error: both caps, the size in hand, and the way out.
fn too_big(len: usize, block_size: usize, link: &str) -> String {
    let cap = object_cap(block_size);
    format!(
        "file is {len} bytes, which does not fit one object: the u16 wire length allows {WIRE_MAX_OBJ} bytes and link {link} (block size {block_size}) caps an object at {cap} bytes = min({WIRE_MAX_OBJ}, {MAX_BLOCKS} x {block_size}); split it (csfl encode --split) or use a link with larger blocks"
    )
}

/// Encode one object body as droplet frames, one hex frame per line on `out`.
fn emit_object(out: &mut impl Write, body: &[u8], p: &LinkProfile, bs: usize, overhead_pct: u32) -> Result<(), String> {
    debug_assert!(body.len() <= WIRE_MAX_OBJ, "caller must enforce the object cap first");
    let enc = Encoder::<16>::new(body, bs).map_err(|e| e.to_string())?;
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
    let mut block = [0u8; 192];
    let mut frame = [0u8; 260];
    for id in 0..total as u32 {
        enc.droplet(id, &mut block);
        let n = wire::build_droplet(&mut frame, 1, enc.tag().0, id, body.len() as u16, bs as u8, &block, wire::TTL_DEFAULT)
            .map_err(|e| format!("{e} (link SDU too small for block size {bs})"))?;
        writeln!(out, "{}", hex(&frame[..n])).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The file argument: the first token that is neither a flag nor a flag's
/// value, so `encode FILE --split` and `encode --split FILE` both work.
fn positional(args: &[String]) -> Option<&str> {
    let value_flags = ["--link", "--overhead", "--split"];
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if value_flags.contains(&a) {
            if let Some(v) = args.get(i + 1) {
                let is_value = !v.starts_with('-') && (a != "--split" || v.parse::<usize>().is_ok());
                if is_value {
                    i += 2;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(a);
    }
    None
}

fn cmd_encode(args: &[String]) -> Result<(), String> {
    let path = positional(args).ok_or("encode needs a file path")?;
    let body = std::fs::read(path).map_err(|e| e.to_string())?;
    if body.is_empty() {
        return Err("file is empty".into());
    }
    let p = profile_from(args)?;
    let bs = if p.block_size() == 0 { 64 } else { p.block_size() };
    let overhead_pct: u32 = flag(args, "--overhead").map(|v| v.parse().map_err(|_| "bad --overhead")).transpose()?.unwrap_or(25);
    let cap = object_cap(bs);
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    if !args.iter().any(|a| a == "--split") {
        if body.len() > cap {
            return Err(too_big(body.len(), bs, p.name));
        }
        emit_object(&mut out, &body, &p, bs, overhead_pct)?;
        return out.flush().map_err(|e| e.to_string());
    }
    // --split [BYTES]: chunk at the link's ceiling, or at a smaller requested size.
    let chunk = match flag(args, "--split") {
        Some(v) => match v.parse::<usize>() {
            Ok(0) => return Err("--split needs a chunk size of at least 1 byte".into()),
            Ok(n) => n.min(cap),
            Err(_) => cap,
        },
        None => cap,
    };
    let n = body.len().div_ceil(chunk);
    writeln!(
        out,
        "# csfl-split 1 bytes={} chunks={} chunk_bytes={} sha256={}",
        body.len(),
        n,
        chunk,
        hex(&sha256(&body))
    )
    .map_err(|e| e.to_string())?;
    for (i, part) in body.chunks(chunk).enumerate() {
        writeln!(out, "# chunk {i} of {n} bytes={} tag={:016x}", part.len(), csfl_sync::Tag::of(part).0)
            .map_err(|e| e.to_string())?;
        emit_object(&mut out, part, &p, bs, overhead_pct)?;
    }
    out.flush().map_err(|e| e.to_string())
}

fn cmd_decode(args: &[String]) -> Result<(), String> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).map_err(|e| e.to_string())?;
    match flag(args, "--reassemble") {
        Some(path) => reassemble(&input, path),
        None => single_object(&input),
    }
}

/// The single-object path: every droplet on stdin belongs to one object.
fn single_object(input: &str) -> Result<(), String> {
    // ~400 KiB, so it lives on the heap.
    let mut dec: Option<Box<Decoder<1024, 16, 192>>> = None;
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
        let d = dec.get_or_insert_with(|| Box::new(Decoder::new(obj_len as usize, block_size as usize, csfl_sync::Tag(tag)).unwrap()));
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

/// `csfl decode --reassemble`: consume a `csfl encode --split` stream —
/// manifest comment lines plus hex frames — and write the whole file to `path`,
/// checking every chunk tag and the SHA-256 of the result. Chunks arrive in
/// manifest order and the frames are ordinary droplets: the wire format is
/// untouched.
fn reassemble(input: &str, path: &str) -> Result<(), String> {
    let mut out: Vec<u8> = Vec::new();
    let mut said_bytes: Option<usize> = None;
    let mut said_sha: Option<[u8; 32]> = None;
    let mut said_chunks = 0usize;
    let mut done = 0usize;
    let mut want: Option<(usize, u64)> = None;
    let mut cur: Option<Box<Decoder<1024, 16, 192>>> = None;
    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(m) = line.strip_prefix('#') {
            let m = m.trim();
            if let Some(rest) = m.strip_prefix("csfl-split") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                for tok in toks {
                    if let Some(v) = tok.strip_prefix("bytes=") {
                        said_bytes = Some(v.parse().map_err(|_| "csfl-split: bad bytes")?);
                    } else if let Some(v) = tok.strip_prefix("chunks=") {
                        said_chunks = v.parse().unwrap_or(0);
                    } else if let Some(v) = tok.strip_prefix("sha256=") {
                        said_sha = Some(parse_sha(v)?);
                    }
                }
            } else if let Some(rest) = m.strip_prefix("chunk ") {
                drain_chunk(&mut out, &mut cur, &want, &mut done)?;
                want = Some(parse_chunk_line(rest)?);
            } else if !m.starts_with("object") {
                return Err(format!("unrecognised manifest line: {m}"));
            }
            continue;
        }
        let bytes = unhex(line)?;
        let f = wire::parse(&bytes).map_err(|e| format!("bad frame: {e}"))?;
        let wire::Frame::Droplet { tag, id, obj_len, block_size, data, .. } = f else {
            return Err("frame is not a Droplet".into());
        };
        if let Some((_, t)) = want {
            if t != tag {
                return Err(format!("chunk frame tag {tag:016x} does not match the manifest tag {t:016x}"));
            }
        }
        let d = cur.get_or_insert_with(|| Box::new(Decoder::new(obj_len as usize, block_size as usize, csfl_sync::Tag(tag)).unwrap()));
        d.ingest(id, data).map_err(|e| e.to_string())?;
    }
    drain_chunk(&mut out, &mut cur, &want, &mut done)?;
    if want.is_none() && said_chunks == 0 {
        return Err("no csfl-split manifest on input: encode with --split, or drop --reassemble".into());
    }
    if said_chunks != done {
        return Err(format!("reassembled {done} of {said_chunks} chunks: the stream is incomplete"));
    }
    if let Some(n) = said_bytes {
        if out.len() != n {
            return Err(format!("reassembled {} bytes, manifest says {n}", out.len()));
        }
    }
    let got = sha256(&out);
    if let Some(w) = said_sha {
        if got != w {
            return Err(format!("sha256 mismatch: got {}, manifest says {}", hex(&got), hex(&w)));
        }
    }
    std::fs::write(path, &out).map_err(|e| e.to_string())?;
    eprintln!("reassembled {} bytes from {done} chunk(s) -> {path} (sha256 {})", out.len(), hex(&got));
    Ok(())
}

/// Finish the chunk in progress: check it decoded, check it against its
/// manifest line, and append its bytes to `out`.
fn drain_chunk(
    out: &mut Vec<u8>,
    cur: &mut Option<Box<Decoder<1024, 16, 192>>>,
    want: &Option<(usize, u64)>,
    done: &mut usize,
) -> Result<(), String> {
    let Some(mut d) = cur.take() else {
        return Ok(());
    };
    if !d.is_complete() {
        return Err(format!("chunk incomplete after its frames: rank {}/{}; feed more droplets", d.rank(), d.k()));
    }
    let mut body = vec![0u8; d.len()];
    let n = d.finish(&mut body).map_err(|e| format!("decode failed: {e:?}"))?;
    if let Some((len, tag)) = *want {
        if n != len {
            return Err(format!("chunk decoded to {n} bytes, manifest says {len}"));
        }
        if d.tag().0 != tag {
            return Err(format!("chunk tag {:016x}, manifest says {tag:016x}", d.tag().0));
        }
    }
    out.extend_from_slice(&body[..n]);
    *done += 1;
    Ok(())
}

/// `<i> of <n> bytes=<len> tag=<hex>` from a `# chunk` manifest line.
fn parse_chunk_line(rest: &str) -> Result<(usize, u64), String> {
    let mut len: Option<usize> = None;
    let mut tag: Option<u64> = None;
    for tok in rest.split_whitespace() {
        if let Some(v) = tok.strip_prefix("bytes=") {
            len = Some(v.parse().map_err(|_| "chunk line: bad byte count".to_string())?);
        } else if let Some(v) = tok.strip_prefix("tag=") {
            tag = Some(u64::from_str_radix(v, 16).map_err(|_| "chunk line: bad tag".to_string())?);
        }
    }
    let len = len.ok_or_else(|| "chunk line: no byte count".to_string())?;
    let tag = tag.ok_or_else(|| "chunk line: no tag".to_string())?;
    Ok((len, tag))
}

/// 64 hex characters → 32 bytes.
fn parse_sha(v: &str) -> Result<[u8; 32], String> {
    if v.len() != 64 {
        return Err("sha256 in manifest must be 64 hex characters".into());
    }
    let mut d = [0u8; 32];
    for (i, b) in d.iter_mut().enumerate() {
        *b = u8::from_str_radix(&v[2 * i..2 * i + 2], 16).map_err(|_| "bad sha256 hex in manifest")?;
    }
    Ok(d)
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
    // The CLI builds csfl-sync with `canfd`, so the opt-in CAN FD profile is
    // listed after the eight shipped radio profiles.
    for p in link::PROFILES.into_iter().chain([link::CAN_FD_500K_2M]) {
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

// ---------------------------------------------------------------------------
// hlc
// ---------------------------------------------------------------------------

/// Parse a numeric flag (`--phys`, `--count`, …) as u64.
fn num_flag(args: &[String], name: &str) -> Result<Option<u64>, String> {
    match flag(args, name) {
        None => Ok(None),
        Some(v) => v.parse::<u64>().map(Some).map_err(|_| format!("bad {name}: {v:?}")),
    }
}

/// `--node` as u32, default 0.
fn node_flag(args: &[String]) -> Result<u32, String> {
    let n = num_flag(args, "--node")?.unwrap_or(0);
    u32::try_from(n).map_err(|_| "--node must fit in u32".into())
}

/// The canonical rendering of one stamp: display form, raw wall, node, wire.
fn render_stamp(h: Hlc) -> String {
    format!(
        "stamp  {h}\nwall   {} (0x{:016x})\nnode   {}\nwire   {}",
        h.wall,
        h.wall,
        h.node,
        hex(&h.to_wire())
    )
}

/// `count` strictly increasing stamps at one physical millisecond.
fn seq_stamps(phys_ms: u64, count: usize, node: u32) -> Vec<Hlc> {
    let mut c = Hlc::new(node);
    (0..count).map(|_| c.now(phys_ms)).collect()
}

/// The canonical rendering of a stamp comparison.
fn render_compare(a: Hlc, b: Hlc) -> String {
    use core::cmp::Ordering;
    let op = match a.cmp(&b) {
        Ordering::Less => "<",
        Ordering::Equal => "==",
        Ordering::Greater => ">",
    };
    let newer = match (a.is_newer_than(b), b.is_newer_than(a)) {
        (true, false) => format!("{a} is newer (the LWW winner)"),
        (false, true) => format!("{b} is newer (the LWW winner)"),
        _ => "neither is newer (identical stamps)".to_string(),
    };
    format!(
        "A      {a}\nB      {b}\nA {op} B\n{newer}\nwire A {}\nwire B {}",
        hex(&a.to_wire()),
        hex(&b.to_wire())
    )
}

fn cmd_hlc(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("now") => {
            let node = node_flag(args)?;
            let phys = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_millis() as u64;
            let h = Hlc::new(node).now(phys);
            println!("phys   {phys} ms since the unix epoch");
            println!("{}", render_stamp(h));
            Ok(())
        }
        Some("stamp") => {
            let phys = num_flag(args, "--phys")?.ok_or("stamp needs --phys MS")?;
            let logical = num_flag(args, "--logical")?.unwrap_or(0);
            let logical = u16::try_from(logical).map_err(|_| "--logical must fit in 16 bits")?;
            let node = node_flag(args)?;
            if phys > MAX_PHYSICAL_MS {
                eprintln!("note: --phys exceeds the 47-bit field; masked to {}", phys & MAX_PHYSICAL_MS);
            }
            println!("{}", render_stamp(Hlc::from_parts(phys, logical, node)));
            Ok(())
        }
        Some("seq") => {
            let phys = num_flag(args, "--phys")?.ok_or("seq needs --phys MS")?;
            let count = num_flag(args, "--count")?.unwrap_or(4) as usize;
            if count == 0 || count > 4096 {
                return Err("--count must be 1..=4096".into());
            }
            let node = node_flag(args)?;
            for (i, h) in seq_stamps(phys, count, node).iter().enumerate() {
                println!("{i:>4}  {h}  wire {}", hex(&h.to_wire()));
            }
            Ok(())
        }
        Some("compare") => {
            let rest = &args[1..];
            let err = || "compare needs two stamps: csfl hlc compare '<phys>.<logical>@<node>' '<phys>.<logical>@<node>'".to_string();
            let a = rest.first().ok_or_else(err)?;
            let b = rest.get(1).ok_or_else(err)?;
            let hint = |s: &str| format!("cannot parse {s:?}: expected <phys>.<logical:5 digits>@<node>");
            let a = Hlc::parse_display(a).ok_or_else(|| hint(a))?;
            let b = Hlc::parse_display(b).ok_or_else(|| hint(b))?;
            println!("{}", render_compare(a, b));
            Ok(())
        }
        Some("wire") => {
            let s = args.get(1).ok_or("wire needs 24 hex characters (12 bytes)")?;
            let bytes = unhex(s)?;
            let arr: [u8; 12] = bytes
                .try_into()
                .map_err(|_| "wire encoding is exactly 12 bytes (24 hex characters)".to_string())?;
            println!("{}", render_stamp(Hlc::from_wire(arr)));
            Ok(())
        }
        Some(other) => Err(format!("unknown hlc subcommand '{other}'\n\n{HLC_HELP}")),
        None => {
            eprint!("{HLC_HELP}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Caps measured by fleet quest 420 (r2-t1) on the shipped profiles: the
    /// wire limit is the u16 length (65535), not 64 KiB, and small-block links
    /// hit the 1024-block budget first.
    #[test]
    fn object_cap_is_min_of_wire_length_and_block_budget() {
        assert_eq!(WIRE_MAX_OBJ, 65535, "the cap is the u16 field, not 64 KiB");
        assert_eq!(WIRE_MAX_OBJ, 64 * 1024 - 1);
        assert_eq!(object_cap(192), 65535, "ble-ext-adv and friends");
        assert_eq!(object_cap(64), 65535, "1024 x 64 = 65536 is still capped by u16");
        assert_eq!(object_cap(8), 8192, "lora-eu868-dr0");
        let dr0 = link::profile_by_name("lora-eu868-dr0").expect("dr0 profile");
        assert_eq!(dr0.block_size(), 8);
        assert_eq!(object_cap(dr0.block_size()), 8192);
        let dr5 = link::profile_by_name("lora-eu868-dr5").expect("dr5 profile");
        assert_eq!(object_cap(dr5.block_size()), 65535);
    }

    #[test]
    fn over_limit_message_is_exact_and_actionable() {
        let e = too_big(66560, 192, "ble-ext-adv");
        assert!(e.contains("66560 bytes"), "{e}");
        assert!(e.contains("65535"), "{e}");
        assert!(e.contains("min(65535, 1024 x 192)"), "{e}");
        assert!(e.contains("--split"), "{e}");
        assert!(!e.contains("64 KiB"), "the old wording was wrong: {e}");
        let dr0 = too_big(64512, 8, "lora-eu868-dr0");
        assert!(dr0.contains("8192 bytes"), "{dr0}");
    }

    #[test]
    fn splitting_a_63_kib_file_at_the_cap_keeps_every_byte() {
        // 420's 63 KiB roundtrip file is over dr0's ceiling; chunking at the
        // cap keeps every byte and leaves each chunk encodable.
        let cap = object_cap(8);
        let data = vec![7u8; 63 * 1024];
        let sizes: Vec<usize> = data.chunks(cap).map(|c| c.len()).collect();
        assert_eq!(sizes.iter().sum::<usize>(), 63 * 1024);
        assert_eq!(sizes.len(), 8);
        assert!(sizes.iter().all(|s| *s <= cap && *s <= WIRE_MAX_OBJ));
    }

    /// `--split` may come before or after the file; the path must not be
    /// mistaken for a flag value (it was, briefly, in 0.2.0 development).
    #[test]
    fn file_argument_survives_flag_order() {
        let cases: Vec<Vec<String>> = [
            ["big.bin"].as_slice(),
            &["big.bin", "--split"],
            &["--split", "big.bin"],
            &["--split", "50000", "big.bin"],
            &["--link", "lora-eu868-dr0", "big.bin", "--overhead", "40"],
            &["--split"],
        ]
        .iter()
        .map(|c| c.iter().map(|s| s.to_string()).collect())
        .collect();
        let got: Vec<Option<&str>> = cases.iter().map(|c| positional(c)).collect();
        assert_eq!(
            got,
            vec![Some("big.bin"), Some("big.bin"), Some("big.bin"), Some("big.bin"), Some("big.bin"), None]
        );
    }

    /// End-to-end contract for the manifest format: the `--split` lines plus
    /// systematic droplets must reassemble, tag-check and hash-check.
    #[test]
    fn split_stream_reassembles_and_verifies() {
        let bs = 8usize;
        let cap = object_cap(bs);
        let body: Vec<u8> = (0..20000usize).map(|i| (i % 251) as u8).collect();
        let n = body.len().div_ceil(cap);
        let mut stream = format!(
            "# csfl-split 1 bytes={} chunks={n} chunk_bytes={cap} sha256={}\n",
            body.len(),
            hex(&sha256(&body))
        );
        for (i, part) in body.chunks(cap).enumerate() {
            stream.push_str(&format!("# chunk {i} of {n} bytes={} tag={:016x}\n", part.len(), csfl_sync::Tag::of(part).0));
            let enc = Encoder::<16>::new(part, bs).unwrap();
            let mut blk = vec![0u8; bs];
            let mut frame = vec![0u8; 260];
            for id in 0..enc.k() as u32 {
                enc.droplet(id, &mut blk);
                let m = wire::build_droplet(&mut frame, 1, enc.tag().0, id, part.len() as u16, bs as u8, &blk, wire::TTL_DEFAULT)
                    .unwrap();
                stream.push_str(&hex(&frame[..m]));
                stream.push('\n');
            }
        }
        let path = std::env::temp_dir().join(format!("csfl-reassemble-{}.bin", std::process::id()));
        let r = reassemble(&stream, &path.display().to_string());
        let got = std::fs::read(&path);
        let _ = std::fs::remove_file(&path);
        r.expect("reassemble should succeed");
        assert_eq!(got.expect("output file should exist"), body);
    }

    /// `csfl hlc` renderers must agree with the frozen KAT fixture
    /// (tests/kat/hlc-kat-v1.json in the lib crate, schema csfl-hlc-kat/v1).
    #[test]
    fn hlc_renderers_match_the_kat_fixture() {
        let h = Hlc::from_parts(1000, 0, 7);
        let s = render_stamp(h);
        assert!(s.contains("1000.00000@7"), "{s}");
        assert!(s.contains("wall   65536000"), "{s}");
        assert!(s.contains("0000e8030000000007000000"), "{s}");
        let max = Hlc { wall: (MAX_PHYSICAL_MS << 16) | 65535, node: u32::MAX };
        assert!(render_stamp(max).contains("ffffffffffffff7fffffffff"), "{}", render_stamp(max));
        // compare vectors (cmp-13: node breaks the tie; cmp-14: wall beats node).
        let (a, b) = (Hlc::from_parts(100, 0, 7), Hlc::from_parts(100, 0, 9));
        let c = render_compare(a, b);
        assert!(c.contains("A < B"), "{c}");
        assert!(c.contains("100.00000@9 is newer"), "{c}");
        let c = render_compare(Hlc::from_parts(100, 1, 1), b);
        assert!(c.contains("A > B"), "{c}");
        assert!(c.contains("100.00001@1 is newer"), "{c}");
        let c = render_compare(a, a);
        assert!(c.contains("A == B") && c.contains("neither is newer"), "{c}");
    }

    #[test]
    fn hlc_seq_is_strictly_increasing() {
        let s = seq_stamps(1000, 4, 1);
        assert!(s.windows(2).all(|p| p[0] < p[1]));
        let walls: Vec<u64> = s.iter().map(|h| h.wall).collect();
        // Fixture vector seq-09: four stamps in one millisecond.
        assert_eq!(walls, vec![65536000, 65536001, 65536002, 65536003]);
        assert_eq!(s[3].logical(), 3);
    }

    #[test]
    fn hlc_wire_decode_round_trips() {
        let h = Hlc::from_parts(1700000000000, 42, 7);
        let bytes = h.to_wire().to_vec();
        let arr: [u8; 12] = bytes.clone().try_into().unwrap();
        assert_eq!(Hlc::from_wire(arr), h);
        assert_eq!(hex(&bytes).len(), 24);
        assert_eq!(unhex(&hex(&bytes)).unwrap(), bytes);
    }

    /// A malformed or truncated manifest must be refused, never silently
    /// written out short.
    #[test]
    fn bad_manifest_is_refused() {
        let path = std::env::temp_dir().join(format!("csfl-bad-manifest-{}.bin", std::process::id()));
        let p = path.display().to_string();
        let e = reassemble("# csfl-split 1 bytes=8 chunks=1 sha256=deadbeef\n", &p).unwrap_err();
        assert!(e.contains("64 hex"), "{e}");
        let e2 = reassemble(
            "# csfl-split 1 bytes=8 chunks=1 sha256=0000000000000000000000000000000000000000000000000000000000000000\n",
            &p,
        )
        .unwrap_err();
        assert!(e2.contains("incomplete"), "{e2}");
        assert!(!path.exists(), "nothing must be written on failure");
    }
}
