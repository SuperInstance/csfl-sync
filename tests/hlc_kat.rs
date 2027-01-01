//! Known-answer tests for the hybrid logical clock, against the frozen
//! fixture `tests/kat/hlc-kat-v1.json` (schema `csfl-hlc-kat/v1`).
//!
//! The fixture is the account's HLC reference KAT set (see the `clock` module
//! docs): other crates — `bare-lattice`, `plato-room-core`, or anything else
//! claiming wire-compatible stamps — check themselves against these vectors.
//! It is regenerated only by the `#[ignore]`d `regenerate_fixture` test below,
//! which derives every expected value from the live implementation; the
//! committed file is never hand-edited.
//!
//! Parsing uses a tiny JSON reader instead of serde, because the crate (and
//! therefore its test surface) stays zero-dependency.

use std::collections::BTreeMap;
use std::path::PathBuf;

use csfl_sync::clock::{Hlc, MAX_PHYSICAL_MS, WIRE_LEN};

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/kat/hlc-kat-v1.json")
}

// ---------------------------------------------------------------------------
// Minimal JSON (objects, arrays, strings, integers, bools, null)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn get(&self, key: &str) -> &Json {
        match self {
            Json::Obj(m) => m.get(key).unwrap_or_else(|| panic!("missing key {key:?}")),
            other => panic!("expected object for {key:?}, got {other:?}"),
        }
    }
    fn u64(&self) -> u64 {
        match self {
            Json::Num(n) if *n >= 0 => *n as u64,
            other => panic!("expected non-negative integer, got {other:?}"),
        }
    }
    fn u32(&self) -> u32 {
        let v = self.u64();
        assert!(v <= u32::MAX as u64, "value {v} exceeds u32");
        v as u32
    }
    fn u16(&self) -> u16 {
        let v = self.u64();
        assert!(v <= u16::MAX as u64, "value {v} exceeds u16");
        v as u16
    }
    fn string(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected string, got {other:?}"),
        }
    }
    fn boolean(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            other => panic!("expected bool, got {other:?}"),
        }
    }
    fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            other => panic!("expected array, got {other:?}"),
        }
    }
}

fn parse_json(input: &str) -> Json {
    let b: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    let v = value(&b, &mut i);
    skip_ws(&b, &mut i);
    assert_eq!(i, b.len(), "trailing characters at offset {i}");
    v
}

fn skip_ws(b: &[char], i: &mut usize) {
    while *i < b.len() && b[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

fn value(b: &[char], i: &mut usize) -> Json {
    skip_ws(b, i);
    match b.get(*i) {
        Some('{') => object(b, i),
        Some('[') => array(b, i),
        Some('"') => Json::Str(string(b, i)),
        Some('t') => literal(b, i, "true", Json::Bool(true)),
        Some('f') => literal(b, i, "false", Json::Bool(false)),
        Some('n') => literal(b, i, "null", Json::Null),
        Some(c) if *c == '-' || c.is_ascii_digit() => number(b, i),
        other => panic!("unexpected token {other:?} at offset {}", *i),
    }
}

fn literal(b: &[char], i: &mut usize, word: &str, v: Json) -> Json {
    let w: Vec<char> = word.chars().collect();
    assert!(b[*i..].starts_with(&w), "bad literal at offset {}", *i);
    *i += w.len();
    v
}

fn object(b: &[char], i: &mut usize) -> Json {
    assert_eq!(b[*i], '{');
    *i += 1;
    let mut m = BTreeMap::new();
    skip_ws(b, i);
    if b.get(*i) == Some(&'}') {
        *i += 1;
        return Json::Obj(m);
    }
    loop {
        skip_ws(b, i);
        assert_eq!(b[*i], '"', "expected key at offset {}", *i);
        let k = string(b, i);
        skip_ws(b, i);
        assert_eq!(b[*i], ':');
        *i += 1;
        let v = value(b, i);
        m.insert(k, v);
        skip_ws(b, i);
        match b[*i] {
            ',' => *i += 1,
            '}' => {
                *i += 1;
                return Json::Obj(m);
            }
            c => panic!("expected , or }} at offset {i}, got {c:?}"),
        }
    }
}

fn array(b: &[char], i: &mut usize) -> Json {
    assert_eq!(b[*i], '[');
    *i += 1;
    let mut a = Vec::new();
    skip_ws(b, i);
    if b.get(*i) == Some(&']') {
        *i += 1;
        return Json::Arr(a);
    }
    loop {
        a.push(value(b, i));
        skip_ws(b, i);
        match b[*i] {
            ',' => *i += 1,
            ']' => {
                *i += 1;
                return Json::Arr(a);
            }
            c => panic!("expected , or ] at offset {i}, got {c:?}"),
        }
    }
}

fn string(b: &[char], i: &mut usize) -> String {
    assert_eq!(b[*i], '"');
    *i += 1;
    let mut s = String::new();
    loop {
        let c = b[*i];
        *i += 1;
        match c {
            '"' => return s,
            '\\' => {
                let e = b[*i];
                *i += 1;
                match e {
                    '"' => s.push('"'),
                    '\\' => s.push('\\'),
                    '/' => s.push('/'),
                    'n' => s.push('\n'),
                    't' => s.push('\t'),
                    'r' => s.push('\r'),
                    'b' => s.push('\u{8}'),
                    'f' => s.push('\u{c}'),
                    'u' => {
                        let hex: String = b[*i..*i + 4].iter().collect();
                        *i += 4;
                        let cp = u32::from_str_radix(&hex, 16).expect("bad \\u escape");
                        s.push(char::from_u32(cp).expect("bad code point"));
                    }
                    other => panic!("bad escape \\{other}"),
                }
            }
            _ => s.push(c),
        }
    }
}

fn number(b: &[char], i: &mut usize) -> Json {
    let start = *i;
    if b.get(*i) == Some(&'-') {
        *i += 1;
    }
    while matches!(b.get(*i), Some(c) if c.is_ascii_digit()) {
        *i += 1;
    }
    let s: String = b[start..*i].iter().collect();
    Json::Num(
        s.parse::<i64>()
            .unwrap_or_else(|_| panic!("bad number {s:?}")),
    )
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn hlc_kat_v1_fixture_matches_the_implementation() {
    let text = std::fs::read_to_string(fixture_path())
        .expect("tests/kat/hlc-kat-v1.json must exist; run `cargo test --test hlc_kat -- --ignored` to regenerate");
    let root = parse_json(&text);
    assert_eq!(root.get("schema").string(), "csfl-hlc-kat/v1");
    let vectors = root.get("vectors").arr();
    let mut checked = 0usize;
    for v in vectors {
        let id = v.get("id").string().to_string();
        match v.get("op").string() {
            "from_parts" => {
                let h = Hlc::from_parts(
                    v.get("ms").u64(),
                    v.get("logical").u16(),
                    v.get("node").u32(),
                );
                assert_eq!(h.wall, v.get("wall").u64(), "{id}: wall");
                assert_eq!(h.node, v.get("node_out").u32(), "{id}: node");
            }
            "now" => {
                let mut c = Hlc {
                    wall: v.get("clock_wall").u64(),
                    node: v.get("node").u32(),
                };
                let got = c.now(v.get("phys").u64());
                assert_eq!(got.wall, v.get("wall").u64(), "{id}: stamp wall");
                assert_eq!(c.wall, v.get("wall").u64(), "{id}: clock wall");
            }
            "now_seq" => {
                let mut c = Hlc {
                    wall: v.get("clock_wall").u64(),
                    node: v.get("node").u32(),
                };
                let want = v.get("walls").arr();
                assert_eq!(want.len(), v.get("count").u64() as usize, "{id}: count");
                for w in want {
                    let got = c.now(v.get("phys").u64());
                    assert_eq!(got.wall, w.u64(), "{id}: seq wall");
                }
                // Strict monotonicity is the contract.
                let walls: Vec<u64> = want.iter().map(|w| w.u64()).collect();
                assert!(
                    walls.windows(2).all(|p| p[0] < p[1]),
                    "{id}: not increasing"
                );
            }
            "observe" => {
                let mut c = Hlc {
                    wall: v.get("clock_wall").u64(),
                    node: v.get("node").u32(),
                };
                let remote = Hlc {
                    wall: v.get("remote_wall").u64(),
                    node: v.get("remote_node").u32(),
                };
                c.observe(remote);
                let got = c.now(v.get("phys").u64());
                assert_eq!(got.wall, v.get("wall").u64(), "{id}: wall after observe");
                assert!(
                    got > remote,
                    "{id}: must be strictly newer than the remote stamp"
                );
            }
            "compare" => {
                let a = Hlc {
                    wall: v.get("a_wall").u64(),
                    node: v.get("a_node").u32(),
                };
                let b = Hlc {
                    wall: v.get("b_wall").u64(),
                    node: v.get("b_node").u32(),
                };
                let want = match v.get("ordering").string() {
                    "lt" => core::cmp::Ordering::Less,
                    "eq" => core::cmp::Ordering::Equal,
                    "gt" => core::cmp::Ordering::Greater,
                    o => panic!("{id}: bad ordering {o:?}"),
                };
                assert_eq!(a.cmp(&b), want, "{id}: cmp");
                assert_eq!(
                    a.is_newer_than(b),
                    v.get("a_newer").boolean(),
                    "{id}: is_newer_than"
                );
            }
            "display" => {
                let h = Hlc {
                    wall: v.get("wall").u64(),
                    node: v.get("node").u32(),
                };
                assert_eq!(format!("{h}"), v.get("text").string(), "{id}: display");
            }
            "parse_display" => {
                let got = Hlc::parse_display(v.get("text").string());
                if v.get("valid").boolean() {
                    let h = got.unwrap_or_else(|| panic!("{id}: should parse"));
                    assert_eq!(h.wall, v.get("wall").u64(), "{id}: wall");
                    assert_eq!(h.node, v.get("node").u32(), "{id}: node");
                } else {
                    assert!(got.is_none(), "{id}: should not parse, got {got:?}");
                }
            }
            "wire" => {
                let h = Hlc {
                    wall: v.get("wall").u64(),
                    node: v.get("node").u32(),
                };
                let w = h.to_wire();
                assert_eq!(w.len(), WIRE_LEN);
                assert_eq!(hex(&w), v.get("hex").string(), "{id}: wire hex");
                assert_eq!(Hlc::from_wire(w), h, "{id}: wire round-trip");
            }
            op => panic!("{id}: unknown op {op:?}"),
        }
        checked += 1;
    }
    assert!(
        checked >= 30,
        "fixture should pin at least 30 vectors, found {checked}"
    );
    println!("csfl-hlc-kat/v1: {checked} vectors verified");
}

// ---------------------------------------------------------------------------
// Generator (the only sanctioned way to change the fixture)
// ---------------------------------------------------------------------------

fn jstr(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            _ => o.push(c),
        }
    }
    o.push('"');
    o
}

fn num(key: &str, v: u64) -> String {
    format!("\"{key}\": {v}")
}

/// Build every vector from live implementation output.
fn generate_vectors() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut n = 0u32;
    let mut id = |prefix: &str| {
        n += 1;
        format!("{prefix}-{n:02}")
    };

    // from_parts
    let fp_cases: [(&str, u64, u16, u32); 6] = [
        ("basic", 1000, 0, 7),
        ("max-logical", 1000, u16::MAX, 7),
        ("zero", 0, 0, 0),
        ("max-physical", MAX_PHYSICAL_MS, 0, u32::MAX),
        ("ms-masked-past-47-bits", 1u64 << 47, 5, 1),
        ("unix-era", 1_700_000_000_000, 42, 7),
    ];
    for (name, ms, logical, node) in fp_cases {
        let h = Hlc::from_parts(ms, logical, node);
        out.push(format!(
            "    {{\"id\": {}, \"op\": \"from_parts\", \"note\": {}, {}, {}, {}, {}, {}}}",
            jstr(&id("fp")),
            jstr(name),
            num("ms", ms),
            num("logical", logical as u64),
            num("node", node as u64),
            num("wall", h.wall),
            num("node_out", h.node as u64)
        ));
    }

    // now
    let now_cases: [(&str, u64, u32, u64); 5] = [
        ("fresh-clock", 0, 1, 1000),
        ("same-ms-bumps-logical", 1000u64 << 16, 1, 1000),
        ("backwards-phys-holds-high-water", 5000u64 << 16, 1, 4000),
        (
            "logical-rollover-into-next-ms",
            (500u64 << 16) | 65535,
            1,
            500,
        ),
        ("phys-masked-past-47-bits", 0, 1, (1u64 << 47) + 5),
    ];
    for (name, cw, node, phys) in now_cases {
        let mut c = Hlc { wall: cw, node };
        let got = c.now(phys);
        out.push(format!(
            "    {{\"id\": {}, \"op\": \"now\", \"note\": {}, {}, {}, {}, {}}}",
            jstr(&id("now")),
            jstr(name),
            num("clock_wall", cw),
            num("node", node as u64),
            num("phys", phys),
            num("wall", got.wall)
        ));
    }

    // now_seq
    let seq_cases: [(&str, u64, u32, u64, usize); 2] = [
        ("four-stamps-one-ms", 0, 1, 1000, 4),
        (
            "carry-across-ms-boundary",
            (999u64 << 16) | 65534,
            2,
            999,
            3,
        ),
    ];
    for (name, cw, node, phys, count) in seq_cases {
        let mut c = Hlc { wall: cw, node };
        let walls: Vec<u64> = (0..count).map(|_| c.now(phys).wall).collect();
        out.push(format!(
            "    {{\"id\": {}, \"op\": \"now_seq\", \"note\": {}, {}, {}, {}, {}, \"walls\": [{}]}}",
            jstr(&id("seq")), jstr(name), num("clock_wall", cw), num("node", node as u64),
            num("phys", phys), num("count", count as u64),
            walls.iter().map(|w| w.to_string()).collect::<Vec<_>>().join(", ")
        ));
    }

    // observe
    let obs_cases: [(&str, u64, u32, u64, u32, u64); 3] = [
        (
            "future-remote-jumps-ahead",
            10u64 << 16,
            1,
            1_000_000u64 << 16,
            2,
            10,
        ),
        (
            "stale-remote-changes-nothing",
            (1_000_000u64 << 16) + 1,
            1,
            3u64 << 16,
            9,
            10,
        ),
        (
            "equal-remote-still-advances",
            1000u64 << 16,
            1,
            1000u64 << 16,
            5,
            1000,
        ),
    ];
    for (name, cw, node, rw, rn, phys) in obs_cases {
        let mut c = Hlc { wall: cw, node };
        c.observe(Hlc { wall: rw, node: rn });
        let got = c.now(phys);
        out.push(format!(
            "    {{\"id\": {}, \"op\": \"observe\", \"note\": {}, {}, {}, {}, {}, {}, {}}}",
            jstr(&id("obs")),
            jstr(name),
            num("clock_wall", cw),
            num("node", node as u64),
            num("remote_wall", rw),
            num("remote_node", rn as u64),
            num("phys", phys),
            num("wall", got.wall)
        ));
    }

    // compare
    let cmp_cases: [(&str, u64, u32, u64, u32); 5] = [
        (
            "node-breaks-same-wall-tie",
            100u64 << 16,
            7,
            100u64 << 16,
            9,
        ),
        (
            "wall-beats-any-node",
            (100u64 << 16) + 1,
            1,
            100u64 << 16,
            u32::MAX,
        ),
        ("identical-stamps", 100u64 << 16, 7, 100u64 << 16, 7),
        (
            "logical-rollover-beats-max-logical",
            101u64 << 16,
            0,
            (100u64 << 16) | 65535,
            u32::MAX,
        ),
        ("zero-vs-one", 0, 0, 1, 0),
    ];
    for (name, aw, an, bw, bn) in cmp_cases {
        let a = Hlc { wall: aw, node: an };
        let b = Hlc { wall: bw, node: bn };
        let ord = match a.cmp(&b) {
            core::cmp::Ordering::Less => "lt",
            core::cmp::Ordering::Equal => "eq",
            core::cmp::Ordering::Greater => "gt",
        };
        out.push(format!(
            "    {{\"id\": {}, \"op\": \"compare\", \"note\": {}, {}, {}, {}, {}, \"ordering\": {}, \"a_newer\": {}}}",
            jstr(&id("cmp")), jstr(name), num("a_wall", aw), num("a_node", an as u64),
            num("b_wall", bw), num("b_node", bn as u64), jstr(ord), a.is_newer_than(b)
        ));
    }

    // display
    for (name, h) in [
        ("basic", Hlc::from_parts(1000, 0, 7)),
        (
            "max-fields",
            Hlc {
                wall: (1000u64 << 16) | 65535,
                node: u32::MAX,
            },
        ),
        ("zero", Hlc::ZERO),
    ] {
        out.push(format!(
            "    {{\"id\": {}, \"op\": \"display\", \"note\": {}, {}, {}, \"text\": {}}}",
            jstr(&id("disp")),
            jstr(name),
            num("wall", h.wall),
            num("node", h.node as u64),
            jstr(&format!("{h}"))
        ));
    }

    // parse_display — valid
    for text in [
        "1000.00000@7",
        "1000.65535@4294967295",
        "0.00000@0",
        "140737488355327.00000@1",
    ] {
        let h = Hlc::parse_display(text).expect("generator input must parse");
        out.push(format!(
            "    {{\"id\": {}, \"op\": \"parse_display\", \"valid\": true, \"text\": {}, {}, {}}}",
            jstr(&id("pd")),
            jstr(text),
            num("wall", h.wall),
            num("node", h.node as u64)
        ));
    }
    // parse_display — invalid
    for text in [
        "1000@7",
        "1000.0@7",
        "1000.000000@7",
        "-1.00000@7",
        "1000.00000@",
        ".00000@7",
        "1000.00000@-7",
        "1000.00000@4294967296",
        "140737488355328.00000@1",
        "1000.00000@7@8",
        " 1000.00000@7",
        "+1000.00000@7",
        "1000.000a0@7",
        "",
    ] {
        assert!(
            Hlc::parse_display(text).is_none(),
            "generator: {text:?} should not parse"
        );
        out.push(format!(
            "    {{\"id\": {}, \"op\": \"parse_display\", \"valid\": false, \"text\": {}}}",
            jstr(&id("pd")),
            jstr(text)
        ));
    }

    // wire
    for (name, h) in [
        ("basic", Hlc::from_parts(1000, 0, 7)),
        ("zero", Hlc::ZERO),
        (
            "max",
            Hlc {
                wall: (MAX_PHYSICAL_MS << 16) | 65535,
                node: u32::MAX,
            },
        ),
    ] {
        out.push(format!(
            "    {{\"id\": {}, \"op\": \"wire\", \"note\": {}, {}, {}, \"hex\": {}}}",
            jstr(&id("wire")),
            jstr(name),
            num("wall", h.wall),
            num("node", h.node as u64),
            jstr(&hex(&h.to_wire()))
        ));
    }

    out
}

/// Regenerate `tests/kat/hlc-kat-v1.json` from the live implementation.
/// Ignored by default: the committed fixture is frozen, and changing it is a
/// deliberate act (run `cargo test -p csfl-sync --test hlc_kat -- --ignored`).
#[test]
#[ignore = "regenerates the frozen KAT fixture; run explicitly"]
fn regenerate_fixture() {
    let vectors = generate_vectors();
    let mut doc = String::new();
    doc.push_str("{\n");
    doc.push_str("  \"schema\": \"csfl-hlc-kat/v1\",\n");
    doc.push_str("  \"crate\": \"csfl-sync\",\n");
    doc.push_str("  \"module\": \"clock::Hlc\",\n");
    doc.push_str("  \"frozen\": \"2026-12-30\",\n");
    doc.push_str("  \"encoding\": {\n");
    doc.push_str("    \"wire\": \"wall:u64le (= physical_ms<<16 | logical) followed by node:u32le, 12 bytes\",\n");
    doc.push_str("    \"display\": \"<physical_ms>.<logical:5 digits>@<node>\",\n");
    doc.push_str("    \"ordering\": \"lexicographic (wall, node)\"\n");
    doc.push_str("  },\n");
    doc.push_str("  \"reference\": \"csfl-sync src/clock.rs; comparison notes vs bare-lattice HlcWord and plato-room-core hlc::Hlc live in that module's docs\",\n");
    doc.push_str("  \"vectors\": [\n");
    doc.push_str(&vectors.join(",\n"));
    doc.push_str("\n  ]\n");
    doc.push_str("}\n");
    let path = fixture_path();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, &doc).unwrap();
    println!("wrote {} ({} vectors)", path.display(), vectors.len());
    // The regenerated document must parse and satisfy the runner.
    let root = parse_json(&doc);
    assert_eq!(root.get("schema").string(), "csfl-hlc-kat/v1");
    assert_eq!(root.get("vectors").arr().len(), vectors.len());
}
