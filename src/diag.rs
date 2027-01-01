//! Field diagnostics for a node.
//!
//! A [`Diagnostics`] is a fixed-size, `Copy` picture of everything an operator
//! wants to read off a serial console or push over a slow link: who the node
//! is, what it holds, what it is waiting for or about to serve, whom it has
//! heard and when, and what it has sent and received. It never allocates, so
//! it can be taken on a bare-metal node at any time and sent as text, or
//! written as JSON for a gateway.
//!
//! Two display forms. `{}` is one line, for a rolling status log:
//!
//! ```text
//! node=7 hash=3b1f7a2e09ac55d0 cells=6/64 objects=2/4 due=3 want=0 serve=0 peers=1 last=2+1500ms tx=40 rx=38 unauth=0
//! ```
//!
//! `{:#}` — or [`Diagnostics::multiline`] — is one fact per line, for a
//! `status` command:
//!
//! ```text
//! node 7  hash 3b1f7a2e09ac55d0  clock 1234.00007
//! cells 6/64 (245 B)  due 3  ack goal 1
//! objects 2/4 (650 B)
//! want 0  serve 0  peers 1  last heard 2 (1500 ms ago)
//! feedback on  relay off  auth off
//! frames tx 40  rx 38  bytes tx 3912  rx 3704
//! tx by kind  beacon 5  record 20  droplet 10  index 4  want 1
//! rx rejected  link crc 0  parse 0  unauthenticated 0  own 1  duplicate 2
//! rx applied  cells 12 (stale 3)  droplets 10 (redundant 1)  objects 1 (hash fail 0)  relays 0
//! beacons in sync 2  out of sync 3   wants added 2
//! ```
//!
//! [`Diagnostics::to_json`] writes the same facts as a single JSON object
//! into a buffer the caller provides.
//!
//! Counters are "since boot" (`Node::stats`); nothing here reads a clock
//! other than the `now_ms` the caller passes, which only ages the peers.

use core::fmt;

use crate::bytes::Truncated;
use crate::node::{Node, NodeStats};
use crate::peers::MAX_PEERS;

const KIND_NAMES: [&str; 6] = ["beacon", "record", "droplet", "index", "want", "recipe"];

/// The peer heard most recently, and how long ago.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastHeard {
    /// Peer id.
    pub id: u32,
    /// `now_ms` at the time of the snapshot, minus the time the peer was last
    /// heard, saturating at zero.
    pub ago_ms: u64,
}

/// A fixed-size picture of a node's operational state. Take one with
/// [`diagnostics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Diagnostics {
    /// [`Node::id`].
    pub node_id: u32,
    /// [`Node::store_hash`]: equal for two nodes that hold identical state.
    pub store_hash: u64,
    /// The node's HLC wall, `(physical_ms << 16) | logical`.
    pub clock_wall: u64,
    /// Cells in use.
    pub cells: usize,
    /// Cell slots.
    pub cell_capacity: usize,
    /// Bytes of cell values in use.
    pub cell_bytes: usize,
    /// Cells still due for broadcast under the node's acknowledgement goal.
    pub cells_due: usize,
    /// Objects stored.
    pub objects: usize,
    /// Object slots.
    pub object_capacity: usize,
    /// Bytes of object bodies in use.
    pub object_bytes: usize,
    /// Entries in the want set: keys and tags peers advertise that this node
    /// lacks.
    pub want: usize,
    /// Entries in the serve set: keys and tags peers have asked for.
    pub serve: usize,
    /// Peers in the peer table.
    pub peers: usize,
    /// The peer heard most recently.
    pub last_heard: Option<LastHeard>,
    /// [`Node::ack_goal`]: how many holders stop a cell's or object's gossip
    /// early.
    pub ack_goal: u32,
    /// [`Node::feedback_gossip`] is on.
    pub feedback_gossip: bool,
    /// [`Node::relay_enabled`] is on.
    pub relay_enabled: bool,
    /// [`Node::auth`] is configured: the node only applies sealed frames.
    pub authenticated: bool,
    /// Protocol counters since boot, including frames transmitted per kind
    /// and unauthenticated frames received.
    pub stats: NodeStats,
}

impl Diagnostics {
    /// The one-fact-per-line form. Same text as `{:#}` on the value itself.
    pub fn multiline(&self) -> impl fmt::Display + '_ {
        Multiline(self)
    }

    /// Write the diagnostics as one JSON object to `w`. Numbers are decimal,
    /// hashes hexadecimal strings, an absent peer `null`. Nothing needs
    /// escaping.
    pub fn write_json<W: fmt::Write>(&self, w: &mut W) -> fmt::Result {
        let s = &self.stats;
        write!(
            w,
            r#"{{"node_id":{},"store_hash":"{:016x}","clock_wall":{},"clock_physical_ms":{},"clock_logical":{},"#,
            self.node_id,
            self.store_hash,
            self.clock_wall,
            self.clock_wall >> 16,
            self.clock_wall & 0xFFFF
        )?;
        write!(
            w,
            r#""cells":{{"used":{},"capacity":{},"bytes":{},"due":{}}},"#,
            self.cells, self.cell_capacity, self.cell_bytes, self.cells_due
        )?;
        write!(
            w,
            r#""objects":{{"used":{},"capacity":{},"bytes":{}}},"#,
            self.objects, self.object_capacity, self.object_bytes
        )?;
        write!(
            w,
            r#""want":{},"serve":{},"peers":{},"last_heard":"#,
            self.want, self.serve, self.peers
        )?;
        match self.last_heard {
            Some(p) => write!(w, r#"{{"id":{},"ago_ms":{}}},"#, p.id, p.ago_ms)?,
            None => w.write_str("null,")?,
        }
        write!(
            w,
            r#""config":{{"feedback_gossip":{},"relay_enabled":{},"authenticated":{},"ack_goal":{}}},"#,
            self.feedback_gossip, self.relay_enabled, self.authenticated, self.ack_goal
        )?;
        write!(
            w,
            r#""frames":{{"tx":{},"rx":{},"bytes_tx":{},"bytes_rx":{},"tx_by_kind":{{"#,
            s.frames_tx, s.frames_rx, s.bytes_tx, s.bytes_rx
        )?;
        for (k, name) in KIND_NAMES.iter().enumerate() {
            if k > 0 {
                w.write_str(",")?;
            }
            write!(w, r#""{}":{}"#, name, s.tx_by_kind[k])?;
        }
        write!(
            w,
            r#"}}}},"rx_rejected":{{"link_crc_errors":{},"parse_errors":{},"unauthenticated":{},"own_frames_dropped":{},"duplicates":{}}},"#,
            s.link_crc_errors,
            s.parse_errors,
            s.unauthenticated,
            s.own_frames_dropped,
            s.duplicates
        )?;
        write!(
            w,
            r#""rx_applied":{{"cells_applied":{},"cells_stale":{},"droplets_useful":{},"droplets_redundant":{},"objects_decoded":{},"objects_failed_hash":{},"relays":{}}},"#,
            s.cells_applied,
            s.cells_stale,
            s.droplets_useful,
            s.droplets_redundant,
            s.objects_decoded,
            s.objects_failed_hash,
            s.relays
        )?;
        write!(
            w,
            r#""beacons":{{"in_sync":{},"out_of_sync":{}}},"wants_added":{}}}"#,
            s.in_sync_beacons, s.out_of_sync_beacons, s.want_added
        )
    }

    /// Write the diagnostics as JSON into `out` and return the length. Fails
    /// with [`Truncated`] — writing nothing — when `out` is too small. A
    /// snapshot after a few hundred frames is under 900 bytes and the largest
    /// possible one (every counter at its maximum) is 1120, so a 1152-byte
    /// buffer always suffices.
    pub fn to_json(&self, out: &mut [u8]) -> Result<usize, Truncated> {
        let mut w = BufWriter { buf: out, pos: 0 };
        self.write_json(&mut w).map_err(|_| Truncated)?;
        Ok(w.pos)
    }
}

/// The multi-line display form; see [`Diagnostics::multiline`].
struct Multiline<'a>(&'a Diagnostics);

/// `frame_count` / `byte_count` with thousands separators is overkill for a
/// serial console; plain numbers keep the line short and greppable.
fn onoff(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

impl fmt::Display for Diagnostics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.alternate() {
            return write!(f, "{}", Multiline(self));
        }
        let s = &self.stats;
        write!(
            f,
            "node={} hash={:016x} cells={}/{} objects={}/{} due={} want={} serve={} peers={}",
            self.node_id,
            self.store_hash,
            self.cells,
            self.cell_capacity,
            self.objects,
            self.object_capacity,
            self.cells_due,
            self.want,
            self.serve,
            self.peers
        )?;
        match self.last_heard {
            Some(p) => write!(f, " last={}+{}ms", p.id, p.ago_ms)?,
            None => write!(f, " last=-")?,
        }
        write!(
            f,
            " tx={} rx={} unauth={}",
            s.frames_tx, s.frames_rx, s.unauthenticated
        )
    }
}

impl fmt::Display for Multiline<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = self.0;
        let s = &d.stats;
        writeln!(
            f,
            "node {}  hash {:016x}  clock {}.{:05}",
            d.node_id,
            d.store_hash,
            d.clock_wall >> 16,
            d.clock_wall & 0xFFFF
        )?;
        writeln!(
            f,
            "cells {}/{} ({} B)  due {}  ack goal {}",
            d.cells, d.cell_capacity, d.cell_bytes, d.cells_due, d.ack_goal
        )?;
        writeln!(
            f,
            "objects {}/{} ({} B)",
            d.objects, d.object_capacity, d.object_bytes
        )?;
        match d.last_heard {
            Some(p) => writeln!(
                f,
                "want {}  serve {}  peers {}  last heard {} ({} ms ago)",
                d.want, d.serve, d.peers, p.id, p.ago_ms
            )?,
            None => writeln!(
                f,
                "want {}  serve {}  peers {}  last heard -",
                d.want, d.serve, d.peers
            )?,
        }
        writeln!(
            f,
            "feedback {}  relay {}  auth {}",
            onoff(d.feedback_gossip),
            onoff(d.relay_enabled),
            onoff(d.authenticated)
        )?;
        writeln!(
            f,
            "frames tx {}  rx {}  bytes tx {}  rx {}",
            s.frames_tx, s.frames_rx, s.bytes_tx, s.bytes_rx
        )?;
        write!(f, "tx by kind")?;
        for (k, name) in KIND_NAMES.iter().enumerate() {
            write!(f, "  {} {}", name, s.tx_by_kind[k])?;
        }
        writeln!(f)?;
        writeln!(
            f,
            "rx rejected  link crc {}  parse {}  unauthenticated {}  own {}  duplicate {}",
            s.link_crc_errors,
            s.parse_errors,
            s.unauthenticated,
            s.own_frames_dropped,
            s.duplicates
        )?;
        writeln!(
            f,
            "rx applied  cells {} (stale {})  droplets {} (redundant {})  objects {} (hash fail {})  relays {}",
            s.cells_applied, s.cells_stale, s.droplets_useful, s.droplets_redundant, s.objects_decoded, s.objects_failed_hash, s.relays
        )?;
        write!(
            f,
            "beacons in sync {}  out of sync {}   wants added {}",
            s.in_sync_beacons, s.out_of_sync_beacons, s.want_added
        )
    }
}

/// Take a `Diagnostics` of `node` as of `now_ms` (the node's `phys_ms`, used
/// only to age the peers).
///
/// ```
/// use csfl_sync::diag::diagnostics;
/// use csfl_sync::node::NodeSmall;
/// use csfl_sync::store::MergeOp;
///
/// let mut node = NodeSmall::new(7, 1_000);
/// node.write(0x1001, MergeOp::Or, &[0b0001], 1_000).unwrap();
/// let d = diagnostics(&node, 1_500);
/// assert_eq!((d.node_id, d.cells, d.cell_capacity, d.want, d.peers), (7, 1, 32, 0, 0));
/// let one_line = format!("{d}");
/// let status = format!("{}", d.multiline());
/// assert!(one_line.starts_with("node=7 ") && !one_line.contains('\n'));
/// assert!(status.lines().count() >= 8);
/// let mut json = [0u8; 1152];
/// let n = d.to_json(&mut json).unwrap();
/// assert!(json[..n].starts_with(b"{\"node_id\":7,"));
/// ```
pub fn diagnostics<
    const SLOTS: usize,
    const B: usize,
    const OBJ_SLOTS: usize,
    const OBJ_LEN: usize,
    const MAX_K: usize,
>(
    node: &Node<SLOTS, B, OBJ_SLOTS, OBJ_LEN, MAX_K>,
    now_ms: u64,
) -> Diagnostics {
    let pt = node.peer_table();
    let mut newest: Option<(u32, u64)> = None;
    for slot in 0..MAX_PEERS {
        if let (Some(id), Some(heard)) = (pt.id(slot), pt.last_heard(slot)) {
            if newest.is_none_or(|(_, t)| heard >= t) {
                newest = Some((id, heard));
            }
        }
    }
    Diagnostics {
        node_id: node.id,
        store_hash: node.store_hash(),
        clock_wall: node.clock.wall,
        cells: node.cells.len(),
        cell_capacity: SLOTS,
        cell_bytes: node.cells.iter().map(|c| c.len as usize).sum(),
        cells_due: node.cells.due_count(node.ack_goal()),
        objects: node.objects.len(),
        object_capacity: OBJ_SLOTS,
        object_bytes: node.objects.iter().map(|o| o.len as usize).sum(),
        want: node.want_len(),
        serve: node.serve_len(),
        peers: pt.len(),
        last_heard: newest.map(|(id, heard)| LastHeard {
            id,
            ago_ms: now_ms.saturating_sub(heard),
        }),
        ack_goal: node.ack_goal(),
        feedback_gossip: node.feedback_gossip,
        relay_enabled: node.relay_enabled,
        authenticated: node.auth.is_some(),
        stats: node.stats,
    }
}

/// `fmt::Write` into a byte slice, for [`Diagnostics::to_json`].
struct BufWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl fmt::Write for BufWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.pos + s.len();
        let dst = self.buf.get_mut(self.pos..end).ok_or(fmt::Error)?;
        dst.copy_from_slice(s.as_bytes());
        self.pos = end;
        Ok(())
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{Auth, Key, KeyId};
    use crate::fountain::DecoderPool;
    use crate::hal::RxMeta;
    use crate::link::BLE_EXT_ADV;
    use crate::store::MergeOp;

    type N = Node<16, 32, 2, 512, 8>;
    type Pool = DecoderPool<8, 1, 192, 2>;
    /// Every counter at its maximum on a 64-bit target: 1120 bytes. A
    /// 1152-byte buffer is therefore always enough.
    const JSON_WORST: usize = 1140; // six frame kinds, three recipe counters
    const JSON_MAX: usize = 1280;

    fn populated(id: u32) -> N {
        let mut n = N::new(id, 0);
        n.write(1, MergeOp::Or, &[0b0001], 0).unwrap();
        n.write(2, MergeOp::Max, &9u64.to_be_bytes(), 0).unwrap();
        n.write(3, MergeOp::LastWriterWins, b"status: nominal", 0)
            .unwrap();
        n.write_big(4, &[7u8; 300], 0).unwrap();
        n
    }

    /// Alternating single frames at a fixed time; enough to learn each other.
    fn introduce(a: &mut N, b: &mut N, pa: &mut Pool, pb: &mut Pool, ms: u64) {
        let (mut buf, mut rel) = ([0u8; 300], [0u8; 300]);
        for _ in 0..12 {
            let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, ms);
            if n > 0 {
                b.handle_frame(&buf[..n], RxMeta::GOOD, pb, &mut rel, ms);
            }
            let (n, _) = b.next_frame(&mut buf, &BLE_EXT_ADV, ms);
            if n > 0 {
                a.handle_frame(&buf[..n], RxMeta::GOOD, pa, &mut rel, ms);
            }
        }
    }

    #[test]
    fn an_idle_node_reports_itself_and_nothing_else() {
        let node = N::new(42, 0);
        let d = diagnostics(&node, 0);
        assert_eq!(d.node_id, 42);
        assert_eq!(d.store_hash, node.store_hash());
        assert_eq!(
            (d.cells, d.cell_capacity, d.cell_bytes, d.cells_due),
            (0, 16, 0, 0)
        );
        assert_eq!((d.objects, d.object_capacity, d.object_bytes), (0, 2, 0));
        assert_eq!((d.want, d.serve, d.peers, d.last_heard), (0, 0, 0, None));
        assert_eq!(d.ack_goal, 1, "no peer heard: nothing is ever acknowledged");
        assert!(d.feedback_gossip && !d.relay_enabled && !d.authenticated);
        assert_eq!(d.stats, NodeStats::default());
        assert_eq!(
            std::format!("{d}"),
            std::format!("node=42 hash={:016x} cells=0/16 objects=0/2 due=0 want=0 serve=0 peers=0 last=- tx=0 rx=0 unauth=0", node.store_hash())
        );
    }

    #[test]
    fn counts_hashes_peers_and_counters_are_reported() {
        let (mut a, mut b) = (populated(1), populated(2));
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        introduce(&mut a, &mut b, &mut pa, &mut pb, 1_000);
        let now = 1_000 + 123;
        let d = diagnostics(&a, now);
        assert_eq!(d.node_id, 1);
        assert_eq!(d.store_hash, a.store_hash());
        assert_eq!(d.clock_wall, a.clock.wall);
        assert_eq!(d.cells, 4);
        assert_eq!(d.cell_bytes, 1 + 8 + 15 + 8);
        assert_eq!(d.objects, 1);
        assert_eq!(d.object_bytes, 300);
        assert_eq!(d.peers, 1);
        assert_eq!(d.last_heard, Some(LastHeard { id: 2, ago_ms: 123 }));
        assert_eq!(d.ack_goal, 1);
        assert_eq!(d.stats, a.stats);
        assert_eq!(
            d.stats.tx_by_kind.iter().sum::<u32>(),
            d.stats.frames_tx,
            "every frame sent has a kind"
        );
        assert!(d.stats.frames_tx > 0 && d.stats.frames_rx > 0);
        assert_eq!(d.stats.unauthenticated, 0);
        assert_eq!(d.stats.link_crc_errors, 0);
        // A node that has heard no one has no "most recent peer".
        assert_eq!(diagnostics(&populated(9), 5).last_heard, None);
        // The most recent of several peers wins, and ages saturate at zero.
        let mut c = populated(3);
        let mut pc = Pool::new();
        introduce(&mut a, &mut c, &mut pa, &mut pc, 5_000);
        let d = diagnostics(&a, 5_000);
        assert_eq!(d.peers, 2);
        assert_eq!(d.last_heard, Some(LastHeard { id: 3, ago_ms: 0 }));
        // Config is reported as the node has it.
        a.feedback_gossip = false;
        a.relay_enabled = true;
        a.auth = Some(Auth::new(KeyId(1), Key::new([0x22; 32])));
        let d = diagnostics(&a, 5_000);
        assert!(!d.feedback_gossip && d.relay_enabled && d.authenticated);
        assert_eq!(d.ack_goal, u32::MAX);
    }

    #[test]
    fn unauthenticated_and_malformed_frames_are_counted() {
        let mut a = populated(1);
        a.auth = Some(Auth::new(KeyId(1), Key::new([0x33; 32])));
        let mut pa = Pool::new();
        let mut b = populated(2);
        let mut pb = Pool::new();
        let mut buf = [0u8; 300];
        // b's unsealed beacon is refused by a, and so is garbage.
        let n = b.next_frame(&mut buf, &BLE_EXT_ADV, 1).0;
        a.handle_frame(&buf[..n], RxMeta::GOOD, &mut pa, &mut [0u8; 64], 1);
        a.handle_frame(b"garbage", RxMeta::GOOD, &mut pa, &mut [0u8; 64], 1);
        let d = diagnostics(&a, 1);
        assert_eq!(d.stats.unauthenticated, 1);
        assert_eq!(d.stats.parse_errors, 1);
        assert_eq!(d.peers, 0, "nothing was applied");
        assert!(std::format!("{d}").ends_with("unauth=1"));
        assert!(std::format!("{d:#}").contains(" parse 1  unauthenticated 1 "));
        let _ = (&mut b, &mut pb);
    }

    #[test]
    fn display_forms_are_one_line_and_one_fact_per_line() {
        let (mut a, mut b) = (populated(1), populated(2));
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        introduce(&mut a, &mut b, &mut pa, &mut pb, 2_000);
        let d = diagnostics(&a, 2_500);
        let one = std::format!("{d}");
        assert!(!one.contains('\n'));
        assert!(
            one.starts_with(&std::format!(
                "node=1 hash={:016x} cells=4/16 objects=1/2 due=",
                d.store_hash
            )),
            "{one}"
        );
        assert!(
            one.contains(" want=0 serve=0 peers=1 last=2+500ms tx="),
            "{one}"
        );
        let multi = std::format!("{}", d.multiline());
        assert_eq!(
            multi,
            std::format!("{d:#}"),
            "the alternate flag and the helper agree"
        );
        let lines: std::vec::Vec<&str> = multi.lines().collect();
        assert_eq!(lines.len(), 10, "{multi}");
        assert!(lines[0].starts_with("node 1  hash ") && lines[0].contains("  clock "));
        assert!(lines[1].starts_with("cells 4/16 (32 B)  due "));
        assert!(lines[2].starts_with("objects 1/2 (300 B)"));
        assert!(lines[3].starts_with("want 0  serve 0  peers 1  last heard 2 (500 ms ago)"));
        assert!(lines[4].starts_with("feedback on  relay off  auth off"));
        assert!(lines[5].starts_with("frames tx "));
        assert!(
            lines[6].starts_with("tx by kind  beacon ")
                && lines[6].contains(" record ")
                && lines[6].contains(" droplet ")
                && lines[6].contains(" want ")
        );
        assert!(lines[7].starts_with("rx rejected  link crc 0  parse 0  unauthenticated 0"));
        assert!(lines[8].starts_with("rx applied  cells "));
        assert!(
            lines[9].starts_with("beacons in sync ")
                && lines[9].contains(" out of sync ")
                && lines[9].contains(" wants added ")
        );
        assert!(
            !multi.ends_with('\n'),
            "no trailing newline: the caller adds one"
        );
    }

    #[test]
    fn json_is_one_well_formed_object() {
        let (mut a, mut b) = (populated(1), populated(2));
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        introduce(&mut a, &mut b, &mut pa, &mut pb, 3_000);
        let d = diagnostics(&a, 3_000);
        let mut out = [0u8; JSON_MAX];
        let n = d.to_json(&mut out).unwrap();
        let json = std::str::from_utf8(&out[..n]).unwrap();
        assert!(
            json.starts_with("{\"node_id\":1,\"store_hash\":\""),
            "{json}"
        );
        assert!(json.ends_with('}'), "{json}");
        // Brackets balance and every quote is closed.
        let (mut depth_obj, mut depth_arr, mut quotes) = (0i32, 0i32, 0usize);
        for ch in json.chars() {
            match ch {
                '{' => depth_obj += 1,
                '}' => depth_obj -= 1,
                '[' => depth_arr += 1,
                ']' => depth_arr -= 1,
                '"' => quotes += 1,
                _ => {}
            }
            assert!(depth_obj >= 0 && depth_arr >= 0);
        }
        assert_eq!((depth_obj, depth_arr), (0, 0));
        assert_eq!(quotes % 2, 0);
        // Every comma separates two members: no `,,`, no `,}` and no `,{`.
        for bad in [",,", ",}", ",{", "{,", ":,"] {
            assert!(!json.contains(bad), "JSON has {bad:?}: {json}");
        }
        let members = json.matches(':').count();
        assert!(members >= 40, "{members} members: {json}");
        for key in [
            r#""cells":{"used":4,"capacity":16,"bytes":32,"due":"#,
            r#""objects":{"used":1,"capacity":2,"bytes":300}"#,
            r#""want":0,"serve":0,"peers":1,"last_heard":{"id":2,"ago_ms":0}"#,
            r#""config":{"feedback_gossip":true,"relay_enabled":false,"authenticated":false,"ack_goal":1}"#,
            r#""tx_by_kind":{"beacon":"#,
            r#""unauthenticated":0"#,
            r#""wants_added":"#,
        ] {
            assert!(json.contains(key), "missing {key}: {json}");
        }
        // No peers: null, not an empty object.
        let json = {
            let mut o = [0u8; JSON_MAX];
            let n = diagnostics(&populated(5), 0).to_json(&mut o).unwrap();
            std::string::String::from(std::str::from_utf8(&o[..n]).unwrap())
        };
        assert!(json.contains(r#""last_heard":null"#), "{json}");
        // A buffer one byte short is refused; the exact size fits.
        assert_eq!(d.to_json(&mut []).err(), Some(Truncated));
        let mut tight = std::vec![0; n];
        assert_eq!(d.to_json(&mut tight).unwrap(), n);
        let mut short = std::vec![0; n - 1];
        assert_eq!(d.to_json(&mut short), Err(Truncated));
        // Even with every counter at its maximum the object fits in JSON_MAX.
        let mut maxed = d;
        maxed.stats = NodeStats {
            frames_rx: u32::MAX,
            frames_tx: u32::MAX,
            bytes_rx: u64::MAX,
            bytes_tx: u64::MAX,
            link_crc_errors: u32::MAX,
            parse_errors: u32::MAX,
            own_frames_dropped: u32::MAX,
            duplicates: u32::MAX,
            cells_applied: u32::MAX,
            cells_stale: u32::MAX,
            droplets_useful: u32::MAX,
            droplets_redundant: u32::MAX,
            objects_decoded: u32::MAX,
            objects_failed_hash: u32::MAX,
            relays: u32::MAX,
            want_added: u32::MAX,
            in_sync_beacons: u32::MAX,
            out_of_sync_beacons: u32::MAX,
            tx_by_kind: [u32::MAX; 6],
            unauthenticated: u32::MAX,
            recipes_expanded: u32::MAX,
            recipes_rejected: u32::MAX,
            recipes_no_prior: u32::MAX,
        };
        maxed.cell_bytes = usize::MAX;
        maxed.object_bytes = usize::MAX;
        maxed.clock_wall = u64::MAX;
        maxed.last_heard = Some(LastHeard {
            id: u32::MAX,
            ago_ms: u64::MAX,
        });
        let worst = maxed.to_json(&mut out).unwrap();
        assert_eq!(
            worst, JSON_WORST,
            "bump the documented bound if the object grows"
        );
        assert!(n < 900, "a typical snapshot is compact: {n} bytes");
        // Any fmt::Write works, not just a buffer.
        let mut s = std::string::String::new();
        d.write_json(&mut s).unwrap();
        assert_eq!(s.len(), n);
    }
}
