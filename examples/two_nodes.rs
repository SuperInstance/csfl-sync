//! Two nodes exchanging state over a lossy in-memory link.
//!
//! Run with: `cargo run --release --example two_nodes`
//!
//! Shows the whole API surface in ~100 lines: local writes with three merge
//! rules, an object too big for one frame, a transport that drops 40 % of all
//! frames, and the receive/transmit loop. Both nodes must hold identical state
//! at the end; the example asserts it.

use std::collections::VecDeque;

use csfl_sync::fountain::DecoderPool;
use csfl_sync::hal::{RadioTransport, RxMeta, SendError};
use csfl_sync::link::{LinkProfile, BLE_EXT_ADV_LR};
use csfl_sync::node::{Effect, Node, Sent};
use csfl_sync::rng::SplitMix64;
use csfl_sync::store::MergeOp;

type Store = Node<32, 64, 2, 2048, 16>;
type Pool = DecoderPool<16, 1, 192, 2>;

/// A shared radio channel: every transmission is delivered to every other
/// node, except that a share of them is lost at random.
struct Channel {
    queue: VecDeque<(usize, Vec<u8>)>, // (recipient, frame)
    loss_permille: u32,
    rng: SplitMix64,
    delivered: u32,
    lost: u32,
}

/// One node's view of the channel, implementing the hardware contract.
struct Radio<'a> {
    me: usize,
    peers: usize,
    now_ms: u64,
    channel: &'a mut Channel,
}

impl RadioTransport for Radio<'_> {
    fn send(&mut self, frame: &[u8]) -> Result<u64, SendError> {
        for to in 0..self.peers {
            if to == self.me {
                continue;
            }
            if self.channel.rng.next_below(1000) < self.channel.loss_permille {
                self.channel.lost += 1;
            } else {
                self.channel.delivered += 1;
                self.channel.queue.push_back((to, frame.to_vec()));
            }
        }
        Ok(self.profile().airtime_us(frame.len()))
    }

    fn poll_rx(&mut self, buf: &mut [u8]) -> Option<(usize, RxMeta)> {
        let idx = self.channel.queue.iter().position(|(to, _)| *to == self.me)?;
        let (_, frame) = self.channel.queue.remove(idx)?;
        let n = frame.len().min(buf.len());
        buf[..n].copy_from_slice(&frame[..n]);
        Some((n, RxMeta::GOOD))
    }

    fn now_ms(&mut self) -> u64 {
        self.now_ms
    }

    fn profile(&self) -> LinkProfile {
        BLE_EXT_ADV_LR
    }
}

fn main() {
    const NODES: usize = 2;
    const SLOTS: u64 = 600; // 250 ms per transmit opportunity

    let mut channel = Channel { queue: VecDeque::new(), loss_permille: 400, rng: SplitMix64::new(7), delivered: 0, lost: 0 };
    let mut nodes: Vec<Store> = (0..NODES).map(|i| Node::new(i as u32 + 1, 0)).collect();
    let mut pools: Vec<Pool> = (0..NODES).map(|_| Pool::new()).collect();

    // Local state. Node 1 and node 2 write to the *same* keys on purpose:
    // the merge rules decide the outcome without any coordination.
    nodes[0].write(1, MergeOp::Or, &[0b0001], 10).unwrap();
    nodes[1].write(1, MergeOp::Or, &[0b0110], 11).unwrap(); // → 0b0111 on both
    nodes[0].write(2, MergeOp::Max, &7u64.to_be_bytes(), 12).unwrap();
    nodes[1].write(2, MergeOp::Max, &9u64.to_be_bytes(), 13).unwrap(); // → 9 on both
    nodes[0].write(3, MergeOp::LastWriterWins, b"hello from node 1", 14).unwrap();

    // 900 bytes cannot fit in one frame: it becomes a content-addressed object,
    // carried as fountain-coded droplets.
    let plan: Vec<u8> = (0..900).map(|i| (i * 7 % 251) as u8).collect();
    let plan_tag = nodes[1].write_big(4, &plan, 15).unwrap();
    println!("node 2 stored a {}-byte object as {:016x}\n", plan.len(), plan_tag.0);

    let mut relay_buf = [0u8; 260];
    let mut rx_buf = [0u8; 260];
    let mut tx_buf = [0u8; 260];
    let mut decoded_at: Vec<Option<u64>> = vec![None; NODES];
    let mut droplets_sent = [0u32; NODES];

    // Radio loop: one transmit opportunity per slot, nodes alternate.
    for slot in 0..SLOTS {
        let i = (slot % NODES as u64) as usize;
        let now = slot * 250;
        let mut radio = Radio { me: i, peers: NODES, now_ms: now, channel: &mut channel };

        // Drain everything addressed to this node.
        while let Some((n, meta)) = radio.poll_rx(&mut rx_buf) {
            let (effect, relayed) = nodes[i].handle_frame(&rx_buf[..n], meta, &mut pools[i], &mut relay_buf, now);
            if let Effect::ObjectReady(tag) = effect {
                println!("  {:>5} ms  node {} finished decoding object {:016x}", now, i + 1, tag.0);
                decoded_at[i] = Some(now);
            }
            if let Some(r) = relayed {
                let _ = radio.send(&relay_buf[..r]); // relay is off by default; this stays None
            }
        }

        // Then take one transmit opportunity.
        let (n, what) = nodes[i].next_frame(&mut tx_buf, &radio.profile(), now);
        if n > 0 {
            if let Sent::Droplet { .. } = what {
                droplets_sent[i] += 1;
            }
            let _ = radio.send(&tx_buf[..n]);
        }
    }
    println!("\n--- final state after {} slots ({:.1} s) ---", SLOTS, SLOTS as f64 * 0.25);
    println!("object: {} droplets sent by node 2; node 1 finished decoding at {} ms", droplets_sent[1], decoded_at[0].unwrap_or(0));

    for (i, node) in nodes.iter().enumerate() {
        let cell = |key: u64| node.cells.get(key).expect("cell present");
        let or = cell(1).value_bytes()[0];
        let max = u64::from_be_bytes(cell(2).value_bytes().try_into().unwrap());
        let lww = String::from_utf8_lossy(cell(3).value_bytes()).to_string();
        let holds_plan = cell(4).tag().is_some_and(|t| node.objects.get(t).is_some());
        println!(
            "node {}: Or={:04b}  Max={}  LWW={:?}  object present={}  store_hash={:016x}  frames sent={}",
            i + 1,
            or,
            max,
            lww,
            holds_plan,
            node.store_hash(),
            node.stats.frames_tx
        );
    }
    println!(
        "\nchannel: {} frames delivered, {} lost ({} %)",
        channel.delivered,
        channel.lost,
        channel.lost * 100 / (channel.delivered + channel.lost)
    );

    // The merge rules produced the same values on both sides ...
    assert_eq!(nodes[0].cells.get(1).unwrap().value_bytes()[0], 0b0111, "Or cells join");
    assert_eq!(nodes[1].cells.get(2).unwrap().value_bytes(), &9u64.to_be_bytes(), "Max cells take the larger");
    assert_eq!(nodes[0].cells.get(3).unwrap().value_bytes(), b"hello from node 1");
    // ... and the object arrived intact (its SHA-256 tag was verified on decode).
    assert!(decoded_at[0].is_some(), "node 1 decoded the object");
    assert_eq!(nodes[0].objects.get(plan_tag.0), Some(&plan[..]), "object is byte-exact");
    // ... and the whole stores agree.
    assert_eq!(nodes[0].store_hash(), nodes[1].store_hash(), "nodes must converge");
    println!("converged: both nodes hold identical state");
}
