//! Survive a power loss: save a node, corrupt the image, restore it, and keep
//! converging.
//!
//! Run with: `cargo run --release --example persist`
//!
//! A node holds some cells and an object and has exchanged a few frames with a
//! peer — enough to know it, not enough to have converged. Its state is written
//! to a `Vec<u8>` through the streaming API, the way a flash writer would
//! receive it. One byte is corrupted to show that the image is refused without
//! touching the node it was aimed at; then a fresh node — same id, clock
//! restarted at zero — restores the good image, hashes exactly like the node
//! that was lost, and converges with the peer. Diagnostics are printed in all
//! three forms along the way. The example asserts every claim it prints.

use csfl_sync::diag::diagnostics;
use csfl_sync::fountain::DecoderPool;
use csfl_sync::hal::RxMeta;
use csfl_sync::link::BLE_EXT_ADV;
use csfl_sync::node::{Effect, NodeMedium};
use csfl_sync::persist::{self, PersistError};
use csfl_sync::store::MergeOp;

type Pool = DecoderPool<64, 1, 192, 4>;

/// Alternating frames, a quarter of a second apart, delivered losslessly.
fn exchange(a: &mut NodeMedium, b: &mut NodeMedium, pa: &mut Pool, pb: &mut Pool, rounds: usize, t0: u64) {
    let (mut tx, mut relay) = ([0u8; 300], [0u8; 300]);
    for i in 0..rounds {
        let ms = t0 + i as u64 * 250;
        let (n, _) = a.next_frame(&mut tx, &BLE_EXT_ADV, ms);
        if n > 0 {
            let effect = b.handle_frame(&tx[..n], RxMeta::GOOD, pb, &mut relay, ms).0;
            if let Effect::ObjectReady(tag) = effect {
                println!("  {ms:>7} ms  peer finished decoding object {tag}");
            }
        }
        let (n, _) = b.next_frame(&mut tx, &BLE_EXT_ADV, ms);
        if n > 0 {
            a.handle_frame(&tx[..n], RxMeta::GOOD, pa, &mut relay, ms);
        }
    }
}

fn main() {
    let mut node = NodeMedium::new(7, 0);
    let mut peer = NodeMedium::new(2, 0);
    let (mut pool, mut peer_pool) = (Pool::new(), Pool::new());

    // --- Local state: every merge rule, an indirect cell, an object. ---------
    node.write(0x1001, MergeOp::Or, &[0b0001_0101], 10).unwrap();
    node.write(0x2002, MergeOp::Max, &7u64.to_be_bytes(), 11).unwrap();
    node.write(0x3003, MergeOp::LastWriterWins, b"status: nominal", 12).unwrap();
    let plan: Vec<u8> = (0..1500).map(|i| (i * 13 % 251) as u8).collect();
    let plan_tag = node.write_big(0x4004, &plan, 13).unwrap();
    peer.write(0x1001, MergeOp::Or, &[0b0010_0010], 20).unwrap();
    peer.write(0x5005, MergeOp::LastWriterWins, b"written by the peer", 21).unwrap();

    // --- A few frames each way: the peer is known, the stores are not equal. --
    exchange(&mut node, &mut peer, &mut pool, &mut peer_pool, 12, 100);
    let saved_hash = node.store_hash();
    assert_ne!(saved_hash, peer.store_hash());
    assert_eq!(node.peer_table().len(), 1);
    let acked_before = node.cells.acked_count(0x1001);

    println!("--- node 7 before the power loss ---");
    let before = diagnostics(&node, 4_000);
    println!("{before}\n");
    println!("{}", before.multiline());

    // --- Save: streamed chunk by chunk, as into a flash writer. --------------
    let mut image = Vec::new();
    let len = persist::write_into(&node, &mut |chunk| image.extend_from_slice(chunk)).unwrap();
    assert_eq!(len, image.len());
    let info = persist::peek(&image).unwrap();
    println!("\n--- snapshot: {len} bytes ---");
    println!(
        "format v{}  node {}  clock {:#x}  store hash {:016x}  {} cells  {} objects  {} peers",
        info.version, info.node_id, info.clock_wall, info.store_hash, info.cells, info.objects, info.peers
    );
    assert_eq!(info.store_hash, saved_hash);

    // --- Corruption: one flipped bit anywhere must be refused outright. -----
    let mut corrupt = image.clone();
    let at = len / 2;
    corrupt[at] ^= 0x40;
    let mut victim = NodeMedium::new(7, 0);
    let err = persist::read_from(&corrupt, &mut victim).unwrap_err();
    println!("\n--- flipped bit {at} of {len}: refused ---");
    println!("{err}");
    assert_eq!(err, PersistError::CrcMismatch { stored: u32::from_le_bytes(image[len - 4..].try_into().unwrap()), computed: persist::crc32(&corrupt[..len - 4]) });
    assert!(victim.is_empty(), "a refused image leaves the node untouched");
    let truncated = persist::read_from(&image[..len - 1], &mut victim).unwrap_err();
    println!("last byte removed: {truncated}");
    assert_eq!(truncated, PersistError::Truncated);

    // --- Power loss: the node comes back fresh, clock at zero, restores. -----
    let mut restored = NodeMedium::new(7, 0);
    persist::read_from(&image, &mut restored).unwrap();
    println!("\n--- restored into a fresh node 7 ---");
    println!(
        "store hash {:016x}  (saved {:016x})  {}",
        restored.store_hash(),
        saved_hash,
        if restored.store_hash() == saved_hash { "identical" } else { "DIFFERENT" }
    );
    assert_eq!(restored.store_hash(), saved_hash);
    assert_eq!(restored.cells.get(0x4004).unwrap().tag(), Some(plan_tag.0));
    assert_eq!(restored.objects.get(plan_tag.0), Some(&plan[..]));
    println!("clock {:#x} is past every saved stamp: the node can overwrite its own cells again", restored.clock.wall);
    let stamp = restored.write(0x3003, MergeOp::LastWriterWins, b"status: recovered", 0).unwrap();
    assert!(stamp > node.cells.get(0x3003).unwrap().hlc, "a write at physical time 0 still wins");

    // --- Convergence: the restored node picks up where the lost one left off. -
    let (mut pool, mut peer_pool) = (Pool::new(), Pool::new());
    exchange(&mut restored, &mut peer, &mut pool, &mut peer_pool, 400, 4_100);
    println!("\n--- after {} frames each way with peer 2 ---", 400);
    println!("restored node {:016x}   peer {:016x}", restored.store_hash(), peer.store_hash());
    assert_eq!(restored.store_hash(), peer.store_hash(), "the restored node converges with the peer");
    assert_eq!(restored.cells.get(0x1001).unwrap().value_bytes(), &[0b0001_0101 | 0b0010_0010]);
    assert!(restored.cells.contains(0x5005));
    println!("Or cell joined to {:04b}, peer's cell arrived, both stores equal", 0b0001_0101 | 0b0010_0010);

    // --- Optional: carry the pre-crash acknowledgements over. ----------------
    let mut with_acks = NodeMedium::new(7, 0);
    persist::read_from(&image, &mut with_acks).unwrap();
    let peers = persist::restore_peers(&image, &mut with_acks, 4_000).unwrap();
    println!("\nrestore_peers reinstated {peers} peer; key 0x1001 acknowledged by {} holder(s)", with_acks.cells.acked_count(0x1001));
    assert_eq!(with_acks.peer_table().len(), 1);
    assert_eq!(with_acks.cells.acked_count(0x1001), acked_before);

    println!("\n--- diagnostics of the restored node, three ways ---");
    let after = diagnostics(&restored, 104_100);
    println!("{after}\n");
    println!("{}", after.multiline());
    let mut json = [0u8; 1152];
    let n = after.to_json(&mut json).unwrap();
    println!("\n{}\n", String::from_utf8_lossy(&json[..n]));
    assert!(after.stats.unauthenticated == 0);
    println!("survived the power loss and converged");
}
