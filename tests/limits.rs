//! Object-size edge contract, measured on Thor by fleet quest 420 (r2-t1) and
//! locked in as regression tests:
//!
//! * the wire's object length field is a `u16` — the cap is 65,535 bytes, and
//!   "64 KiB" was never the real limit;
//! * a link's real ceiling is `min(65_535, MAX_BLOCKS × block_size)`, so
//!   `lora-eu868-dr0` (8-byte blocks) tops out at 8,192 bytes;
//! * a 63 KiB object round-trips end to end (420's `RT_OK_63K`);
//! * `TooManyBlocks` names a remedy, not just a number.

use csfl_sync::fountain::{Decoder, Encoder, FountainError, Ingest, MAX_BLOCKS};
use csfl_sync::link;
use csfl_sync::store::MergeOp;
use csfl_sync::wire;
use csfl_sync::Tag;

const WIRE_MAX: usize = u16::MAX as usize;

/// Real ceiling for one object on a link with `bs`-byte blocks.
fn cap(bs: usize) -> usize {
    WIRE_MAX.min(MAX_BLOCKS * bs.max(1))
}

fn body(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i as u64).wrapping_mul(31).wrapping_add(7) % 251) as u8)
        .collect()
}

/// Encode `bytes` as real droplet frames and rebuild them through a decoder.
fn roundtrip(bytes: &[u8], bs: usize) -> Result<Vec<u8>, String> {
    let k = bytes.len().div_ceil(bs.max(1));
    // A `Decoder` is `K × (8·W + B)` bytes and a debug build materialises that
    // return value on the stack more than once, so the instantiation is sized to
    // the case: 512 × 192 rows is 168 KiB, while the full 1024 × 192 one needs a
    // raised test stack. Nothing here needs more than 1024 blocks.
    if k <= 512 && bs <= 192 {
        roundtrip_at::<512, 192>(bytes, bs)
    } else if k <= 1024 && bs <= 192 {
        roundtrip_at::<1024, 192>(bytes, bs)
    } else {
        roundtrip_at::<1024, 256>(bytes, bs)
    }
}

/// Build the decoder in its own frame, on the heap, so it never lives in the
/// test's frame for the whole run.
fn make_decoder<const K: usize, const B: usize>(
    len: usize,
    bs: usize,
    tag: Tag,
) -> Box<Decoder<K, 16, B>> {
    Box::new(Decoder::<K, 16, B>::new(len, bs, tag).unwrap())
}

fn roundtrip_at<const K: usize, const B: usize>(
    bytes: &[u8],
    bs: usize,
) -> Result<Vec<u8>, String> {
    let enc = Encoder::<16>::new(bytes, bs).map_err(|e| e.to_string())?;
    let mut dec = make_decoder::<K, B>(bytes.len(), bs, enc.tag());
    let mut blk = vec![0u8; bs];
    let mut frame = vec![0u8; 260];
    for id in 0..enc.k() as u32 {
        enc.droplet(id, &mut blk);
        let n = wire::build_droplet(
            &mut frame,
            1,
            enc.tag().0,
            id,
            bytes.len() as u16,
            bs as u8,
            &blk,
            wire::TTL_DEFAULT,
        )
        .map_err(|e| e.to_string())?;
        match wire::parse(&frame[..n]).map_err(|e| e.to_string())? {
            wire::Frame::Droplet { id, data, .. } => {
                if matches!(dec.ingest(id, data), Ok(Ingest::Complete)) {
                    break;
                }
            }
            _ => return Err("encoder produced a non-droplet frame".into()),
        }
    }
    if !dec.is_complete() {
        return Err(format!("incomplete: rank {}/{}", dec.rank(), dec.k()));
    }
    let mut out = vec![0u8; dec.len()];
    let n = dec.finish(&mut out).map_err(|e| format!("{e:?}"))?;
    out.truncate(n);
    Ok(out)
}

#[test]
fn wire_object_limit_is_65535_not_64_kib() {
    assert_eq!(WIRE_MAX, 65_535);
    assert_eq!(WIRE_MAX, 64 * 1024 - 1, "one byte less than 64 KiB");
    // 420 r2-t1 rejected a 66,560-byte file while its message promised 64 KiB
    // fitted; 65,536 was already over the line.
    const { assert!(65_536 > WIRE_MAX) };
}

#[test]
fn per_link_ceiling_is_the_min_of_wire_length_and_block_budget() {
    assert_eq!(cap(192), 65_535, "ble-ext-adv");
    assert_eq!(
        cap(64),
        65_535,
        "1024 x 64 = 65536 is still capped by the u16 field"
    );
    assert_eq!(cap(8), 8_192, "lora-eu868-dr0");
    let dr0 = link::profile_by_name("lora-eu868-dr0").expect("dr0 profile");
    assert_eq!(dr0.block_size(), 8);
    assert_eq!(cap(dr0.block_size()), 8_192);
    let dr3 = link::profile_by_name("lora-eu868-dr3").expect("dr3 profile");
    assert_eq!(dr3.block_size(), 64);
    assert_eq!(cap(dr3.block_size()), 65_535);
}

#[test]
fn lora_dr0_refuses_a_63_kib_object_and_names_a_remedy() {
    // 63 KiB rides fine on a 192-byte-block link; on DR0 it needs 8064 blocks.
    let e = Encoder::<16>::new(&body(63 * 1024), 8)
        .err()
        .expect("dr0 must refuse 63 KiB");
    assert!(
        matches!(
            e,
            FountainError::TooManyBlocks {
                needed: 8064,
                max: 1024
            }
        ),
        "{e:?}"
    );
    let msg = e.to_string();
    assert!(msg.contains("8064"), "{msg}");
    assert!(msg.contains("chunk the object"), "{msg}");
    assert!(msg.contains("1024 x block_size"), "{msg}");
}

#[test]
fn largest_legal_object_roundtrips() {
    let b = body(WIRE_MAX);
    assert_eq!(roundtrip(&b, 192).expect("65535 bytes must roundtrip"), b);
}

#[test]
fn sixty_three_kib_object_roundtrips() {
    // The 420 contract: RT_OK_63K.
    let b = body(63 * 1024);
    assert_eq!(roundtrip(&b, 192).expect("63 KiB must roundtrip"), b);
}

/// Quest 420 (r2-t1, `cli_surface.txt`) captured the exact frame bytes the
/// `csfl frames` demo inputs produce. Freezing them here locks the wire
/// format — header layout, field order, CRC — against silent drift: any
/// change to `wire::build_*` encoding breaks this test.
#[test]
fn golden_frames_from_quest_420_are_frozen() {
    fn hexstr(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    let mut buf = [0u8; 260];
    let n = wire::build_beacon(&mut buf, 42, 1_700_000_000_000, 0x1234_5678_9ABC_DEF0).unwrap();
    assert_eq!(
        hexstr(&buf[..n]),
        "1000002a0000000068e5cf8b010000f0debc9a78563412cc3d"
    );
    assert!(wire::parse(&buf[..n]).is_ok());
    let n = wire::build_record(
        &mut buf,
        42,
        0x1001,
        1_700_000_000_000u64 << 16,
        MergeOp::Or,
        &[0b1011_0101],
        wire::TTL_DEFAULT,
    )
    .unwrap();
    assert_eq!(
        hexstr(&buf[..n]),
        "1182032a000000011000000000000000000068e5cf8b0101b569b4"
    );
    assert!(wire::parse(&buf[..n]).is_ok());
    let (n, _) =
        wire::build_want(&mut buf, 42, &[0x1003, 0x1004, 0x1005], wire::TTL_DEFAULT).unwrap();
    assert_eq!(
        hexstr(&buf[..n]),
        "1400032a00000003031000000000000004100000000000000510000000000000a6a4"
    );
    assert!(wire::parse(&buf[..n]).is_ok());
}

#[test]
fn chunking_at_the_link_cap_makes_a_63_kib_file_encodable_on_dr0() {
    let b = body(63 * 1024);
    let c = cap(8);
    let mut parts = 0usize;
    let mut seen = 0usize;
    for part in b.chunks(c) {
        assert!(
            Encoder::<16>::new(part, 8).is_ok(),
            "a {}-byte chunk must encode on dr0",
            part.len()
        );
        parts += 1;
        seen += part.len();
    }
    assert_eq!(parts, 8);
    assert_eq!(seen, b.len(), "chunking must not lose or duplicate bytes");
    let mut joined: Vec<u8> = Vec::new();
    for part in b.chunks(c) {
        joined.extend_from_slice(part);
    }
    assert_eq!(
        Tag::of(&joined).0,
        Tag::of(&b).0,
        "the chunks must rebuild the same content"
    );
}
